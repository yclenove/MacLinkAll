// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Foundation
import MacLinkProtocol
import Network

public struct LinkConfig: Codable, Equatable, Sendable {
    public var listenPort: UInt16
    public var pairingCode: String
    /// Nil or empty = Auto select (Thunderbolt > Wired > Wi-Fi > Virtual LAN)
    public var pinnedInterfaceName: String?
    /// Optional direct static peer IP/host (bypasses Bonjour if desired)
    public var manualPeerHost: String
    public var manualPeerPort: UInt16

    public init(
        listenPort: UInt16 = MacLinkConstants.defaultPort,
        pairingCode: String = "",
        pinnedInterfaceName: String? = nil,
        manualPeerHost: String = "",
        manualPeerPort: UInt16 = MacLinkConstants.defaultPort
    ) {
        self.listenPort = listenPort
        self.pairingCode = pairingCode
        self.pinnedInterfaceName = pinnedInterfaceName
        self.manualPeerHost = manualPeerHost
        self.manualPeerPort = manualPeerPort
    }
}

public enum ConnectionState: Equatable, Sendable {
    case idle
    case listening
    case connecting(String)
    case connected(peerName: String, interfaceName: String, linkTier: LinkTier, rttMs: Double?)
    case authFailed(String)
    case error(String)
}

public struct ReceivedClipboardTransfer: Sendable {
    public let offer: ClipOfferPayload
    public let hlc: HLCStamp
    public let data: Data
}

public struct ReceivedFileDrop: Sendable {
    public let offer: FileDropOfferPayload
    public let data: Data
}

public protocol LinkManagerDelegate: AnyObject, Sendable {
    func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState)
    func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer)
    func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop)
    func linkManager(_ manager: LinkManager, didReceiveFileDropAck ack: FileDropAckPayload)
    func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload)
}

private struct IncomingTransferState {
    enum Kind {
        case clipboard(ClipOfferPayload, HLCStamp)
        case fileDrop(FileDropOfferPayload)
    }

    let kind: Kind
    let expectedChunks: UInt32
    let expectedSHA256: String
    let maxBytes: UInt64
    var chunks: [UInt32: Data] = [:]
    var accumulatedBytes: UInt64 = 0
}

private final class ActivePeerConnection: @unchecked Sendable {
    let id = UUID()
    let connection: NWConnection
    let role: SessionRole
    let frameBuffer = StreamFrameBuffer()
    var session: EncryptedSession?
    var clientPrivateKey: Curve25519.KeyAgreement.PrivateKey?
    var clientNonce: Data?
    var interfaceName: String = "auto"
    var linkTier: LinkTier = .other
    var rttMs: Double?
    var lastActivity = Date()
    var pendingPings: [UInt64: UInt64] = [:]
    var incomingTransfers: [UUID: IncomingTransferState] = [:]
    var handshakeCompleted: Bool = false

    init(connection: NWConnection, role: SessionRole) {
        self.connection = connection
        self.role = role
    }
}

/// Manages NWListener + NWBrowser + optional manual static peer connection,
/// interface scoring (Thunderbolt > Wired > Wi-Fi > Virtual), X25519+AES-256-GCM
/// encrypted framing, RTT heartbeats, and chunked payload delivery.
public final class LinkManager: @unchecked Sendable {
    public let localIdentity: PeerIdentity
    public let clock = HybridLogicalClock()
    public weak var delegate: LinkManagerDelegate?

    private let queue = DispatchQueue(label: "com.maclinkall.network", qos: .userInitiated)
    private var config: LinkConfig
    private var listener: NWListener?
    private var browser: NWBrowser?
    private var pathMonitor: NWPathMonitor?
    private var availableNWInterfaces: [String: NWInterface] = [:]
    private var discoveredEndpoints: [String: NWEndpoint] = [:]
    private var activePeer: ActivePeerConnection?
    private var pendingConnections: [UUID: ActivePeerConnection] = [:]
    private var pingTimer: DispatchSourceTimer?
    private var reconnectTimer: DispatchSourceTimer?
    private var pingSequence: UInt64 = 0
    private var isRunning: Bool = false

    public init(localIdentity: PeerIdentity, config: LinkConfig) {
        self.localIdentity = localIdentity
        self.config = config
    }

    public func start() {
        queue.async { [weak self] in
            self?.startLocked()
        }
    }

    public func stop() {
        queue.async { [weak self] in
            self?.stopLocked()
        }
    }

    public func updateConfig(_ newConfig: LinkConfig) {
        queue.async { [weak self] in
            guard let self else { return }
            let needsRestart = self.config != newConfig
            self.config = newConfig
            if needsRestart && self.isRunning {
                self.stopLocked()
                self.startLocked()
            }
        }
    }

    public func reconnectNow() {
        queue.async { [weak self] in
            guard let self, self.isRunning else { return }
            self.teardownActivePeerLocked()
            self.attemptOutboundConnectLocked()
        }
    }

    public func sendClipboard(offer: ClipOfferPayload, data: Data) {
        queue.async { [weak self] in
            guard let self else { return }
            self.sendChunkedClipboardLocked(offer: offer, data: data)
        }
    }

    public func sendFileDrop(offer: FileDropOfferPayload, archiveData: Data) {
        queue.async { [weak self] in
            guard let self else { return }
            self.sendChunkedFileDropLocked(offer: offer, archiveData: archiveData)
        }
    }

    public func sendFileDropAck(_ ack: FileDropAckPayload) {
        queue.async { [weak self] in
            guard let self, let payload = try? JSONEncoder().encode(ack) else { return }
            self.sendEncryptedFrameLocked(type: .fileDropAck, payload: payload)
        }
    }

    public func sendPeerStatus(_ status: PeerStatusPayload) {
        queue.async { [weak self] in
            guard let self, let payload = try? JSONEncoder().encode(status) else { return }
            self.sendEncryptedFrameLocked(type: .peerStatus, payload: payload)
        }
    }

    // MARK: - Lifecycle (must run on `queue`)

    private func startLocked() {
        guard !isRunning else { return }
        isRunning = true

        guard !config.pairingCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            notifyState(.error("请先设置双方一致的配对码"))
            return
        }

        startPathMonitorLocked()
        startListenerLocked()
        startBrowserLocked()
        startTimersLocked()

        // Slight delay allows NWPathMonitor to populate NWInterface references
        queue.asyncAfter(deadline: .now() + 0.35) { [weak self] in
            self?.attemptOutboundConnectLocked()
        }
    }

    private func stopLocked() {
        isRunning = false
        pingTimer?.cancel()
        pingTimer = nil
        reconnectTimer?.cancel()
        reconnectTimer = nil

        browser?.cancel()
        browser = nil
        listener?.cancel()
        listener = nil
        pathMonitor?.cancel()
        pathMonitor = nil

        for (_, conn) in pendingConnections {
            conn.connection.cancel()
        }
        pendingConnections.removeAll()
        teardownActivePeerLocked()
        discoveredEndpoints.removeAll()
        notifyState(.idle)
    }

    private func startPathMonitorLocked() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            var map: [String: NWInterface] = [:]
            for iface in path.availableInterfaces {
                map[iface.name] = iface
            }
            self.availableNWInterfaces = map
            self.evaluateAutoLinkUpgradeLocked()
        }
        monitor.start(queue: queue)
        self.pathMonitor = monitor
    }

    private func makeParametersLocked(forOutbound: Bool) -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 10
        tcp.keepaliveInterval = 5
        tcp.keepaliveCount = 3

        let params = NWParameters(tls: nil, tcp: tcp)
        params.allowLocalEndpointReuse = true
        params.includePeerToPeer = false

        if forOutbound {
            if let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines),
               !pinned.isEmpty,
               let nwIface = availableNWInterfaces[pinned] {
                params.requiredInterface = nwIface
            } else if config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                // Auto mode without manual host: prefer highest-scoring active local interface if available
                if let best = bestPreferredNWInterfaceLocked() {
                    params.requiredInterface = best
                }
            }
        } else if let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !pinned.isEmpty,
                  let nwIface = availableNWInterfaces[pinned] {
            params.requiredInterface = nwIface
        }

        return params
    }

    private func bestPreferredNWInterfaceLocked() -> NWInterface? {
        let inspected = NetworkInterfaceInspector.activeInterfaces()
        for info in inspected {
            if let nw = availableNWInterfaces[info.name] {
                return nw
            }
        }
        return nil
    }

    private func startListenerLocked() {
        guard let port = NWEndpoint.Port(rawValue: config.listenPort) else {
            notifyState(.error("无效监听端口 \(config.listenPort)"))
            return
        }
        do {
            let params = makeParametersLocked(forOutbound: false)
            let listener = try NWListener(using: params, on: port)

            let txt = NWTXTRecord([
                "peerID": localIdentity.peerID,
                "name": localIdentity.deviceName,
                "ver": "\(MacLinkConstants.protocolVersion)",
            ])
            listener.service = NWListener.Service(
                name: localIdentity.deviceName,
                type: MacLinkConstants.bonjourServiceType,
                domain: "local.",
                txtRecord: txt
            )

            listener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    if self.activePeer == nil {
                        self.notifyState(.listening)
                    }
                case .failed(let err):
                    self.notifyState(.error("监听启动失败: \(err.localizedDescription)"))
                default:
                    break
                }
            }

            listener.newConnectionHandler = { [weak self] nwConn in
                self?.handleIncomingConnectionLocked(nwConn)
            }

            listener.start(queue: queue)
            self.listener = listener
        } catch {
            notifyState(.error("创建网络监听失败: \(error.localizedDescription)"))
        }
    }

    private func startBrowserLocked() {
        let params = NWParameters()
        params.includePeerToPeer = false
        let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(
            type: MacLinkConstants.bonjourServiceType,
            domain: "local."
        )
        let browser = NWBrowser(for: descriptor, using: params)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            var found: [String: NWEndpoint] = [:]
            for result in results {
                var peerID: String?
                if case .bonjour(let txt) = result.metadata {
                    peerID = txt["peerID"]
                }
                if let pid = peerID, pid == self.localIdentity.peerID {
                    continue
                }
                let key = peerID ?? result.endpoint.debugDescription
                found[key] = result.endpoint
            }
            self.discoveredEndpoints = found
            if self.activePeer == nil {
                self.attemptOutboundConnectLocked()
            }
        }
        browser.start(queue: queue)
        self.browser = browser
    }

    private func startTimersLocked() {
        let ping = DispatchSource.makeTimerSource(queue: queue)
        ping.schedule(deadline: .now() + 4.0, repeating: 5.0)
        ping.setEventHandler { [weak self] in
            self?.sendPingAndCheckLivenessLocked()
        }
        ping.resume()
        self.pingTimer = ping

        let reconnect = DispatchSource.makeTimerSource(queue: queue)
        reconnect.schedule(deadline: .now() + 3.0, repeating: 4.0)
        reconnect.setEventHandler { [weak self] in
            guard let self, self.isRunning, self.activePeer == nil, self.pendingConnections.isEmpty else {
                return
            }
            self.attemptOutboundConnectLocked()
        }
        reconnect.resume()
        self.reconnectTimer = reconnect
    }

    private func evaluateAutoLinkUpgradeLocked() {
        guard config.pinnedInterfaceName == nil || config.pinnedInterfaceName?.isEmpty == true else {
            return
        }
        guard let active = activePeer, active.linkTier > .thunderbolt else {
            return
        }
        let interfaces = NetworkInterfaceInspector.activeInterfaces()
        if let best = interfaces.first, best.tier < active.linkTier {
            // A strictly better interface (e.g., Thunderbolt cable plugged in) appeared.
            if !config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || !discoveredEndpoints.isEmpty {
                teardownActivePeerLocked()
                attemptOutboundConnectLocked()
            }
        }
    }

    // MARK: - Connection Establishment

    private func attemptOutboundConnectLocked() {
        guard isRunning, activePeer == nil else { return }

        let manualHost = config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualHost.isEmpty {
            guard let port = NWEndpoint.Port(rawValue: config.manualPeerPort) else { return }
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(manualHost), port: port)
            dialOutboundLocked(endpoint: endpoint, label: "\(manualHost):\(config.manualPeerPort)")
            return
        }

        // Bonjour deterministic tie-breaking: smaller peerID dials outbound to avoid dual connections.
        for (remotePeerID, endpoint) in discoveredEndpoints {
            if remotePeerID == localIdentity.peerID { continue }
            if localIdentity.peerID < remotePeerID || remotePeerID.contains("bonjour") {
                dialOutboundLocked(endpoint: endpoint, label: remotePeerID)
                return
            }
        }
    }

    private func dialOutboundLocked(endpoint: NWEndpoint, label: String) {
        let params = makeParametersLocked(forOutbound: true)
        let nwConn = NWConnection(to: endpoint, using: params)
        let peerConn = ActivePeerConnection(connection: nwConn, role: .client)
        pendingConnections[peerConn.id] = peerConn
        notifyState(.connecting(label))

        setupConnectionHandlersLocked(peerConn)
        nwConn.start(queue: queue)
    }

    private func handleIncomingConnectionLocked(_ nwConn: NWConnection) {
        let peerConn = ActivePeerConnection(connection: nwConn, role: .server)
        pendingConnections[peerConn.id] = peerConn
        setupConnectionHandlersLocked(peerConn)
        nwConn.start(queue: queue)
    }

    private func setupConnectionHandlersLocked(_ peerConn: ActivePeerConnection) {
        peerConn.connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.updateInterfaceMetadataLocked(for: peerConn)
                if peerConn.role == .client {
                    self.sendClientHandshakeInitLocked(peerConn)
                }
                self.receiveLoopLocked(peerConn)
            case .failed(let err):
                self.dropConnectionLocked(peerConn, reason: err.localizedDescription)
            case .cancelled:
                self.dropConnectionLocked(peerConn, reason: nil)
            default:
                break
            }
        }
    }

    private func updateInterfaceMetadataLocked(for peerConn: ActivePeerConnection) {
        let inspected = NetworkInterfaceInspector.activeInterfaces()

        // 1. Prefer exact match against bound local endpoint IPv4 (100% accurate on macOS 15 & 27)
        if let path = peerConn.connection.currentPath,
           case .hostPort(let localHost, _) = path.localEndpoint {
            let rawHost = "\(localHost)".split(separator: "%").first.map(String.init) ?? ""
            if let matched = inspected.first(where: { $0.ipv4 == rawHost }) {
                peerConn.interfaceName = matched.name
                peerConn.linkTier = matched.tier
                return
            }
        }

        // 2. Next prefer first non-loopback NWInterface from currentPath
        if let path = peerConn.connection.currentPath,
           let iface = path.availableInterfaces.first(where: { $0.type != .loopback && !$0.name.hasPrefix("lo") }) {
            peerConn.interfaceName = iface.name
            let match = inspected.first { $0.name == iface.name }
            peerConn.linkTier = match?.tier ?? NetworkInterfaceInspector.classify(name: iface.name)
            return
        }

        // 3. Fallback to pinned interface name
        if let pinned = config.pinnedInterfaceName, !pinned.isEmpty {
            peerConn.interfaceName = pinned
            peerConn.linkTier = NetworkInterfaceInspector.classify(name: pinned)
        }
    }

    private func sendClientHandshakeInitLocked(_ peerConn: ActivePeerConnection) {
        let (initMsg, privKey) = PairingCrypto.makeClientInit(
            identity: localIdentity,
            pairingCode: config.pairingCode
        )
        peerConn.clientPrivateKey = privKey
        peerConn.clientNonce = initMsg.clientNonce

        do {
            let payload = try JSONEncoder().encode(initMsg)
            let frame = WireFrame(type: .handshakeInit, hlc: clock.tick(), payload: payload)
            let envelope = FrameCodec.encodeEnvelope(frame)
            let wire = try FrameCodec.encodeWirePacket(body: envelope)
            sendRawLocked(wire, on: peerConn)
        } catch {
            dropConnectionLocked(peerConn, reason: error.localizedDescription)
        }
    }

    private func receiveLoopLocked(_ peerConn: ActivePeerConnection) {
        peerConn.connection.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] content, _, isComplete, error in
            guard let self else { return }
            if let data = content, !data.isEmpty {
                peerConn.lastActivity = Date()
                self.processIncomingBytesLocked(data, on: peerConn)
            }
            if let error {
                self.dropConnectionLocked(peerConn, reason: error.localizedDescription)
                return
            }
            if isComplete {
                self.dropConnectionLocked(peerConn, reason: "对端断开连接")
                return
            }
            self.receiveLoopLocked(peerConn)
        }
    }

    private func processIncomingBytesLocked(_ data: Data, on peerConn: ActivePeerConnection) {
        do {
            let bodies = try peerConn.frameBuffer.append(data)
            for body in bodies {
                if !peerConn.handshakeCompleted {
                    try handleHandshakeBodyLocked(body, on: peerConn)
                } else {
                    guard let session = peerConn.session else {
                        throw MacLinkError.authenticationFailed
                    }
                    let frame = try session.decrypt(body)
                    _ = clock.merge(remote: frame.hlc)
                    handleEncryptedFrameLocked(frame, on: peerConn)
                }
            }
        } catch let err as MacLinkError {
            if case .authenticationFailed = err {
                notifyState(.authFailed("配对码校验失败，请核对两台 Mac 配对码一致"))
            }
            dropConnectionLocked(peerConn, reason: err.localizedDescription)
        } catch {
            dropConnectionLocked(peerConn, reason: error.localizedDescription)
        }
    }

    private func handleHandshakeBodyLocked(_ body: Data, on peerConn: ActivePeerConnection) throws {
        let frame = try FrameCodec.decodeEnvelope(body)
        switch (peerConn.role, frame.type) {
        case (.server, .handshakeInit):
            let initMsg = try JSONDecoder().decode(HandshakeInitMessage.self, from: frame.payload)
            if initMsg.identity.peerID == localIdentity.peerID {
                throw MacLinkError.invalidPayload("Self connection rejected")
            }
            let (acceptMsg, session) = try PairingCrypto.acceptClientInit(
                initMsg,
                serverIdentity: localIdentity,
                pairingCode: config.pairingCode
            )
            let acceptPayload = try JSONEncoder().encode(acceptMsg)
            let acceptFrame = WireFrame(type: .handshakeAccept, hlc: clock.tick(), payload: acceptPayload)
            let wire = try FrameCodec.encodeWirePacket(body: FrameCodec.encodeEnvelope(acceptFrame))
            sendRawLocked(wire, on: peerConn)

            peerConn.session = session
            peerConn.handshakeCompleted = true
            promoteToActivePeerLocked(peerConn)

        case (.client, .handshakeAccept):
            guard let privKey = peerConn.clientPrivateKey,
                  let clientNonce = peerConn.clientNonce else {
                throw MacLinkError.cryptoFailure("Missing client handshake state")
            }
            let acceptMsg = try JSONDecoder().decode(HandshakeAcceptMessage.self, from: frame.payload)
            let session = try PairingCrypto.finalizeClient(
                acceptMsg: acceptMsg,
                clientPrivateKey: privKey,
                clientNonce: clientNonce,
                pairingCode: config.pairingCode
            )
            peerConn.clientPrivateKey = nil
            peerConn.session = session
            peerConn.handshakeCompleted = true
            promoteToActivePeerLocked(peerConn)

        default:
            throw MacLinkError.invalidPayload("Unexpected handshake frame type \(frame.type)")
        }
    }

    private func promoteToActivePeerLocked(_ peerConn: ActivePeerConnection) {
        pendingConnections.removeValue(forKey: peerConn.id)
        if let existing = activePeer, existing.id != peerConn.id {
            existing.connection.cancel()
        }
        activePeer = peerConn
        updateInterfaceMetadataLocked(for: peerConn)
        notifyActiveStateLocked(peerConn)
        sendPingAndCheckLivenessLocked()
    }

    private func handleEncryptedFrameLocked(_ frame: WireFrame, on peerConn: ActivePeerConnection) {
        switch frame.type {
        case .ping:
            if let ping = try? JSONDecoder().decode(PingPayload.self, from: frame.payload),
               let pongData = try? JSONEncoder().encode(ping) {
                sendEncryptedFrameLocked(type: .pong, payload: pongData, on: peerConn)
            }

        case .pong:
            if let pong = try? JSONDecoder().decode(PingPayload.self, from: frame.payload),
               let sentNanos = peerConn.pendingPings.removeValue(forKey: pong.seq) {
                let elapsedNanos = DispatchTime.now().uptimeNanoseconds &- sentNanos
                peerConn.rttMs = Double(elapsedNanos) / 1_000_000.0
                notifyActiveStateLocked(peerConn)
            }

        case .clipOffer:
            guard let offer = try? JSONDecoder().decode(ClipOfferPayload.self, from: frame.payload) else {
                return
            }
            let maxBytes = max(UInt64(MacLinkConstants.defaultMaxImageBytes), MacLinkConstants.defaultMaxArchiveBytes)
            guard offer.totalBytes <= maxBytes else { return }
            peerConn.incomingTransfers[offer.transferID] = IncomingTransferState(
                kind: .clipboard(offer, frame.hlc),
                expectedChunks: offer.chunkCount,
                expectedSHA256: offer.sha256,
                maxBytes: maxBytes
            )

        case .fileDropOffer:
            guard let offer = try? JSONDecoder().decode(FileDropOfferPayload.self, from: frame.payload) else {
                return
            }
            guard offer.totalBytes <= MacLinkConstants.defaultMaxArchiveBytes else { return }
            peerConn.incomingTransfers[offer.transferID] = IncomingTransferState(
                kind: .fileDrop(offer),
                expectedChunks: offer.chunkCount,
                expectedSHA256: offer.sha256,
                maxBytes: MacLinkConstants.defaultMaxArchiveBytes
            )

        case .clipChunk:
            guard let (transferID, index, chunkData) = try? FrameCodec.decodeChunkPayload(frame.payload),
                  var state = peerConn.incomingTransfers[transferID] else {
                return
            }
            state.accumulatedBytes += UInt64(chunkData.count)
            if state.accumulatedBytes > state.maxBytes {
                peerConn.incomingTransfers.removeValue(forKey: transferID)
                return
            }
            state.chunks[index] = chunkData
            peerConn.incomingTransfers[transferID] = state

            if case .fileDrop = state.kind, UInt32(state.chunks.count) >= state.expectedChunks {
                finalizeTransferLocked(transferID: transferID, expectedSHA: state.expectedSHA256, on: peerConn)
            }

        case .clipCommit:
            guard let commit = try? JSONDecoder().decode(ClipCommitPayload.self, from: frame.payload) else {
                return
            }
            finalizeTransferLocked(transferID: commit.transferID, expectedSHA: commit.sha256, on: peerConn)

        case .fileDropAck:
            if let ack = try? JSONDecoder().decode(FileDropAckPayload.self, from: frame.payload) {
                delegate?.linkManager(self, didReceiveFileDropAck: ack)
            }

        case .peerStatus:
            if let status = try? JSONDecoder().decode(PeerStatusPayload.self, from: frame.payload) {
                delegate?.linkManager(self, didReceivePeerStatus: status)
            }

        case .controlReserved:
            // Reserved for Phase 2 ESP32-S3 hardware Magic Trackpad 2 bridge
            break

        case .handshakeInit, .handshakeAccept:
            break
        }
    }

    private func finalizeTransferLocked(transferID: UUID, expectedSHA: String, on peerConn: ActivePeerConnection) {
        guard let state = peerConn.incomingTransfers.removeValue(forKey: transferID) else {
            return
        }
        var assembled = Data(capacity: Int(min(state.accumulatedBytes, 128 * 1024 * 1024)))
        for idx in 0..<state.expectedChunks {
            guard let chunk = state.chunks[idx] else {
                return
            }
            assembled.append(chunk)
        }
        let actualSHA = PairingCrypto.sha256Hex(assembled)
        guard actualSHA.lowercased() == expectedSHA.lowercased() else {
            if case .fileDrop(let dropOffer) = state.kind {
                sendFileDropAck(
                    FileDropAckPayload(
                        transferID: dropOffer.transferID,
                        succeeded: false,
                        errorMessage: "SHA-256 checksum mismatch"
                    )
                )
            }
            return
        }

        switch state.kind {
        case .clipboard(let offer, let hlc):
            let received = ReceivedClipboardTransfer(offer: offer, hlc: hlc, data: assembled)
            delegate?.linkManager(self, didReceiveClipboard: received)
        case .fileDrop(let offer):
            let drop = ReceivedFileDrop(offer: offer, data: assembled)
            delegate?.linkManager(self, didReceiveFileDrop: drop)
        }
    }

    // MARK: - Outbound Sending

    private func sendChunkedClipboardLocked(offer: ClipOfferPayload, data: Data) {
        guard let peerConn = activePeer, peerConn.handshakeCompleted else { return }
        guard let offerBytes = try? JSONEncoder().encode(offer) else { return }

        sendEncryptedFrameLocked(type: .clipOffer, payload: offerBytes, on: peerConn)
        sendChunksLocked(transferID: offer.transferID, data: data, on: peerConn)

        let commit = ClipCommitPayload(transferID: offer.transferID, sha256: offer.sha256)
        if let commitBytes = try? JSONEncoder().encode(commit) {
            sendEncryptedFrameLocked(type: .clipCommit, payload: commitBytes, on: peerConn)
        }
    }

    private func sendChunkedFileDropLocked(offer: FileDropOfferPayload, archiveData: Data) {
        guard let peerConn = activePeer, peerConn.handshakeCompleted else { return }
        guard let offerBytes = try? JSONEncoder().encode(offer) else { return }

        sendEncryptedFrameLocked(type: .fileDropOffer, payload: offerBytes, on: peerConn)
        sendChunksLocked(transferID: offer.transferID, data: archiveData, on: peerConn)
    }

    private func sendChunksLocked(transferID: UUID, data: Data, on peerConn: ActivePeerConnection) {
        let chunkSize = MacLinkConstants.defaultChunkSize
        if data.isEmpty {
            let chunkPayload = FrameCodec.encodeChunkPayload(transferID: transferID, chunkIndex: 0, data: Data())
            sendEncryptedFrameLocked(type: .clipChunk, payload: chunkPayload, on: peerConn)
            return
        }
        var offset = 0
        var idx: UInt32 = 0
        while offset < data.count {
            let end = min(offset + chunkSize, data.count)
            let slice = data.subdata(in: offset..<end)
            let chunkPayload = FrameCodec.encodeChunkPayload(transferID: transferID, chunkIndex: idx, data: slice)
            sendEncryptedFrameLocked(type: .clipChunk, payload: chunkPayload, on: peerConn)
            offset = end
            idx &+= 1
        }
    }

    private func sendEncryptedFrameLocked(
        type: FrameType,
        payload: Data,
        on explicitPeer: ActivePeerConnection? = nil
    ) {
        guard let peerConn = explicitPeer ?? activePeer,
              let session = peerConn.session else {
            return
        }
        do {
            let frame = WireFrame(type: type, hlc: clock.tick(), payload: payload)
            let encryptedBody = try session.encrypt(frame)
            let wire = try FrameCodec.encodeWirePacket(body: encryptedBody)
            sendRawLocked(wire, on: peerConn)
        } catch {
            dropConnectionLocked(peerConn, reason: error.localizedDescription)
        }
    }

    private func sendRawLocked(_ wireData: Data, on peerConn: ActivePeerConnection) {
        peerConn.connection.send(content: wireData, completion: .contentProcessed { [weak self] error in
            if let error {
                self?.dropConnectionLocked(peerConn, reason: error.localizedDescription)
            }
        })
    }

    private func sendPingAndCheckLivenessLocked() {
        guard let peerConn = activePeer, peerConn.handshakeCompleted else { return }
        if Date().timeIntervalSince(peerConn.lastActivity) > 18.0 {
            dropConnectionLocked(peerConn, reason: "心跳超时")
            return
        }
        pingSequence &+= 1
        let nowNanos = DispatchTime.now().uptimeNanoseconds
        peerConn.pendingPings[pingSequence] = nowNanos
        let ping = PingPayload(seq: pingSequence, sentAtNanos: nowNanos)
        if let payload = try? JSONEncoder().encode(ping) {
            sendEncryptedFrameLocked(type: .ping, payload: payload, on: peerConn)
        }
    }

    private func dropConnectionLocked(_ peerConn: ActivePeerConnection, reason: String?) {
        pendingConnections.removeValue(forKey: peerConn.id)
        peerConn.connection.stateUpdateHandler = nil
        peerConn.connection.cancel()

        if activePeer?.id == peerConn.id {
            activePeer = nil
            if isRunning {
                notifyState(.listening)
            } else {
                notifyState(.idle)
            }
        } else if isRunning && activePeer == nil && pendingConnections.isEmpty {
            if let reason, reason.contains("配对码") {
                notifyState(.authFailed(reason))
            } else {
                notifyState(.listening)
            }
        }
    }

    private func teardownActivePeerLocked() {
        if let active = activePeer {
            active.connection.stateUpdateHandler = nil
            active.connection.cancel()
            activePeer = nil
        }
    }

    private func notifyActiveStateLocked(_ peerConn: ActivePeerConnection) {
        guard let session = peerConn.session else { return }
        notifyState(
            .connected(
                peerName: session.remoteIdentity.deviceName,
                interfaceName: peerConn.interfaceName,
                linkTier: peerConn.linkTier,
                rttMs: peerConn.rttMs
            )
        )
    }

    private func notifyState(_ state: ConnectionState) {
        delegate?.linkManager(self, didUpdateState: state)
    }
}
