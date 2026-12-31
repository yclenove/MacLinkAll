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
    /// Nil or empty = Auto select with graceful fallback (Thunderbolt > Wired > Wi-Fi > Virtual LAN)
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
    case connected(peerID: String, peerName: String, interfaceName: String, linkTier: LinkTier, rttMs: Double?)
    case authFailed(String)
    case error(String)
}

public struct DiscoveredPeerInfo: Identifiable, Equatable, Sendable {
    public var id: String { peerID }
    public let peerID: String
    public let deviceName: String

    public init(peerID: String, deviceName: String) {
        self.peerID = peerID
        self.deviceName = deviceName
    }
}

public struct ReceivedClipboardTransfer: Sendable {
    public let offer: ClipOfferPayload
    public let hlc: HLCStamp
    public let payload: TransferSource
}

public struct ReceivedFileDrop: Sendable {
    public let offer: FileDropOfferPayload
    public let archiveURL: URL
}

public protocol LinkManagerDelegate: AnyObject, Sendable {
    func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState)
    func linkManager(_ manager: LinkManager, didUpdateDiscoveredPeers peers: [DiscoveredPeerInfo])
    func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer)
    func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop)
    func linkManager(_ manager: LinkManager, didReceiveFileDropAck ack: FileDropAckPayload)
    func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload)
}

public extension LinkManagerDelegate {
    func linkManager(_ manager: LinkManager, didUpdateDiscoveredPeers peers: [DiscoveredPeerInfo]) {}
}

// MARK: - Streaming Transfer State Machines

private final class OutboundStreamingTransfer: @unchecked Sendable {
    enum Kind {
        case clipboard(ClipOfferPayload)
        case fileDrop(FileDropOfferPayload)
    }

    let transferID: UUID
    let kind: Kind
    let source: TransferSource
    let totalChunks: UInt32
    let isLargeStream: Bool
    let isClipboard: Bool
    let isConcealed: Bool
    /// S1-08 fix: HLC stamped at enqueue time so an older queued file NEVER gets a newer HLC than interleaved text!
    let offerHLC: HLCStamp

    var offerSent = false
    var nextChunkToSend: UInt32 = 0
    var inFlightChunks: Int = 0
    var commitSent = false
    var fileHandle: FileHandle?
    var lastProgressAt = Date()
    var onAllChunksSent: (@Sendable () -> Void)?
    var onTransferTerminated: (@Sendable (Bool) -> Void)?
    private var terminatedNotified = false

    init(
        kind: Kind,
        source: TransferSource,
        offerHLC: HLCStamp,
        onAllChunksSent: (@Sendable () -> Void)? = nil,
        onTransferTerminated: (@Sendable (Bool) -> Void)? = nil
    ) {
        self.kind = kind
        self.source = source
        self.offerHLC = offerHLC
        self.onAllChunksSent = onAllChunksSent
        self.onTransferTerminated = onTransferTerminated
        switch kind {
        case .clipboard(let offer):
            self.transferID = offer.transferID
            self.totalChunks = max(1, offer.chunkCount)
            self.isLargeStream = (offer.kind == .files) || (source.byteCount > 2 * 1024 * 1024)
            self.isClipboard = true
            self.isConcealed = offer.isConcealed
        case .fileDrop(let offer):
            self.transferID = offer.transferID
            self.totalChunks = max(1, offer.chunkCount)
            self.isLargeStream = true
            self.isClipboard = false
            self.isConcealed = false
        }
    }

    func openIfNeeded() throws {
        if case .file(let url, _, _) = source, fileHandle == nil {
            fileHandle = try FileHandle(forReadingFrom: url)
        }
    }

    func readNextChunkData() throws -> Data {
        let chunkSize = MacLinkConstants.defaultChunkSize
        switch source {
        case .inline(let data):
            if data.isEmpty { return Data() }
            let start = Int(nextChunkToSend) * chunkSize
            guard start < data.count else { return Data() }
            let end = min(start + chunkSize, data.count)
            return data.subdata(in: start..<end)

        case .file(_, let byteCount, _):
            if byteCount == 0 { return Data() }
            try openIfNeeded()
            guard let fh = fileHandle else { throw MacLinkError.ioFailure("FileHandle closed") }
            return try autoreleasepool {
                (try fh.read(upToCount: chunkSize)) ?? Data()
            }
        }
    }

    func cleanup(completedNormally: Bool = false) {
        try? fileHandle?.close()
        fileHandle = nil
        if case .file(let url, _, let shouldDelete) = source, shouldDelete {
            try? FileManager.default.removeItem(at: url)
        }
        if !terminatedNotified {
            terminatedNotified = true
            onTransferTerminated?(completedNormally)
        }
    }
}

private final class IncomingStreamingTransfer: @unchecked Sendable {
    enum Kind {
        case clipboard(ClipOfferPayload, HLCStamp)
        case fileDrop(FileDropOfferPayload)
    }

    let transferID: UUID
    let kind: Kind
    let expectedBytes: UInt64
    let expectedChunks: UInt32
    let expectedSHA256: String
    let useDiskBacking: Bool

    var nextChunkIndex: UInt32 = 0
    var receivedBytes: UInt64 = 0
    var hasher = SHA256()
    var inMemoryData: Data?
    var tempFileURL: URL?
    var fileHandle: FileHandle?
    var lastActivityAt = Date()

    init(
        transferID: UUID,
        kind: Kind,
        expectedBytes: UInt64,
        expectedChunks: UInt32,
        expectedSHA256: String,
        useDiskBacking: Bool,
        tempDirectory: URL
    ) throws {
        // S1-03 fix: strictly validate declared chunkCount against expectedBytes!
        let chunkSize = UInt64(MacLinkConstants.defaultChunkSize)
        let exactChunks: UInt32 = expectedBytes == 0 ? 1 : UInt32((expectedBytes + chunkSize - 1) / chunkSize)
        guard expectedChunks == exactChunks else {
            throw MacLinkError.invalidPayload("Mismatched chunk count \(expectedChunks) (expected \(exactChunks))")
        }

        self.transferID = transferID
        self.kind = kind
        self.expectedBytes = expectedBytes
        self.expectedChunks = exactChunks
        self.expectedSHA256 = expectedSHA256
        self.useDiskBacking = useDiskBacking

        if useDiskBacking {
            let fm = FileManager.default
            try fm.createDirectory(at: tempDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let partURL = tempDirectory.appendingPathComponent("rx-\(transferID.uuidString).part")
            if fm.fileExists(atPath: partURL.path) {
                try? fm.removeItem(at: partURL)
            }
            guard fm.createFile(atPath: partURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw MacLinkError.ioFailure("Failed to create incoming staging file")
            }
            self.tempFileURL = partURL
            self.fileHandle = try FileHandle(forWritingTo: partURL)
        } else {
            self.inMemoryData = Data(capacity: Int(min(expectedBytes, 8 * 1024 * 1024)))
        }
    }

    func appendChunk(index: UInt32, data: Data) throws {
        guard index == nextChunkIndex else {
            throw MacLinkError.invalidPayload("Out-of-order chunk \(index), expected \(nextChunkIndex)")
        }
        // S1-03 fix: enforce per-chunk size cap
        guard data.count <= MacLinkConstants.defaultChunkSize else {
            throw MacLinkError.frameTooLarge(data.count)
        }
        let (nextReceived, overflow) = receivedBytes.addingReportingOverflow(UInt64(data.count))
        guard !overflow, nextReceived <= expectedBytes else {
            throw MacLinkError.archiveTooLarge(overflow ? UInt64.max : nextReceived)
        }
        if !data.isEmpty {
            hasher.update(data: data)
            if useDiskBacking {
                try autoreleasepool {
                    try fileHandle?.write(contentsOf: data)
                }
            } else {
                inMemoryData?.append(data)
            }
            receivedBytes = nextReceived
        }
        nextChunkIndex &+= 1
        lastActivityAt = Date()
    }

    func finalize(commitSHA256: String?, readyDirectory: URL) throws -> TransferSource {
        try? fileHandle?.synchronize()
        try? fileHandle?.close()
        fileHandle = nil

        guard receivedBytes == expectedBytes, nextChunkIndex == expectedChunks else {
            throw MacLinkError.truncatedFrame
        }
        if let commitSHA256, commitSHA256.lowercased() != expectedSHA256.lowercased() {
            throw MacLinkError.checksumMismatch(expected: expectedSHA256, actual: commitSHA256)
        }
        let actualSHA = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        guard actualSHA.lowercased() == expectedSHA256.lowercased() else {
            throw MacLinkError.checksumMismatch(expected: expectedSHA256, actual: actualSHA)
        }

        if useDiskBacking, let partURL = tempFileURL {
            // S1-18 fix: unique per-arrival filename so duplicate transferID can NEVER delete a background-unpacking archive!
            let fm = FileManager.default
            try fm.createDirectory(at: readyDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let uniq = String(UUID().uuidString.prefix(8)).lowercased()
            let readyURL = readyDirectory.appendingPathComponent("ready-\(transferID.uuidString)-\(uniq).mlar")
            try fm.moveItem(at: partURL, to: readyURL)
            tempFileURL = nil
            return .file(url: readyURL, byteCount: receivedBytes, cleanupAfterSend: true)
        }
        return .inline(inMemoryData ?? Data())
    }

    func abortAndCleanup() {
        try? fileHandle?.close()
        fileHandle = nil
        if let url = tempFileURL {
            try? FileManager.default.removeItem(at: url)
            tempFileURL = nil
        }
        inMemoryData = nil
    }
}

private final class ActivePeerConnection: @unchecked Sendable {
    let id = UUID()
    let generation: UInt64
    let targetKey: String
    let isUpgradeProbe: Bool
    let connection: NWConnection
    let role: SessionRole
    let frameBuffer = StreamFrameBuffer()

    var session: EncryptedSession?
    var clientPrivateKey: Curve25519.KeyAgreement.PrivateKey?
    var clientNonce: Data?
    var interfaceName: String = "auto"
    var linkTier: LinkTier = .other
    var rttMs: Double?
    /// S1-15 fix: ONLY updated on real inbound traffic from peer, never by outbound sends!
    var lastInboundActivity = Date()
    var pendingPings: [UInt64: UInt64] = [:]
    var handshakeCompleted: Bool = false
    var handshakeDeadlineTimer: DispatchSourceTimer?

    // High-priority control frames preempt all transfers
    var controlSendQueue: [(type: FrameType, payload: Data)] = []
    var controlSendInFlight = false

    // S1-01 fix: Separate active slots so short clipboard text/images INTERLEAVE immediately between 512 KiB chunks of a 2 GiB file!
    var smallOutboundQueue: [OutboundStreamingTransfer] = []
    var activeSmallOutbound: OutboundStreamingTransfer?
    var largeOutboundQueue: [OutboundStreamingTransfer] = []
    var activeLargeOutbound: OutboundStreamingTransfer?

    // Bounded inbound streaming transfers
    var incomingTransfers: [UUID: IncomingStreamingTransfer] = [:]

    var hasActiveTransfers: Bool {
        activeSmallOutbound != nil || activeLargeOutbound != nil
            || !smallOutboundQueue.isEmpty || !largeOutboundQueue.isEmpty
            || !incomingTransfers.isEmpty
    }

    init(connection: NWConnection, role: SessionRole, generation: UInt64, targetKey: String, isUpgradeProbe: Bool = false) {
        self.connection = connection
        self.role = role
        self.generation = generation
        self.targetKey = targetKey
        self.isUpgradeProbe = isUpgradeProbe
    }

    func cleanupAllTransfers() {
        handshakeDeadlineTimer?.cancel()
        handshakeDeadlineTimer = nil
        activeSmallOutbound?.cleanup()
        activeSmallOutbound = nil
        activeLargeOutbound?.cleanup()
        activeLargeOutbound = nil
        for item in smallOutboundQueue { item.cleanup() }
        smallOutboundQueue.removeAll()
        for item in largeOutboundQueue { item.cleanup() }
        largeOutboundQueue.removeAll()
        for (_, rx) in incomingTransfers { rx.abortAndCleanup() }
        incomingTransfers.removeAll()
    }
}

// MARK: - LinkManager v0.1.2

public final class LinkManager: @unchecked Sendable {
    public let localIdentity: PeerIdentity
    public let clock = HybridLogicalClock()
    public weak var delegate: LinkManagerDelegate?

    private let queue = DispatchQueue(label: "com.maclinkall.network", qos: .userInitiated)
    private var config: LinkConfig
    private var generation: UInt64 = 0
    private var listener: NWListener?
    private var browser: NWBrowser?
    private var pathMonitor: NWPathMonitor?
    private var availableNWInterfaces: [String: NWInterface] = [:]
    private var discoveredPeers: [String: (name: String, endpoint: NWEndpoint)] = [:]
    private var activePeer: ActivePeerConnection?
    private var pendingByID: [UUID: ActivePeerConnection] = [:]
    private var pendingTargetKeys: Set<String> = []
    private var pingTimer: DispatchSourceTimer?
    private var reconnectTimer: DispatchSourceTimer?
    private var pingSequence: UInt64 = 0
    private var isRunning: Bool = false
    private var isSleeping: Bool = false
    /// S1-21 fix: per-target auth failure tracking so a stray peer never blocks reconnect to healthy peers!
    private var authFailedTargetKeys: Set<String> = []
    private var reconnectBackoffIndex: Int = 0
    private let backoffSteps: [TimeInterval] = [0.5, 1.0, 2.0, 4.0, 6.0]

    private var rxPartDir: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll/IncomingParts", isDirectory: true)
    }

    private var rxReadyDir: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll/IncomingReady", isDirectory: true)
    }

    public init(localIdentity: PeerIdentity, config: LinkConfig) {
        self.localIdentity = localIdentity
        self.config = config
    }

    public var activeConnectionSummary: (peerID: String, interfaceName: String, tier: LinkTier)? {
        queue.sync {
            guard let peer = activePeer, peer.handshakeCompleted, let remote = peer.session?.remoteIdentity else { return nil }
            return (remote.peerID, peer.interfaceName, peer.linkTier)
        }
    }

    public func start() {
        queue.async { [weak self] in
            self?.startLocked(isColdStart: true)
        }
    }

    public func stop() {
        queue.async { [weak self] in
            self?.stopLocked()
        }
    }

    /// S0-03 fix: immediately cancels queued/in-flight clipboard transfers when user pauses sync!
    public func cancelPendingClipboardTransfers() {
        queue.async { [weak self] in
            guard let self, let peer = self.activePeer else { return }
            for item in peer.smallOutboundQueue where item.isClipboard { item.cleanup() }
            peer.smallOutboundQueue.removeAll { $0.isClipboard }
            for item in peer.largeOutboundQueue where item.isClipboard { item.cleanup() }
            peer.largeOutboundQueue.removeAll { $0.isClipboard }

            if let active = peer.activeSmallOutbound, active.isClipboard {
                let id = active.transferID
                peer.activeSmallOutbound = nil
                active.cleanup()
                self.sendCancelControlLocked(transferID: id, reason: "sync_paused", on: peer)
            }
            if let active = peer.activeLargeOutbound, active.isClipboard {
                let id = active.transferID
                peer.activeLargeOutbound = nil
                active.cleanup()
                self.sendCancelControlLocked(transferID: id, reason: "sync_paused", on: peer)
            }
        }
    }

    /// S0-03 fix: cancels only queued/in-flight concealed password transfers when user disables password sync!
    public func cancelConcealedClipboardTransfers() {
        queue.async { [weak self] in
            guard let self, let peer = self.activePeer else { return }
            for item in peer.smallOutboundQueue where item.isConcealed { item.cleanup() }
            peer.smallOutboundQueue.removeAll { $0.isConcealed }
            for item in peer.largeOutboundQueue where item.isConcealed { item.cleanup() }
            peer.largeOutboundQueue.removeAll { $0.isConcealed }
            if let active = peer.activeSmallOutbound, active.isConcealed {
                let id = active.transferID
                peer.activeSmallOutbound = nil
                active.cleanup()
                self.sendCancelControlLocked(transferID: id, reason: "concealed_disabled", on: peer)
            }
            if let active = peer.activeLargeOutbound, active.isConcealed {
                let id = active.transferID
                peer.activeLargeOutbound = nil
                active.cleanup()
                self.sendCancelControlLocked(transferID: id, reason: "concealed_disabled", on: peer)
            }
        }
    }

    public func handleSystemWillSleep() {
        queue.async { [weak self] in
            guard let self, self.isRunning else { return }
            self.isSleeping = true
            self.generation &+= 1
            self.pingTimer?.cancel()
            self.pingTimer = nil
            self.reconnectTimer?.cancel()
            self.reconnectTimer = nil
            self.pathMonitor?.cancel()
            self.pathMonitor = nil
            self.cancelAllPendingLocked()
            self.teardownActivePeerLocked()
            self.listener?.cancel()
            self.listener = nil
            self.browser?.cancel()
            self.browser = nil
            self.notifyState(.idle)
        }
    }

    public func handleSystemDidWake() {
        queue.async { [weak self] in
            guard let self else { return }
            self.isSleeping = false
            guard self.isRunning else { return }
            self.generation &+= 1
            self.authFailedTargetKeys.removeAll()
            self.reconnectBackoffIndex = 0
            self.teardownActivePeerLocked()
            self.cancelAllPendingLocked()
            // S1-07 fix: re-create NWPathMonitor with the new generation so wake path events work!
            self.startPathMonitorLocked()
            self.startListenerLocked()
            self.startBrowserLocked()
            self.startTimersLocked()
            self.scheduleReconnectAttemptLocked(delay: 0.5)
        }
    }

    public func updateConfig(_ newConfig: LinkConfig) {
        queue.async { [weak self] in
            guard let self else { return }
            let needsRestart = self.config != newConfig
            self.config = newConfig
            if needsRestart && self.isRunning && !self.isSleeping {
                self.stopLocked()
                self.startLocked(isColdStart: false)
            }
        }
    }

    public func reconnectNow() {
        queue.async { [weak self] in
            guard let self, self.isRunning, !self.isSleeping else { return }
            self.authFailedTargetKeys.removeAll()
            self.reconnectBackoffIndex = 0
            self.cancelAllPendingLocked()
            self.teardownActivePeerLocked()
            self.attemptOutboundConnectLocked()
        }
    }

    public func sendClipboard(offer: ClipOfferPayload, source: TransferSource, expectedPeerID: String? = nil) {
        queue.async { [weak self] in
            guard let self,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  let remotePeerID = peer.session?.remoteIdentity.peerID else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                return
            }
            // S0-09 fix: never deliver clipboard file archive to a different Mac if peer switched mid-pack!
            if let expectedPeerID, expectedPeerID != remotePeerID {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                return
            }
            // S1-03 fix: enforce total queued outbound byte budget (4 GiB)
            let queuedBytes = (peer.smallOutboundQueue + peer.largeOutboundQueue).reduce(UInt64(0)) { $0 + $1.source.byteCount }
            guard queuedBytes + source.byteCount <= 4 * 1024 * 1024 * 1024 else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                return
            }
            let transfer = OutboundStreamingTransfer(kind: .clipboard(offer), source: source, offerHLC: self.clock.tick())
            if transfer.isLargeStream {
                guard peer.largeOutboundQueue.count < MacLinkConstants.maxQueuedLargeTransfers else {
                    transfer.cleanup()
                    return
                }
                peer.largeOutboundQueue.append(transfer)
            } else {
                while peer.smallOutboundQueue.count >= MacLinkConstants.maxQueuedSmallTransfers {
                    peer.smallOutboundQueue.removeFirst().cleanup()
                }
                peer.smallOutboundQueue.append(transfer)
            }
            self.pumpOutboundLocked(on: peer)
        }
    }

    public func sendClipboard(offer: ClipOfferPayload, data: Data) {
        sendClipboard(offer: offer, source: .inline(data), expectedPeerID: nil)
    }

    /// S0-06 + S1-11 fix: verifies `expectedPeerID` matches active connection before queueing,
    /// invokes `onAllChunksSent` once bytes finish, and invokes `onTransferTerminated(false)` on mid-transfer abort!
    public func sendFileDrop(
        offer: FileDropOfferPayload,
        source: TransferSource,
        expectedPeerID: String? = nil,
        onQueued: @escaping @Sendable (Bool) -> Void,
        onAllChunksSent: (@Sendable () -> Void)? = nil,
        onTransferTerminated: (@Sendable (Bool) -> Void)? = nil
    ) {
        queue.async { [weak self] in
            guard let self,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  let remotePeerID = peer.session?.remoteIdentity.peerID else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onQueued(false)
                return
            }
            if let expectedPeerID, expectedPeerID != remotePeerID {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onQueued(false)
                return
            }
            let queuedBytes = (peer.smallOutboundQueue + peer.largeOutboundQueue).reduce(UInt64(0)) { $0 + $1.source.byteCount }
            guard peer.largeOutboundQueue.count < MacLinkConstants.maxQueuedLargeTransfers,
                  queuedBytes + source.byteCount <= 4 * 1024 * 1024 * 1024 else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onQueued(false)
                return
            }
            let transfer = OutboundStreamingTransfer(
                kind: .fileDrop(offer),
                source: source,
                offerHLC: self.clock.tick(),
                onAllChunksSent: onAllChunksSent,
                onTransferTerminated: onTransferTerminated
            )
            peer.largeOutboundQueue.append(transfer)
            onQueued(true)
            self.pumpOutboundLocked(on: peer)
        }
    }

    /// S0-09 fix: routes FileDropAck strictly to the original sender peerID so savedPath is NEVER leaked to a different Mac!
    public func sendFileDropAck(_ ack: FileDropAckPayload, targetPeerID: String? = nil) {
        queue.async { [weak self] in
            guard let self,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  let payload = try? JSONEncoder().encode(ack) else { return }
            if let targetPeerID, peer.session?.remoteIdentity.peerID != targetPeerID {
                return
            }
            self.enqueueControlFrameLocked(type: .fileDropAck, payload: payload, on: peer)
        }
    }

    public func sendPeerStatus(_ status: PeerStatusPayload) {
        queue.async { [weak self] in
            guard let self, let payload = try? JSONEncoder().encode(status) else { return }
            self.enqueueControlFrameLocked(type: .peerStatus, payload: payload)
        }
    }

    // MARK: - Lifecycle (must run on `queue`)

    private func startLocked(isColdStart: Bool) {
        guard !isRunning else { return }
        isRunning = true
        isSleeping = false
        authFailedTargetKeys.removeAll()
        generation &+= 1
        reconnectBackoffIndex = 0
        if isColdStart {
            cleanupOrphanedTempFiles()
        }

        guard !config.pairingCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            notifyState(.error("请先设置双方一致的配对码"))
            return
        }

        startPathMonitorLocked()
        startListenerLocked()
        startBrowserLocked()
        startTimersLocked()
        scheduleReconnectAttemptLocked(delay: 0.4)
    }

    private func stopLocked() {
        isRunning = false
        isSleeping = false
        generation &+= 1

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

        cancelAllPendingLocked()
        teardownActivePeerLocked()
        discoveredPeers.removeAll()
        delegate?.linkManager(self, didUpdateDiscoveredPeers: [])
        notifyState(.idle)
    }

    private func startPathMonitorLocked() {
        pathMonitor?.cancel()
        let currentGen = generation
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
            var map: [String: NWInterface] = [:]
            for iface in path.availableInterfaces {
                map[iface.name] = iface
            }
            let prevHasPinned = self.config.pinnedInterfaceName.flatMap { name in
                NetworkInterfaceInspector.activeInterfaces().first { $0.name == name }
            } != nil
            self.availableNWInterfaces = map
            if self.listener == nil && prevHasPinned {
                self.startListenerLocked()
                self.attemptOutboundConnectLocked()
            } else {
                self.evaluateMakeBeforeBreakUpgradeLocked()
            }
        }
        monitor.start(queue: queue)
        self.pathMonitor = monitor
    }

    /// Strictly pins an interface using `getifaddrs()` + `requiredLocalEndpoint` (works for non-gateway Thunderbolt `bridge0`!).
    /// Returns `nil` when user explicitly pinned an interface that is currently down (fixes S1-05 without breaking `bridge0`).
    private func makeParametersLocked(requiredInterfaceName: String?, localBindPort: UInt16? = nil) -> NWParameters? {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 10
        tcp.keepaliveInterval = 5
        tcp.keepaliveCount = 3

        let params = NWParameters(tls: nil, tcp: tcp)
        params.allowLocalEndpointReuse = true
        params.includePeerToPeer = false

        if let name = requiredInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            let liveIfaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)
            guard let matched = liveIfaces.first(where: { $0.name == name && !$0.isIPv6 })
                    ?? liveIfaces.first(where: { $0.name == name }) else {
                return nil
            }
            if let nwIface = availableNWInterfaces[name] {
                params.requiredInterface = nwIface
            }
            let portVal: NWEndpoint.Port = localBindPort.flatMap { NWEndpoint.Port(rawValue: $0) } ?? .any
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(matched.address), port: portVal)
        }
        return params
    }

    private func startListenerLocked() {
        listener?.cancel()
        listener = nil
        let currentGen = generation

        guard let port = NWEndpoint.Port(rawValue: config.listenPort) else {
            notifyState(.error("无效监听端口 \(config.listenPort)"))
            return
        }
        let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let explicitPin = (pinned?.isEmpty == false) ? pinned : nil

        guard let params = makeParametersLocked(requiredInterfaceName: explicitPin, localBindPort: config.listenPort) else {
            if activePeer == nil, let explicitPin {
                notifyState(.connecting("等待锁定网卡 \(explicitPin) 就绪…"))
            }
            return
        }

        do {
            // Note: when requiredLocalEndpoint already carries the port, NWListener(using: params) binds directly to it;
            // otherwise bind on all interfaces with explicit `on: port`.
            let newListener = (explicitPin != nil)
                ? try NWListener(using: params)
                : try NWListener(using: params, on: port)

            let txt = NWTXTRecord([
                "peerID": localIdentity.peerID,
                "name": localIdentity.deviceName,
                "ver": "\(MacLinkConstants.protocolVersion)",
            ])
            newListener.service = NWListener.Service(
                name: localIdentity.deviceName,
                type: MacLinkConstants.bonjourServiceType,
                domain: "local.",
                txtRecord: txt
            )

            newListener.stateUpdateHandler = { [weak self] state in
                guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
                switch state {
                case .ready:
                    if self.activePeer == nil && self.authFailedTargetKeys.isEmpty {
                        self.notifyState(.listening)
                    }
                case .failed(let err):
                    self.notifyState(.error("监听断开，正在自动恢复: \(err.localizedDescription)"))
                    self.queue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                        guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
                        self.startListenerLocked()
                    }
                default:
                    break
                }
            }

            newListener.newConnectionHandler = { [weak self] nwConn in
                guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else {
                    nwConn.cancel()
                    return
                }
                self.handleIncomingConnectionLocked(nwConn)
            }

            newListener.start(queue: queue)
            self.listener = newListener
        } catch {
            // S1-06 fix: retry listener creation on transient bind failure
            notifyState(.error("监听创建失败，3 秒后重试: \(error.localizedDescription)"))
            queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
                self.startListenerLocked()
            }
        }
    }

    private func startBrowserLocked() {
        browser?.cancel()
        browser = nil
        let currentGen = generation

        let params = NWParameters()
        params.includePeerToPeer = false
        let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(
            type: MacLinkConstants.bonjourServiceType,
            domain: "local."
        )
        let newBrowser = NWBrowser(for: descriptor, using: params)
        newBrowser.stateUpdateHandler = { [weak self] state in
            guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
            if case .failed = state {
                self.queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                    guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
                    self.startBrowserLocked()
                }
            }
        }
        newBrowser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
            var found: [String: (name: String, endpoint: NWEndpoint)] = [:]
            for result in results {
                var peerID: String?
                var peerName: String?
                if case .bonjour(let txt) = result.metadata {
                    peerID = txt["peerID"]
                    peerName = txt["name"]
                }
                if let pid = peerID, pid == self.localIdentity.peerID { continue }
                let key = peerID ?? result.endpoint.debugDescription
                let display = peerName ?? key
                found[key] = (display, result.endpoint)
            }
            self.discoveredPeers = found
            let list = found.map { DiscoveredPeerInfo(peerID: $0.key, deviceName: $0.value.name) }
                .sorted { $0.deviceName < $1.deviceName }
            self.delegate?.linkManager(self, didUpdateDiscoveredPeers: list)
            if self.activePeer == nil {
                self.attemptOutboundConnectLocked()
            }
        }
        newBrowser.start(queue: queue)
        self.browser = newBrowser
    }

    private func startTimersLocked() {
        pingTimer?.cancel()
        let currentGen = generation
        let ping = DispatchSource.makeTimerSource(queue: queue)
        ping.schedule(deadline: .now() + 4.0, repeating: 5.0)
        ping.setEventHandler { [weak self] in
            guard let self, self.generation == currentGen else { return }
            self.sendPingAndSweepStaleTransfersLocked()
        }
        ping.resume()
        self.pingTimer = ping

        reconnectTimer?.cancel()
        let reconnect = DispatchSource.makeTimerSource(queue: queue)
        reconnect.schedule(deadline: .now() + 3.0, repeating: 4.0)
        reconnect.setEventHandler { [weak self] in
            guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
            if self.activePeer == nil && self.pendingByID.isEmpty {
                self.attemptOutboundConnectLocked()
            }
        }
        reconnect.resume()
        self.reconnectTimer = reconnect
    }

    private func scheduleReconnectAttemptLocked(delay: TimeInterval) {
        let currentGen = generation
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self, self.isRunning, !self.isSleeping, self.generation == currentGen else { return }
            if self.activePeer == nil {
                self.attemptOutboundConnectLocked()
            }
        }
    }

    private func evaluateMakeBeforeBreakUpgradeLocked() {
        let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard pinned.isEmpty else { return }
        guard let active = activePeer, active.handshakeCompleted, active.linkTier > .thunderbolt else { return }
        guard !active.hasActiveTransfers else { return }

        let interfaces = NetworkInterfaceInspector.activeInterfaces()
        guard let best = interfaces.first, best.tier < active.linkTier else { return }

        let manualHost = config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualHost.isEmpty, let port = NWEndpoint.Port(rawValue: config.manualPeerPort) {
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(manualHost), port: port)
            dialOutboundLocked(
                endpoint: endpoint,
                label: "\(manualHost):\(config.manualPeerPort)",
                targetKey: "upgrade-manual:\(manualHost):\(config.manualPeerPort)",
                requiredInterfaceName: best.name,
                isUpgradeProbe: true
            )
        } else if let firstPeer = discoveredPeers.first {
            dialOutboundLocked(
                endpoint: firstPeer.value.endpoint,
                label: firstPeer.value.name,
                targetKey: "upgrade-bonjour:\(firstPeer.key):\(best.name)",
                requiredInterfaceName: best.name,
                isUpgradeProbe: true
            )
        }
    }

    // MARK: - Connection Establishment & Arbitration

    private func attemptOutboundConnectLocked() {
        guard isRunning, !isSleeping, activePeer == nil else { return }

        let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let explicitPin = (pinned?.isEmpty == false) ? pinned : nil
        if let explicitPin {
            let isUp = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true).contains { $0.name == explicitPin }
            if !isUp {
                notifyState(.connecting("等待锁定网卡 \(explicitPin) 就绪…"))
                return
            }
        }

        let manualHost = config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualHost.isEmpty, let port = NWEndpoint.Port(rawValue: config.manualPeerPort) {
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(manualHost), port: port)
            dialOutboundLocked(
                endpoint: endpoint,
                label: "\(manualHost):\(config.manualPeerPort)",
                targetKey: "manual:\(manualHost):\(config.manualPeerPort)",
                requiredInterfaceName: explicitPin,
                isUpgradeProbe: false
            )
            return
        }

        for (remotePeerID, info) in discoveredPeers {
            if remotePeerID == localIdentity.peerID { continue }
            if localIdentity.peerID < remotePeerID || remotePeerID.contains("bonjour") {
                dialOutboundLocked(
                    endpoint: info.endpoint,
                    label: info.name,
                    targetKey: "bonjour:\(remotePeerID)",
                    requiredInterfaceName: explicitPin,
                    isUpgradeProbe: false
                )
                return
            }
        }
    }

    private func dialOutboundLocked(
        endpoint: NWEndpoint,
        label: String,
        targetKey: String,
        requiredInterfaceName: String?,
        isUpgradeProbe: Bool
    ) {
        guard !pendingTargetKeys.contains(targetKey), !authFailedTargetKeys.contains(targetKey) else { return }
        guard let params = makeParametersLocked(requiredInterfaceName: requiredInterfaceName) else { return }
        pendingTargetKeys.insert(targetKey)

        let nwConn = NWConnection(to: endpoint, using: params)
        let peerConn = ActivePeerConnection(
            connection: nwConn,
            role: .client,
            generation: generation,
            targetKey: targetKey,
            isUpgradeProbe: isUpgradeProbe
        )
        pendingByID[peerConn.id] = peerConn
        if !isUpgradeProbe {
            notifyState(.connecting(label))
        }

        setupConnectionHandlersLocked(peerConn)
        startHandshakeDeadlineLocked(for: peerConn, timeoutSeconds: 6.0)
        nwConn.start(queue: queue)
    }

    private func handleIncomingConnectionLocked(_ nwConn: NWConnection) {
        let key = "inbound:\(UUID().uuidString)"
        let peerConn = ActivePeerConnection(
            connection: nwConn,
            role: .server,
            generation: generation,
            targetKey: key
        )
        pendingByID[peerConn.id] = peerConn
        setupConnectionHandlersLocked(peerConn)
        startHandshakeDeadlineLocked(for: peerConn, timeoutSeconds: 6.0)
        nwConn.start(queue: queue)
    }

    private func startHandshakeDeadlineLocked(for peerConn: ActivePeerConnection, timeoutSeconds: TimeInterval) {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + timeoutSeconds)
        timer.setEventHandler { [weak self, weak peerConn] in
            guard let self, let peerConn, !peerConn.handshakeCompleted else { return }
            self.dropConnectionLocked(peerConn, reason: "连接或握手超时")
        }
        timer.resume()
        peerConn.handshakeDeadlineTimer = timer
    }

    private func setupConnectionHandlersLocked(_ peerConn: ActivePeerConnection) {
        let connGen = peerConn.generation
        peerConn.connection.stateUpdateHandler = { [weak self, weak peerConn] state in
            guard let self, let peerConn, self.generation == connGen else { return }
            switch state {
            case .ready:
                self.updateInterfaceMetadataLocked(for: peerConn)
                if peerConn.role == .client {
                    self.sendClientHandshakeInitLocked(peerConn)
                }
                self.receiveLoopLocked(peerConn)
            case .waiting(let err):
                if !peerConn.isUpgradeProbe && self.activePeer == nil && !self.authFailedTargetKeys.contains(peerConn.targetKey) {
                    self.notifyState(.connecting("等待链路就绪 (\(err.localizedDescription))"))
                }
            case .failed(let err):
                self.dropConnectionLocked(peerConn, reason: err.localizedDescription)
            case .cancelled:
                self.dropConnectionLocked(peerConn, reason: nil)
            default:
                break
            }
        }
        peerConn.connection.viabilityUpdateHandler = { [weak self, weak peerConn] isViable in
            guard let self, let peerConn, self.generation == connGen else { return }
            if !isViable && peerConn.handshakeCompleted {
                self.dropConnectionLocked(peerConn, reason: "网络路径失效")
            }
        }
    }

    private func updateInterfaceMetadataLocked(for peerConn: ActivePeerConnection) {
        let inspected = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)

        if let path = peerConn.connection.currentPath,
           case .hostPort(let localHost, _) = path.localEndpoint {
            let rawHost = "\(localHost)".split(separator: "%").first.map(String.init) ?? ""
            if let matched = inspected.first(where: { $0.address == rawHost }) {
                peerConn.interfaceName = matched.name
                peerConn.linkTier = matched.tier
                return
            }
        }
        if let path = peerConn.connection.currentPath,
           let iface = path.availableInterfaces.first(where: { $0.type != .loopback && !$0.name.hasPrefix("lo") }) {
            peerConn.interfaceName = iface.name
            let match = inspected.first { $0.name == iface.name }
            peerConn.linkTier = match?.tier ?? NetworkInterfaceInspector.classify(name: iface.name)
            return
        }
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
            let wire = try FrameCodec.encodeWirePacket(body: FrameCodec.encodeEnvelope(frame))
            sendRawLocked(wire, on: peerConn, completion: nil)
        } catch {
            dropConnectionLocked(peerConn, reason: error.localizedDescription)
        }
    }

    private func receiveLoopLocked(_ peerConn: ActivePeerConnection) {
        let connGen = peerConn.generation
        peerConn.connection.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self, weak peerConn] content, _, isComplete, error in
            guard let self, let peerConn, self.generation == connGen else { return }
            if let data = content, !data.isEmpty {
                peerConn.lastInboundActivity = Date()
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
                if peerConn.session == nil {
                    try handleCleartextHandshakeBodyLocked(body, on: peerConn)
                } else {
                    guard let session = peerConn.session else {
                        throw MacLinkError.authenticationFailed
                    }
                    let frame = try session.decrypt(body)
                    _ = clock.merge(remote: frame.hlc)
                    try handleEncryptedFrameLocked(frame, on: peerConn)
                }
            }
        } catch let err as MacLinkError {
            if case .authenticationFailed = err {
                if !peerConn.targetKey.hasPrefix("inbound:") {
                    authFailedTargetKeys.insert(peerConn.targetKey)
                }
                if activePeer == nil {
                    notifyState(.authFailed("配对码校验失败，请核对两台 Mac 配对码一致"))
                }
            }
            dropConnectionLocked(peerConn, reason: err.localizedDescription)
        } catch {
            dropConnectionLocked(peerConn, reason: error.localizedDescription)
        }
    }

    private func handleCleartextHandshakeBodyLocked(_ body: Data, on peerConn: ActivePeerConnection) throws {
        let frame = try FrameCodec.decodeEnvelope(body)
        switch (peerConn.role, frame.type) {
        case (.server, .handshakeInit):
            let initMsg = try JSONDecoder().decode(HandshakeInitMessage.self, from: frame.payload)
            guard initMsg.identity.protocolVersion == MacLinkConstants.protocolVersion else {
                throw MacLinkError.unsupportedProtocolVersion(initMsg.identity.protocolVersion)
            }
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
            sendRawLocked(wire, on: peerConn, completion: nil)
            peerConn.session = session

        case (.client, .handshakeAccept):
            guard let privKey = peerConn.clientPrivateKey,
                  let clientNonce = peerConn.clientNonce else {
                throw MacLinkError.cryptoFailure("Missing client handshake state")
            }
            let acceptMsg = try JSONDecoder().decode(HandshakeAcceptMessage.self, from: frame.payload)
            guard acceptMsg.identity.protocolVersion == MacLinkConstants.protocolVersion else {
                throw MacLinkError.unsupportedProtocolVersion(acceptMsg.identity.protocolVersion)
            }
            let session = try PairingCrypto.finalizeClient(
                acceptMsg: acceptMsg,
                clientPrivateKey: privKey,
                clientNonce: clientNonce,
                pairingCode: config.pairingCode
            )
            peerConn.clientPrivateKey = nil
            peerConn.session = session

            let confirm = HandshakeConfirmPayload(peerID: localIdentity.peerID)
            let confirmBytes = try JSONEncoder().encode(confirm)
            let encFrame = WireFrame(type: .handshakeConfirm, hlc: clock.tick(), payload: confirmBytes)
            let encBody = try session.encrypt(encFrame)
            let wire = try FrameCodec.encodeWirePacket(body: encBody)
            sendRawLocked(wire, on: peerConn, completion: nil)

            peerConn.handshakeCompleted = true
            peerConn.handshakeDeadlineTimer?.cancel()
            peerConn.handshakeDeadlineTimer = nil
            promoteToActivePeerLocked(peerConn)

        default:
            throw MacLinkError.invalidPayload("Unexpected handshake frame type \(frame.type)")
        }
    }

    private func promoteToActivePeerLocked(_ peerConn: ActivePeerConnection) {
        pendingByID.removeValue(forKey: peerConn.id)
        pendingTargetKeys.remove(peerConn.targetKey)
        updateInterfaceMetadataLocked(for: peerConn)

        if let existing = activePeer, existing.id != peerConn.id,
           let existingRemote = existing.session?.remoteIdentity.peerID,
           let newRemote = peerConn.session?.remoteIdentity.peerID,
           existingRemote == newRemote {
            // S1-05 fix: BOTH sender and receiver protect in-flight transfers before swapping links!
            if existing.hasActiveTransfers {
                peerConn.cleanupAllTransfers()
                peerConn.connection.stateUpdateHandler = nil
                peerConn.connection.cancel()
                return
            }
            if peerConn.linkTier < existing.linkTier {
                existing.cleanupAllTransfers()
                existing.connection.stateUpdateHandler = nil
                existing.connection.cancel()
            } else if peerConn.linkTier > existing.linkTier {
                peerConn.cleanupAllTransfers()
                peerConn.connection.stateUpdateHandler = nil
                peerConn.connection.cancel()
                return
            } else {
                let keepNew = (localIdentity.peerID < newRemote) ? (peerConn.role == .client) : (peerConn.role == .server)
                if keepNew {
                    existing.cleanupAllTransfers()
                    existing.connection.stateUpdateHandler = nil
                    existing.connection.cancel()
                } else {
                    peerConn.cleanupAllTransfers()
                    peerConn.connection.stateUpdateHandler = nil
                    peerConn.connection.cancel()
                    return
                }
            }
        } else if let existing = activePeer, existing.id != peerConn.id {
            existing.cleanupAllTransfers()
            existing.connection.stateUpdateHandler = nil
            existing.connection.cancel()
        }

        authFailedTargetKeys.remove(peerConn.targetKey)
        activePeer = peerConn
        reconnectBackoffIndex = 0
        notifyActiveStateLocked(peerConn)
        sendPingAndSweepStaleTransfersLocked()
    }

    // MARK: - Encrypted Frame Dispatch

    private func handleEncryptedFrameLocked(_ frame: WireFrame, on peerConn: ActivePeerConnection) throws {
        // S1-12 fix: strictly block ANY business frame before handshakeConfirm completes!
        if !peerConn.handshakeCompleted {
            guard peerConn.role == .server, frame.type == .handshakeConfirm else {
                throw MacLinkError.authenticationFailed
            }
            let confirm = try JSONDecoder().decode(HandshakeConfirmPayload.self, from: frame.payload)
            guard confirm.protocolVersion == MacLinkConstants.protocolVersion,
                  confirm.peerID == peerConn.session?.remoteIdentity.peerID else {
                throw MacLinkError.authenticationFailed
            }
            peerConn.handshakeCompleted = true
            peerConn.handshakeDeadlineTimer?.cancel()
            peerConn.handshakeDeadlineTimer = nil
            promoteToActivePeerLocked(peerConn)
            return
        }

        switch frame.type {
        case .handshakeConfirm:
            break

        case .ping:
            if let ping = try? JSONDecoder().decode(PingPayload.self, from: frame.payload),
               let pongData = try? JSONEncoder().encode(ping) {
                enqueueControlFrameLocked(type: .pong, payload: pongData, on: peerConn)
            }

        case .pong:
            if let pong = try? JSONDecoder().decode(PingPayload.self, from: frame.payload),
               let sentNanos = peerConn.pendingPings.removeValue(forKey: pong.seq) {
                let elapsedNanos = DispatchTime.now().uptimeNanoseconds &- sentNanos
                peerConn.rttMs = Double(elapsedNanos) / 1_000_000.0
                notifyActiveStateLocked(peerConn)
            }

        case .clipOffer:
            guard let offer = try? JSONDecoder().decode(ClipOfferPayload.self, from: frame.payload) else { return }
            // S0-03 fix: never allow concealed file archives to touch disk!
            if offer.isConcealed && offer.kind == .files {
                return
            }
            let limit: UInt64
            let diskBacked: Bool
            switch offer.kind {
            case .text, .richText:
                limit = MacLinkConstants.maxTextBytes
                diskBacked = false
            case .image:
                limit = UInt64(MacLinkConstants.defaultMaxImageBytes)
                diskBacked = !offer.isConcealed && (offer.totalBytes > 4 * 1024 * 1024)
            case .files:
                limit = MacLinkConstants.maxArchiveWireBytes
                diskBacked = true
            }
            guard offer.totalBytes <= limit, peerConn.incomingTransfers.count < 6 else { return }
            if let rx = try? IncomingStreamingTransfer(
                transferID: offer.transferID,
                kind: .clipboard(offer, frame.hlc),
                expectedBytes: offer.totalBytes,
                expectedChunks: offer.chunkCount,
                expectedSHA256: offer.sha256,
                useDiskBacking: diskBacked,
                tempDirectory: rxPartDir
            ) {
                peerConn.incomingTransfers[offer.transferID] = rx
            }

        case .fileDropOffer:
            guard let offer = try? JSONDecoder().decode(FileDropOfferPayload.self, from: frame.payload) else { return }
            guard offer.totalBytes <= MacLinkConstants.maxArchiveWireBytes, peerConn.incomingTransfers.count < 6 else {
                sendFileDropAck(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "文件超过体积限制或并发队列已满"))
                return
            }
            do {
                let rx = try IncomingStreamingTransfer(
                    transferID: offer.transferID,
                    kind: .fileDrop(offer),
                    expectedBytes: offer.totalBytes,
                    expectedChunks: offer.chunkCount,
                    expectedSHA256: offer.sha256,
                    useDiskBacking: true,
                    tempDirectory: rxPartDir
                )
                peerConn.incomingTransfers[offer.transferID] = rx
            } catch {
                sendFileDropAck(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: error.localizedDescription))
            }

        case .clipChunk:
            guard let (transferID, index, chunkData) = try? FrameCodec.decodeChunkPayload(frame.payload),
                  let rx = peerConn.incomingTransfers[transferID] else {
                return
            }
            do {
                try rx.appendChunk(index: index, data: chunkData)
                if case .fileDrop = rx.kind, rx.nextChunkIndex >= rx.expectedChunks {
                    finalizeIncomingTransferLocked(transferID: transferID, commitSHA: nil, on: peerConn)
                }
            } catch {
                peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
                if case .fileDrop(let dropOffer) = rx.kind {
                    sendFileDropAck(FileDropAckPayload(transferID: dropOffer.transferID, succeeded: false, errorMessage: error.localizedDescription))
                }
            }

        case .clipCommit:
            guard let commit = try? JSONDecoder().decode(ClipCommitPayload.self, from: frame.payload) else { return }
            finalizeIncomingTransferLocked(transferID: commit.transferID, commitSHA: commit.sha256, on: peerConn)

        case .windowCredit:
            break

        case .transferCancel:
            if let cancel = try? JSONDecoder().decode(TransferCancelPayload.self, from: frame.payload) {
                peerConn.incomingTransfers.removeValue(forKey: cancel.transferID)?.abortAndCleanup()
            }

        case .fileDropAck:
            if let ack = try? JSONDecoder().decode(FileDropAckPayload.self, from: frame.payload) {
                delegate?.linkManager(self, didReceiveFileDropAck: ack)
            }

        case .peerStatus:
            if let status = try? JSONDecoder().decode(PeerStatusPayload.self, from: frame.payload) {
                delegate?.linkManager(self, didReceivePeerStatus: status)
            }

        case .controlReserved:
            break

        case .handshakeInit, .handshakeAccept:
            break
        }
    }

    private func finalizeIncomingTransferLocked(transferID: UUID, commitSHA: String?, on peerConn: ActivePeerConnection) {
        guard let rx = peerConn.incomingTransfers.removeValue(forKey: transferID) else { return }
        do {
            let source = try rx.finalize(commitSHA256: commitSHA, readyDirectory: rxReadyDir)
            switch rx.kind {
            case .clipboard(let offer, let hlc):
                delegate?.linkManager(self, didReceiveClipboard: ReceivedClipboardTransfer(offer: offer, hlc: hlc, payload: source))
            case .fileDrop(let offer):
                if case .file(let url, _, _) = source {
                    delegate?.linkManager(self, didReceiveFileDrop: ReceivedFileDrop(offer: offer, archiveURL: url))
                }
            }
        } catch {
            rx.abortAndCleanup()
            if case .fileDrop(let dropOffer) = rx.kind {
                sendFileDropAck(FileDropAckPayload(transferID: dropOffer.transferID, succeeded: false, errorMessage: error.localizedDescription))
            }
        }
    }

    // MARK: - Priority Control + Interleaved Small Clips + Backpressure Large Streams

    private func sendCancelControlLocked(transferID: UUID, reason: String, on peerConn: ActivePeerConnection) {
        let cancel = TransferCancelPayload(transferID: transferID, reason: reason)
        if let bytes = try? JSONEncoder().encode(cancel) {
            enqueueControlFrameLocked(type: .transferCancel, payload: bytes, on: peerConn)
        }
    }

    private func enqueueControlFrameLocked(
        type: FrameType,
        payload: Data,
        on explicitPeer: ActivePeerConnection? = nil
    ) {
        guard let peerConn = explicitPeer ?? activePeer, peerConn.session != nil else { return }
        peerConn.controlSendQueue.append((type, payload))
        pumpOutboundLocked(on: peerConn)
    }

    private func pumpOutboundLocked(on peerConn: ActivePeerConnection) {
        guard let session = peerConn.session else { return }

        // 1. Drain high-priority control frames FIRST (ping/pong/ACK/cancel never wait!)
        if !peerConn.controlSendInFlight, !peerConn.controlSendQueue.isEmpty {
            let item = peerConn.controlSendQueue.removeFirst()
            peerConn.controlSendInFlight = true
            do {
                let frame = WireFrame(type: item.type, hlc: clock.tick(), payload: item.payload)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(frame))
                sendRawLocked(wire, on: peerConn) { [weak self, weak peerConn] in
                    guard let self, let peerConn else { return }
                    peerConn.controlSendInFlight = false
                    self.pumpOutboundLocked(on: peerConn)
                }
            } catch {
                peerConn.controlSendInFlight = false
                dropConnectionLocked(peerConn, reason: error.localizedDescription)
                return
            }
        }

        // 2. S1-01 fix: Interleave short clipboard items IMMEDIATELY between chunks of any active large file!
        if peerConn.activeSmallOutbound == nil, !peerConn.smallOutboundQueue.isEmpty {
            peerConn.activeSmallOutbound = peerConn.smallOutboundQueue.removeFirst()
        }
        if let small = peerConn.activeSmallOutbound {
            pumpSingleTransferLocked(small, isSmallLane: true, session: session, on: peerConn)
        }

        // 3. Pump large streaming transfer with sliding 4-chunk (2 MiB) backpressure window
        if peerConn.activeLargeOutbound == nil, !peerConn.largeOutboundQueue.isEmpty {
            peerConn.activeLargeOutbound = peerConn.largeOutboundQueue.removeFirst()
        }
        if let large = peerConn.activeLargeOutbound {
            pumpSingleTransferLocked(large, isSmallLane: false, session: session, on: peerConn)
        }
    }

    private func pumpSingleTransferLocked(
        _ transfer: OutboundStreamingTransfer,
        isSmallLane: Bool,
        session: EncryptedSession,
        on peerConn: ActivePeerConnection
    ) {
        let clearSlot: () -> Void = {
            if isSmallLane {
                if peerConn.activeSmallOutbound === transfer { peerConn.activeSmallOutbound = nil }
            } else {
                if peerConn.activeLargeOutbound === transfer { peerConn.activeLargeOutbound = nil }
            }
        }

        // Offer frame
        if !transfer.offerSent {
            transfer.offerSent = true
            do {
                let offerFrameType: FrameType
                let offerData: Data
                switch transfer.kind {
                case .clipboard(let offer):
                    offerFrameType = .clipOffer
                    offerData = try JSONEncoder().encode(offer)
                case .fileDrop(let offer):
                    offerFrameType = .fileDropOffer
                    offerData = try JSONEncoder().encode(offer)
                }
                let frame = WireFrame(type: offerFrameType, hlc: transfer.offerHLC, payload: offerData)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(frame))
                transfer.inFlightChunks += 1
                sendRawLocked(wire, on: peerConn) { [weak self, weak peerConn, weak transfer] in
                    guard let self, let peerConn, let transfer else { return }
                    transfer.inFlightChunks = max(0, transfer.inFlightChunks - 1)
                    transfer.lastProgressAt = Date()
                    self.pumpOutboundLocked(on: peerConn)
                }
            } catch {
                // S1-19 fix: detach & cleanup BEFORE pumping next transfer!
                clearSlot()
                transfer.cleanup()
                pumpOutboundLocked(on: peerConn)
                return
            }
        }

        // Backpressure-bounded chunk loop (large lane yields immediately if control or small lane has work!)
        while transfer.nextChunkToSend < transfer.totalChunks
                && transfer.inFlightChunks < MacLinkConstants.maxInFlightChunks {
            if !peerConn.controlSendQueue.isEmpty { break }
            if !isSmallLane && (peerConn.activeSmallOutbound != nil || !peerConn.smallOutboundQueue.isEmpty) { break }

            let chunkIdx = transfer.nextChunkToSend
            do {
                let slice = try transfer.readNextChunkData()
                let chunkPayload = FrameCodec.encodeChunkPayload(transferID: transfer.transferID, chunkIndex: chunkIdx, data: slice)
                let frame = WireFrame(type: .clipChunk, hlc: clock.tick(), payload: chunkPayload)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(frame))

                transfer.nextChunkToSend &+= 1
                transfer.inFlightChunks += 1
                sendRawLocked(wire, on: peerConn) { [weak self, weak peerConn, weak transfer] in
                    guard let self, let peerConn, let transfer else { return }
                    transfer.inFlightChunks = max(0, transfer.inFlightChunks - 1)
                    transfer.lastProgressAt = Date()
                    self.pumpOutboundLocked(on: peerConn)
                }
            } catch {
                // S1-19 fix: clear slot and cleanup FIRST, then enqueue cancel control!
                let failedID = transfer.transferID
                clearSlot()
                transfer.cleanup()
                sendCancelControlLocked(transferID: failedID, reason: error.localizedDescription, on: peerConn)
                return
            }
        }

        // Commit / finalize
        if transfer.nextChunkToSend >= transfer.totalChunks && transfer.inFlightChunks == 0 && !transfer.commitSent {
            transfer.commitSent = true
            switch transfer.kind {
            case .clipboard(let offer):
                let commit = ClipCommitPayload(transferID: offer.transferID, sha256: offer.sha256)
                if let commitBytes = try? JSONEncoder().encode(commit),
                   let wire = try? FrameCodec.encodeWirePacket(body: try session.encrypt(WireFrame(type: .clipCommit, hlc: transfer.offerHLC, payload: commitBytes))) {
                    sendRawLocked(wire, on: peerConn) { [weak self, weak peerConn, weak transfer] in
                        if let transfer {
                            if isSmallLane, peerConn?.activeSmallOutbound === transfer { peerConn?.activeSmallOutbound = nil }
                            if !isSmallLane, peerConn?.activeLargeOutbound === transfer { peerConn?.activeLargeOutbound = nil }
                            transfer.cleanup(completedNormally: true)
                        }
                        if let self, let peerConn { self.pumpOutboundLocked(on: peerConn) }
                    }
                    return
                }
            case .fileDrop:
                transfer.onAllChunksSent?()
            }
            clearSlot()
            transfer.cleanup(completedNormally: true)
            pumpOutboundLocked(on: peerConn)
        }
    }

    private func sendRawLocked(_ wireData: Data, on peerConn: ActivePeerConnection, completion: (@Sendable () -> Void)?) {
        let connGen = peerConn.generation
        peerConn.connection.send(content: wireData, completion: .contentProcessed { [weak self, weak peerConn] error in
            guard let self, let peerConn, self.generation == connGen else { return }
            if let error {
                self.dropConnectionLocked(peerConn, reason: error.localizedDescription)
                return
            }
            // S1-15 fix: do NOT touch `lastInboundActivity` here — only real inbound peer bytes prove liveness!
            completion?()
        })
    }

    private func sendPingAndSweepStaleTransfersLocked() {
        guard let peerConn = activePeer, peerConn.handshakeCompleted else { return }
        let now = Date()

        let staleIDs = peerConn.incomingTransfers.compactMap { id, rx in
            now.timeIntervalSince(rx.lastActivityAt) > 45.0 ? id : nil
        }
        for id in staleIDs {
            peerConn.incomingTransfers.removeValue(forKey: id)?.abortAndCleanup()
        }

        // Prune aged unanswered pings & check true inbound liveness!
        if peerConn.pendingPings.count > 10 {
            let keepKeys = peerConn.pendingPings.keys.sorted().suffix(5)
            peerConn.pendingPings = peerConn.pendingPings.filter { keepKeys.contains($0.key) }
        }
        if now.timeIntervalSince(peerConn.lastInboundActivity) > 20.0 {
            dropConnectionLocked(peerConn, reason: "心跳超时（对端无响应）")
            return
        }
        pingSequence &+= 1
        let nowNanos = DispatchTime.now().uptimeNanoseconds
        peerConn.pendingPings[pingSequence] = nowNanos
        let ping = PingPayload(seq: pingSequence, sentAtNanos: nowNanos)
        if let payload = try? JSONEncoder().encode(ping) {
            enqueueControlFrameLocked(type: .ping, payload: payload, on: peerConn)
        }
    }

    private func dropConnectionLocked(_ peerConn: ActivePeerConnection, reason: String?) {
        pendingByID.removeValue(forKey: peerConn.id)
        pendingTargetKeys.remove(peerConn.targetKey)
        peerConn.cleanupAllTransfers()
        peerConn.connection.stateUpdateHandler = nil
        peerConn.connection.viabilityUpdateHandler = nil
        peerConn.connection.cancel()

        if activePeer?.id == peerConn.id {
            activePeer = nil
            if isRunning && !isSleeping {
                if authFailedTargetKeys.isEmpty {
                    notifyState(.listening)
                }
                let delay = backoffSteps[min(reconnectBackoffIndex, backoffSteps.count - 1)]
                reconnectBackoffIndex = min(reconnectBackoffIndex + 1, backoffSteps.count - 1)
                scheduleReconnectAttemptLocked(delay: delay)
            } else {
                notifyState(.idle)
            }
        } else if isRunning && !isSleeping && activePeer == nil && pendingByID.isEmpty {
            if authFailedTargetKeys.isEmpty {
                notifyState(.listening)
            }
        }
    }

    private func cancelAllPendingLocked() {
        for (_, conn) in pendingByID {
            conn.cleanupAllTransfers()
            conn.connection.stateUpdateHandler = nil
            conn.connection.viabilityUpdateHandler = nil
            conn.connection.cancel()
        }
        pendingByID.removeAll()
        pendingTargetKeys.removeAll()
    }

    private func teardownActivePeerLocked() {
        if let active = activePeer {
            active.cleanupAllTransfers()
            active.connection.stateUpdateHandler = nil
            active.connection.viabilityUpdateHandler = nil
            active.connection.cancel()
            activePeer = nil
        }
    }

    private func cleanupOrphanedTempFiles() {
        let fm = FileManager.default
        if let parts = try? fm.contentsOfDirectory(at: rxPartDir, includingPropertiesForKeys: nil) {
            for url in parts where url.pathExtension == "part" {
                try? fm.removeItem(at: url)
            }
        }
        // S1-18 fix: sweep orphaned IncomingReady archives left over after crashes (>1 hour old)
        let cutoff = Date().addingTimeInterval(-3600)
        if let ready = try? fm.contentsOfDirectory(at: rxReadyDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for url in ready {
                let mtime = (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                if mtime < cutoff {
                    try? fm.removeItem(at: url)
                }
            }
        }
    }

    private func notifyActiveStateLocked(_ peerConn: ActivePeerConnection) {
        guard let session = peerConn.session else { return }
        notifyState(
            .connected(
                peerID: session.remoteIdentity.peerID,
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
