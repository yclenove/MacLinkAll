// MacLinkAll - Zero-Dependency Self-Test & Real Cross-Mac Streaming Benchmark Suite (v0.1.6 / Protocol v3)
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import ImageIO
import MacLinkBridge
import MacLinkClipboard
import MacLinkContinuity
import MacLinkNetwork
import MacLinkProtocol
import Network
import UniformTypeIdentifiers

private struct TestFailure: Error, CustomStringConvertible {
    let message: String
    var description: String { message }
}

private func check(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
    if try !condition() {
        throw TestFailure(message: message)
    }
}

private func currentRSSMB() -> Double {
    var info = mach_task_basic_info()
    var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
    let kr = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: 1) {
            task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
        }
    }
    if kr == KERN_SUCCESS {
        return Double(info.resident_size) / (1024.0 * 1024.0)
    }
    return -1.0
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: T

    init(_ value: T) {
        self._value = value
    }

    var value: T {
        get { lock.withLock { _value } }
        set { lock.withLock { _value = newValue } }
    }

    func mutate(_ block: (inout T) -> Void) {
        lock.withLock { block(&_value) }
    }
}

private final class SyncCollector: LinkManagerDelegate, @unchecked Sendable {
    let clipSem = DispatchSemaphore(value: 0)
    let dropSem = DispatchSemaphore(value: 0)
    let ackSem = DispatchSemaphore(value: 0)
    let connectedSem = DispatchSemaphore(value: 0)
    let authFailSem = DispatchSemaphore(value: 0)
    let bridgeSem = DispatchSemaphore(value: 0)
    let peerStatusSem = DispatchSemaphore(value: 0)

    private let lock = NSLock()
    private var _clips: [(transfer: ReceivedClipboardTransfer, receivedAt: Date)] = []
    private var _drops: [(drop: ReceivedFileDrop, receivedAt: Date)] = []
    private var _acks: [FileDropAckPayload] = []
    private var _states: [ConnectionState] = []
    private var _bridgePayloads: [(payload: Data, peerID: String)] = []
    private var _peerStatuses: [(status: PeerStatusPayload, peerID: String)] = []
    private var _connected = false
    private var _lastConnectedPeerID = ""
    private var _lastRTT: Double?
    private var _lastInterface = ""
    private var _lastTier: LinkTier = .other
    var postUnpackAckManager: LinkManager?
    var unpackRoot: URL?
    var retainLeases: Bool = false
    var onClipReceived: (@Sendable (ReceivedClipboardTransfer) -> Void)?
    var lastUnpackOK: Bool { lock.withLock { _lastUnpackOK } }
    private var _lastUnpackOK = false

    var clips: [(transfer: ReceivedClipboardTransfer, receivedAt: Date)] { lock.withLock { _clips } }
    var drops: [(drop: ReceivedFileDrop, receivedAt: Date)] { lock.withLock { _drops } }
    var acks: [FileDropAckPayload] { lock.withLock { _acks } }
    var states: [ConnectionState] { lock.withLock { _states } }
    var bridgePayloads: [(payload: Data, peerID: String)] { lock.withLock { _bridgePayloads } }
    var peerStatuses: [(status: PeerStatusPayload, peerID: String)] { lock.withLock { _peerStatuses } }
    var isConnected: Bool { lock.withLock { _connected } }
    var lastConnectedPeerID: String { lock.withLock { _lastConnectedPeerID } }
    var lastRTT: Double? { lock.withLock { _lastRTT } }
    var lastInterface: String { lock.withLock { _lastInterface } }
    var lastTier: LinkTier { lock.withLock { _lastTier } }

    func releaseAllClipLeases() {
        let items = lock.withLock { _clips }
        for entry in items {
            entry.transfer.memoryLease?.release()
            entry.transfer.readyFileLease?.release()
        }
    }

    func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState) {
        lock.withLock { _states.append(state) }
        if case .connected(let pid, _, let iface, let tier, let rtt) = state {
            let signal = lock.withLock { () -> Bool in
                let was = _connected
                _connected = true
                _lastConnectedPeerID = pid
                _lastInterface = iface
                _lastTier = tier
                if let rtt { _lastRTT = rtt }
                return !was
            }
            if signal { connectedSem.signal() }
        } else if case .authFailed = state {
            authFailSem.signal()
        }
    }

    func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer) {
        if let hook = onClipReceived {
            lock.withLock { _clips.append((transfer, Date())) }
            hook(transfer)
            clipSem.signal()
            return
        }
        if !retainLeases {
            transfer.memoryLease?.release()
            transfer.readyFileLease?.release()
        }
        lock.withLock { _clips.append((transfer, Date())) }
        clipSem.signal()
    }

    func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop) {
        lock.withLock { _drops.append((drop, Date())) }
        if let mgr = postUnpackAckManager, let root = unpackRoot {
            let dest = root.appendingPathComponent("unpacked-\(drop.offer.transferID.uuidString)", isDirectory: true)
            defer { drop.readyFileLease?.release() }
            do {
                _ = try DirectoryArchive.unpackFromFile(
                    archiveURL: drop.archiveURL,
                    expectedSHA256: drop.offer.sha256,
                    to: dest
                )
                lock.withLock { _lastUnpackOK = true }
                mgr.sendFileDropAck(
                    FileDropAckPayload(transferID: drop.offer.transferID, succeeded: true, savedPath: dest.path),
                    targetPeerID: drop.authenticatedPeerID
                )
            } catch {
                lock.withLock { _lastUnpackOK = false }
                mgr.sendFileDropAck(
                    FileDropAckPayload(transferID: drop.offer.transferID, succeeded: false, errorMessage: error.localizedDescription),
                    targetPeerID: drop.authenticatedPeerID
                )
            }
        } else if !retainLeases {
            drop.readyFileLease?.release()
        }
        dropSem.signal()
    }

    func linkManager(_ manager: LinkManager, didReceiveFileDropAck ack: FileDropAckPayload) {
        lock.withLock { _acks.append(ack) }
        ackSem.signal()
    }

    func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload, fromPeerID peerID: String) {
        lock.withLock { _peerStatuses.append((status, peerID)) }
        peerStatusSem.signal()
    }

    func linkManager(_ manager: LinkManager, didReceiveControlBridgePayload payload: Data, fromPeerID peerID: String) {
        lock.withLock { _bridgePayloads.append((payload, peerID)) }
        bridgeSem.signal()
    }
}

private final class MockControlBridgeDriver: ControlBridgeDriver, @unchecked Sendable {
    private let lock = NSLock()
    private var _isAccessibilityTrusted: Bool = true
    private var _isMultitouchAvailable: Bool = true
    private var _isCapsLockActive: Bool = false
    private var _receiverHardwareStatus = BridgeHardwareStatus(
        connected: true,
        serial: "MACLINK_S3_V2",
        mtDriverReady: true,
        keyboardReady: true,
        firmwareVersion: "v0.2"
    )
    private var _mockLocation = CGPoint(x: 500, y: 400)
    private var _mockBounds = CGRect(x: 0, y: 0, width: 1920, height: 1080)

    var isAccessibilityTrusted: Bool {
        get { lock.withLock { _isAccessibilityTrusted } }
        set { lock.withLock { _isAccessibilityTrusted = newValue } }
    }
    var isMultitouchAvailable: Bool {
        get { lock.withLock { _isMultitouchAvailable } }
        set { lock.withLock { _isMultitouchAvailable = newValue } }
    }
    var isCapsLockActive: Bool {
        get { lock.withLock { _isCapsLockActive } }
        set { lock.withLock { _isCapsLockActive = newValue } }
    }
    var receiverHardwareStatus: BridgeHardwareStatus {
        get { lock.withLock { _receiverHardwareStatus } }
        set { lock.withLock { _receiverHardwareStatus = newValue } }
    }
    var mockLocation: CGPoint {
        get { lock.withLock { _mockLocation } }
        set { lock.withLock { _mockLocation = newValue } }
    }
    var mockBounds: CGRect {
        get { lock.withLock { _mockBounds } }
        set { lock.withLock { _mockBounds = newValue } }
    }
    var captureActive = false
    var captureStartCount = 0
    var restoreCursorCount = 0
    var multitouchActive = false
    var warpedPoints: [CGPoint] = []
    var sentMouse: [(UInt8, Int16, Int16, Int8)] = []
    var sentMultiTouch: [(UInt8, UInt8, [BridgeTouchPoint])] = []
    var sentKeyboard: [(UInt8, [UInt8])] = []
    var sentConsumer: [UInt16] = []
    var keepaliveCount = 0
    var releaseAllCount = 0
    var edgeMonitorReturnEdge: ScreenEdge?
    private var multitouchCallback: (@Sendable ([BridgeTouchPoint]) -> Void)?

    func currentCursorLocation() -> CGPoint? { lock.withLock { _mockLocation } }
    func displayBounds(containing point: CGPoint) -> CGRect { lock.withLock { _mockBounds } }
    func warpCursor(to point: CGPoint) { lock.withLock { warpedPoints.append(point); _mockLocation = point } }

    func startCapture(onEvent: @escaping @Sendable (CapturedBridgeInputEvent) -> Bool) -> Bool {
        lock.withLock {
            guard _isAccessibilityTrusted else { return false }
            captureActive = true
            captureStartCount += 1
            return true
        }
    }

    func stopCaptureAndRestoreCursor() {
        lock.withLock {
            captureActive = false
            restoreCursorCount += 1
        }
    }

    func startMultitouch(onFrame: @escaping @Sendable ([BridgeTouchPoint]) -> Void) -> Bool {
        lock.withLock {
            multitouchActive = true
            multitouchCallback = onFrame
            return true
        }
    }

    func stopMultitouch() {
        lock.withLock {
            multitouchActive = false
            multitouchCallback = nil
        }
    }

    func injectMultitouch(_ fingers: [BridgeTouchPoint]) {
        let cb = lock.withLock { multitouchCallback }
        cb?(fingers)
    }

    func startHardware(onStatus: @escaping @Sendable (BridgeHardwareStatus) -> Void) {
        onStatus(receiverHardwareStatus)
    }

    func stopHardware() {}
    func refreshHardwareNow() {}
    func sendHardwareMouse(buttons: UInt8, dx: Int16, dy: Int16, wheelV: Int8) { lock.withLock { sentMouse.append((buttons, dx, dy, wheelV)) } }
    func sendHardwareMultiTouch(buttons: UInt8, flags: UInt8, fingers: [BridgeTouchPoint]) { lock.withLock { sentMultiTouch.append((buttons, flags, fingers)) } }
    func sendHardwareKeyboard(modifiers: UInt8, keycodes: [UInt8]) { lock.withLock { sentKeyboard.append((modifiers, keycodes)) } }
    func sendHardwareConsumerKey(usage: UInt16) { lock.withLock { sentConsumer.append(usage) } }
    func sendHardwareKeepalive() { lock.withLock { keepaliveCount += 1 } }
    func sendHardwareReleaseAll() { lock.withLock { releaseAllCount += 1 } }
    func startReceiverEdgeMonitor(returnEdge: ScreenEdge, onReturn: @escaping @Sendable (ScreenEdge, UInt16) -> Void) { lock.withLock { edgeMonitorReturnEdge = returnEdge } }
    func stopReceiverEdgeMonitor() { lock.withLock { edgeMonitorReturnEdge = nil } }

    var snapshot: (captureActive: Bool, restoreCursorCount: Int, releaseAllCount: Int, multitouchActive: Bool, warped: [CGPoint], mouseCount: Int, touchCount: Int, keyCount: Int) {
        lock.withLock {
            (captureActive, restoreCursorCount, releaseAllCount, multitouchActive, warpedPoints, sentMouse.count, sentMultiTouch.count, sentKeyboard.count)
        }
    }
}

private func makeSyntheticTIFF(width: Int = 96, height: Int = 64, noisy: Bool = false) throws -> Data {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bytesPerRow = width * 4
    var pixels = [UInt8](repeating: 0, count: bytesPerRow * height)
    if noisy {
        var x: UInt64 = 0x9E3779B97F4A7C15
        for i in stride(from: 0, to: pixels.count, by: 4) {
            x ^= x >> 12
            x ^= x << 25
            x ^= x >> 27
            let v = x &* 0x2545F4914F6CDD1D
            pixels[i] = UInt8((v >> 0) & 0xFF)
            pixels[i + 1] = UInt8((v >> 8) & 0xFF)
            pixels[i + 2] = UInt8((v >> 16) & 0xFF)
            pixels[i + 3] = 255
        }
    } else {
        for i in stride(from: 0, to: pixels.count, by: 4) {
            pixels[i] = 38
            pixels[i + 1] = 166
            pixels[i + 2] = 235
            pixels[i + 3] = 255
        }
    }
    let img: CGImage? = pixels.withUnsafeMutableBytes { buf in
        guard let ctx = CGContext(
            data: buf.baseAddress,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: bytesPerRow,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else { return nil }
        return ctx.makeImage()
    }
    guard let img else { throw TestFailure(message: "Failed to make CGImage") }
    let out = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(out, UTType.tiff.identifier as CFString, 1, nil) else {
        throw TestFailure(message: "Failed to create TIFF destination")
    }
    CGImageDestinationAddImage(dest, img, nil)
    guard CGImageDestinationFinalize(dest) else { throw TestFailure(message: "Failed to finalize TIFF") }
    return out as Data
}

private func makeCryptoIdentity(name: String, seed: String? = nil) -> (PeerIdentity, Curve25519.Signing.PrivateKey) {
    let key: Curve25519.Signing.PrivateKey
    if let seed {
        let raw = Data(SHA256.hash(data: Data(seed.utf8)))
        key = try! Curve25519.Signing.PrivateKey(rawRepresentation: raw)
    } else {
        key = PairingCrypto.generateDeviceSigningKey()
    }
    let pub = key.publicKey.rawRepresentation
    let pid = PairingCrypto.peerID(fromIdentityPublicKey: pub)
    return (PeerIdentity(peerID: pid, deviceName: name, osVersion: "macOS", identityPublicKey: pub), key)
}

private func makeSortedCryptoPair(lowName: String, highName: String) -> ((PeerIdentity, Curve25519.Signing.PrivateKey), (PeerIdentity, Curve25519.Signing.PrivateKey)) {
    let a = makeCryptoIdentity(name: lowName)
    let b = makeCryptoIdentity(name: highName)
    return a.0.peerID < b.0.peerID ? (a, b) : (b, a)
}

private func pumpMainRunLoop(until condition: @MainActor () -> Bool, timeout: TimeInterval) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if MainActor.assumeIsolated(condition) { return true }
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    }
    return MainActor.assumeIsolated(condition)
}

/// N10: Safe benchmark CLI argument parser (rejects non-numeric, port 0, port 65535 on client, negative/zero/huge sizeMB).
private func parseServerBenchArgs(_ portStr: String) -> UInt16? {
    guard let p = UInt16(portStr), p >= 1 else { return nil }
    return p
}

private func parseClientBenchArgs(portStr: String, sizeStr: String) -> (port: UInt16, sizeMB: Int)? {
    guard let p = UInt16(portStr), p >= 1, p < UInt16.max else { return nil }
    // H04 fix: Align max benchmark payload size directly with actual default archive limit (2048 MiB)!
    let maxMB = Int(MacLinkConstants.defaultMaxArchivePayloadBytes / (1024 * 1024))
    guard let s = Int(sizeStr), s > 0, s <= maxMB else { return nil }
    return (p, s)
}

private func makeSyntheticJPEG(width: Int = 64, height: Int = 48) throws -> Data {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    var pixels = [UInt8](repeating: 180, count: width * height * 4)
    let img: CGImage? = pixels.withUnsafeMutableBytes { buf in
        guard let ctx = CGContext(
            data: buf.baseAddress,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: width * 4,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else { return nil }
        return ctx.makeImage()
    }
    guard let img else { throw TestFailure(message: "Failed to make CGImage for JPEG") }
    let out = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else {
        throw TestFailure(message: "Failed to create JPEG destination")
    }
    CGImageDestinationAddImage(dest, img, nil)
    guard CGImageDestinationFinalize(dest) else { throw TestFailure(message: "Failed to finalize JPEG") }
    return out as Data
}

private func startAndWaitListenerReady(_ listener: NWListener, queue: DispatchQueue, timeout: TimeInterval = 5.0) throws {
    final class ListenerStateLatch: @unchecked Sendable {
        private let lock = NSLock()
        private var signaled = false
        private var err: String?

        func complete(error: String? = nil) -> Bool {
            lock.withLock {
                guard !signaled else { return false }
                signaled = true
                err = error
                return true
            }
        }

        var errorMessage: String? { lock.withLock { err } }
    }

    let sem = DispatchSemaphore(value: 0)
    let latch = ListenerStateLatch()
    listener.stateUpdateHandler = { state in
        switch state {
        case .ready:
            if latch.complete(error: nil) { sem.signal() }
        case .failed(let err):
            if latch.complete(error: err.localizedDescription) { sem.signal() }
        case .cancelled:
            if latch.complete(error: "cancelled") { sem.signal() }
        default:
            break
        }
    }
    listener.start(queue: queue)
    guard sem.wait(timeout: .now() + timeout) == .success else {
        listener.cancel()
        throw TestFailure(message: "Test NWListener failed to become ready within \(timeout)s")
    }
    if let err = latch.errorMessage {
        listener.cancel()
        throw TestFailure(message: "Test NWListener failed: \(err)")
    }
}

/// Helper raw Protocol-v3 TCP peer for deterministic F07/F08/F09/F16/N07 state-machine tests.
private final class RawV3TestPeerSession: @unchecked Sendable {
    let conn: NWConnection
    let buffer = StreamFrameBuffer()
    let clock = HybridLogicalClock()
    var session: EncryptedSession?
    let onEncryptedFrame: @Sendable (RawV3TestPeerSession, WireFrame) -> Void
    let onClosed: (@Sendable () -> Void)?
    let onPeerHalfClose: (@Sendable () -> Void)?
    private let queue: DispatchQueue
    private let serverIdentity: PeerIdentity
    private let serverKey: Curve25519.Signing.PrivateKey
    private let pairingCode: String
    private let holdUpgradeConfirm: Bool
    private let sendPingInsteadOfUpgradeConfirm: Bool
    private let ignorePeerHalfClose: Bool
    private let lock = NSLock()
    /// S2-2: Strictly serializes counter assignment, AES-GCM encryption, and `NWConnection.send` across caller threads
    /// so concurrent `main` vs `q` sends can never invert frame counters (`replayDetected`).
    private let sendLock = NSLock()
    private var heldUpgradeConfirm: HandshakeConfirmPayload?
    private var isClosed = false

    init(
        conn: NWConnection,
        queue: DispatchQueue,
        serverIdentity: PeerIdentity,
        serverKey: Curve25519.Signing.PrivateKey,
        pairingCode: String,
        holdUpgradeConfirm: Bool = false,
        sendPingInsteadOfUpgradeConfirm: Bool = false,
        ignorePeerHalfClose: Bool = false,
        onEncryptedFrame: @escaping @Sendable (RawV3TestPeerSession, WireFrame) -> Void,
        onClosed: (@Sendable () -> Void)? = nil,
        onPeerHalfClose: (@Sendable () -> Void)? = nil
    ) {
        self.conn = conn
        self.queue = queue
        self.serverIdentity = serverIdentity
        self.serverKey = serverKey
        self.pairingCode = pairingCode
        self.holdUpgradeConfirm = holdUpgradeConfirm
        self.sendPingInsteadOfUpgradeConfirm = sendPingInsteadOfUpgradeConfirm
        self.ignorePeerHalfClose = ignorePeerHalfClose
        self.onEncryptedFrame = onEncryptedFrame
        self.onClosed = onClosed
        self.onPeerHalfClose = onPeerHalfClose
    }

    var isClosedFlag: Bool {
        lock.withLock { isClosed }
    }

    var capturedUpgradeConfirm: HandshakeConfirmPayload? {
        lock.withLock { heldUpgradeConfirm }
    }

    func start() {
        conn.start(queue: queue)
        receiveLoop()
    }

    func sendEncrypted(type: FrameType, payload: Data, completion: (@Sendable (NWError?) -> Void)? = nil) {
        guard let sess = lock.withLock({ session }) else {
            print("[RawV3TestPeerSession] sendEncrypted skipped: session is nil")
            completion?(.posix(.ENOTCONN))
            return
        }
        sendLock.lock()
        let frame = WireFrame(type: type, hlc: clock.tick(), payload: payload)
        guard let body = try? sess.encrypt(frame),
              let wire = try? FrameCodec.encodeWirePacket(body: body) else {
            sendLock.unlock()
            print("[RawV3TestPeerSession] sendEncrypted skipped: encrypt failed")
            completion?(.posix(.EINVAL))
            return
        }
        conn.send(content: wire, completion: .contentProcessed { err in
            if let err { print("[RawV3TestPeerSession] sendEncrypted error: \(err)") }
            completion?(err)
        })
        sendLock.unlock()
    }

    func sendHalfClose() {
        sendLock.lock()
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
        sendLock.unlock()
    }

    func sendUpgradeConfirm(upgradeID: UUID, isUpgradeProbe: Bool = true) {
        let ack = HandshakeConfirmPayload(peerID: serverIdentity.peerID, isUpgradeProbe: isUpgradeProbe, upgradeID: upgradeID)
        if let bytes = try? JSONEncoder().encode(ack) {
            sendEncrypted(type: .handshakeConfirm, payload: bytes)
        }
    }

    func close() {
        lock.withLock { isClosed = true }
        conn.cancel()
    }

    private func receiveLoop() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                do {
                    let bodies = try self.buffer.append(data)
                    for body in bodies {
                        try self.handleBody(body)
                    }
                } catch {
                    self.close()
                    self.onClosed?()
                    return
                }
            }
            if isComplete || err != nil {
                if isComplete && err == nil {
                    self.onPeerHalfClose?()
                }
                if err != nil || !self.ignorePeerHalfClose {
                    self.close()
                    self.onClosed?()
                }
                return
            }
            if !self.lock.withLock({ self.isClosed }) {
                self.receiveLoop()
            }
        }
    }

    private func handleBody(_ body: Data) throws {
        if let sess = lock.withLock({ session }) {
            let frame = try sess.decrypt(body)
            if frame.type == .handshakeConfirm,
               let confirm = try? JSONDecoder().decode(HandshakeConfirmPayload.self, from: frame.payload),
               confirm.isUpgradeProbe == true {
                lock.withLock { heldUpgradeConfirm = confirm }
                if sendPingInsteadOfUpgradeConfirm {
                    let ping = PingPayload(seq: 1, sentAtNanos: 1)
                    if let pData = try? JSONEncoder().encode(ping) {
                        sendEncrypted(type: .ping, payload: pData)
                    }
                    onEncryptedFrame(self, frame)
                    return
                }
                if !holdUpgradeConfirm, let txID = confirm.upgradeID {
                    sendUpgradeConfirm(upgradeID: txID)
                }
                onEncryptedFrame(self, frame)
                return
            }
            onEncryptedFrame(self, frame)
            return
        }

        let frame = try FrameCodec.decodeEnvelope(body)
        guard frame.type == .handshakeInit else { throw MacLinkError.invalidPayload("expected init") }
        let initMsg = try JSONDecoder().decode(HandshakeInitMessage.self, from: frame.payload)
        let (acceptMsg, sess) = try PairingCrypto.acceptClientInit(
            initMsg,
            serverIdentity: serverIdentity,
            pairingCode: pairingCode,
            serverSigningKey: serverKey
        )
        let payload = try JSONEncoder().encode(acceptMsg)
        let wire = try FrameCodec.encodeWirePacket(body: FrameCodec.encodeEnvelope(WireFrame(type: .handshakeAccept, hlc: clock.tick(), payload: payload)))
        lock.withLock { session = sess }
        conn.send(content: wire, completion: .contentProcessed { _ in })
    }
}

@main
struct MacLinkSelftestMain {
    static func main() {
        let args = CommandLine.arguments
        let code: Int32
        if args.count == 1 {
            code = runLocalUnitSuite()
        } else if args[1] == "--stream-bench-server" {
            guard (args.count == 4 || args.count == 5),
                  let port = parseServerBenchArgs(args[2]),
                  PairingCrypto.isValidPairingCode(args[3]) else {
                print("STREAM_SERVER_ERR invalid_args (usage: --stream-bench-server PORT PAIRING_CODE [IFACE], non-empty pairingCode required)")
                Foundation.exit(2)
            }
            let pairing = PairingCrypto.normalizedPairingCode(args[3])
            let iface = args.count >= 5 ? args[4] : nil
            code = runStreamBenchServer(port: port, code: pairing, pinnedInterface: iface)
        } else if args[1] == "--stream-bench-client" {
            guard (args.count == 6 || args.count == 7),
                  !args[2].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let parsed = parseClientBenchArgs(portStr: args[3], sizeStr: args[5]),
                  PairingCrypto.isValidPairingCode(args[4]) else {
                print("STREAM_CLIENT_ERR invalid_args (host & pairingCode required, port must be 1..65534, sizeMB must be 1..2048)")
                Foundation.exit(2)
            }
            let host = args[2].trimmingCharacters(in: .whitespacesAndNewlines)
            let pairing = PairingCrypto.normalizedPairingCode(args[4])
            let iface = args.count >= 7 ? args[6] : nil
            code = runStreamBenchClient(host: host, port: parsed.port, code: pairing, sizeMB: parsed.sizeMB, pinnedInterface: iface)
        } else {
            // Q02 + E02 fix: Reject unknown flags cleanly without echoing subsequent args (which may contain a pairing code)!
            print("SELFTEST_CLI_ERR unknown_command: \(args[1]) (argc=\(args.count - 1))")
            Foundation.exit(2)
        }
        if code != 0 {
            Foundation.exit(code)
        }
    }

    private static func runStreamBenchServer(port: UInt16, code: String, pinnedInterface: String?) -> Int32 {
        let fm = FileManager.default
        let unpackRoot = fm.temporaryDirectory.appendingPathComponent("mla-bench-srv-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: unpackRoot) }

        let (srvID, srvKey) = makeCryptoIdentity(name: Host.current().localizedName ?? "Server", seed: "maclinkall-bench-server-v3")
        let server = LinkManager(
            localIdentity: srvID,
            config: LinkConfig(listenPort: port, pairingCode: code, pinnedInterfaceName: pinnedInterface),
            deviceSigningKey: srvKey
        )
        defer { server.stop() }
        let col = SyncCollector()
        col.postUnpackAckManager = server
        col.unpackRoot = unpackRoot
        server.delegate = col
        server.start()
        let baselineRSS = currentRSSMB()
        print(String(format: "STREAM_SERVER_READY port=%d peer=%@ iface=%@ baseline_rss_mb=%.1f", port, srvID.peerID, pinnedInterface ?? "auto", baselineRSS))
        fflush(stdout)

        guard col.connectedSem.wait(timeout: .now() + 25.0) == .success else {
            print("STREAM_SERVER_ERR handshake_timeout")
            return 1
        }

        let t0 = Date()
        guard col.clipSem.wait(timeout: .now() + 30.0) == .success else {
            print("STREAM_SERVER_ERR clip_timeout")
            return 1
        }
        let clipArrivedSec = Date().timeIntervalSince(t0)

        guard col.dropSem.wait(timeout: .now() + 90.0) == .success else {
            print("STREAM_SERVER_ERR drop_timeout")
            return 1
        }
        let totalUnpackAckSec = Date().timeIntervalSince(t0)
        let rss = currentRSSMB()

        var exitCode: Int32 = 0
        if let entry = col.drops.last {
            let drop = entry.drop
            let unpackOK = col.lastUnpackOK
            let clipBeforeDropDone = (col.clips.last?.receivedAt ?? .distantFuture) < entry.receivedAt
            try? fm.removeItem(at: drop.archiveURL)
            drop.readyFileLease?.release()
            let mbps = (Double(drop.offer.totalBytes) / (1024.0 * 1024.0)) / max(totalUnpackAckSec, 0.001)
            print(String(
                format: "STREAM_SERVER_DROP_POST_UNPACK_ACK bytes=%llu unpack_sha256_ok=%@ clip_interleaved_before_drop=%@ clip_at_s=%.3f total_unpack_ack_s=%.2f speed_mb_s=%.1f rss_mb=%.1f iface=%@ tier=%@",
                drop.offer.totalBytes,
                "\(unpackOK)",
                "\(clipBeforeDropDone)",
                clipArrivedSec,
                totalUnpackAckSec,
                mbps,
                rss,
                col.lastInterface,
                col.lastTier.chineseLabel
            ))
            fflush(stdout)
            if !unpackOK { exitCode = 1 }
        } else {
            exitCode = 1
        }
        Thread.sleep(forTimeInterval: 0.4)
        print("STREAM_SERVER_DONE")
        return exitCode
    }

    private static func runStreamBenchClient(host: String, port: UInt16, code: String, sizeMB: Int, pinnedInterface: String?) -> Int32 {
        let fm = FileManager.default
        let tmpDir = fm.temporaryDirectory.appendingPathComponent("mla-stream-src-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tmpDir) }

        do {
            try fm.createDirectory(at: tmpDir.appendingPathComponent("大文件压测包/空目录"), withIntermediateDirectories: true)
            let bigFile = tmpDir.appendingPathComponent("大文件压测包/payload-\(sizeMB)MB.bin")
            guard fm.createFile(atPath: bigFile.path, contents: nil) else {
                print("STREAM_CLIENT_ERR create_file_failed")
                return 1
            }
            let fh = try FileHandle(forWritingTo: bigFile)
            var oneMB = Data(count: 1024 * 1024)
            oneMB.withUnsafeMutableBytes { buf in
                let p = buf.bindMemory(to: UInt8.self)
                for i in 0..<(1024 * 1024) { p[i] = UInt8((i &* 13 &+ 7) & 0xFF) }
            }
            for _ in 0..<sizeMB {
                try autoreleasepool { try fh.write(contentsOf: oneMB) }
            }
            try fh.close()

            let archiveURL = tmpDir.appendingPathComponent("packed.mlar")
            let tPack = Date()
            let artifact = try DirectoryArchive.packToFile(urls: [tmpDir.appendingPathComponent("大文件压测包")], destinationArchiveURL: archiveURL)
            let packSec = Date().timeIntervalSince(tPack)

            let (srvID, _) = makeCryptoIdentity(name: "Server", seed: "maclinkall-bench-server-v3")
            let (cliID, cliKey) = makeCryptoIdentity(name: Host.current().localizedName ?? "Client", seed: "maclinkall-bench-client-v3")
            let client = LinkManager(
                localIdentity: cliID,
                config: LinkConfig(listenPort: port + 1, pairingCode: code, pinnedInterfaceName: pinnedInterface, manualPeerHost: host, manualPeerPort: port),
                deviceSigningKey: cliKey
            )
            let col = SyncCollector()
            client.delegate = col
            let tConn = Date()
            client.start()
            defer { client.stop() }

            guard col.connectedSem.wait(timeout: .now() + 15.0) == .success else {
                print("STREAM_CLIENT_ERR handshake_timeout")
                return 1
            }
            let hsMs = Date().timeIntervalSince(tConn) * 1000.0
            Thread.sleep(forTimeInterval: 0.3)

            let chunkSize = UInt64(MacLinkConstants.defaultChunkSize)
            let chunks = UInt32((artifact.archiveByteCount + chunkSize - 1) / chunkSize)
            let offer = FileDropOfferPayload(
                transferID: UUID(),
                originPeerID: cliID.peerID,
                sha256: artifact.sha256,
                totalBytes: artifact.archiveByteCount,
                chunkCount: chunks,
                topLevelNames: artifact.topLevelNames
            )

            let tSend = Date()
            let qSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: offer,
                source: .file(url: archiveURL, byteCount: artifact.archiveByteCount, cleanupAfterSend: true),
                expectedPeerID: srvID.peerID,
                onQueued: { _ in qSem.signal() }
            )
            _ = qSem.wait(timeout: .now() + 5.0)

            Thread.sleep(forTimeInterval: 0.05)
            let txtData = Data("大文件传输中插队短文本".utf8)
            let txtOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: cliID.peerID,
                kind: .text,
                sha256: PairingCrypto.sha256Hex(txtData),
                totalBytes: UInt64(txtData.count),
                chunkCount: 1,
                isConcealed: false,
                mimeHint: "text/plain",
                summary: "大文件传输中插队短文本"
            )
            client.sendClipboard(offer: txtOffer, source: .inline(txtData), expectedPeerID: srvID.peerID)

            guard col.ackSem.wait(timeout: .now() + 90.0) == .success else {
                print("STREAM_CLIENT_ERR ack_timeout")
                return 1
            }
            let endToEndSec = Date().timeIntervalSince(tSend)
            let ack = col.acks.last
            let rss = currentRSSMB()
            let mbps = (Double(artifact.archiveByteCount) / (1024.0 * 1024.0)) / max(endToEndSec, 0.001)
            print(String(
                format: "STREAM_CLIENT_POST_UNPACK_ACK ok=%@ size_mb=%d pack_s=%.2f e2e_unpack_ack_s=%.2f e2e_mb_s=%.1f hs_ms=%.1f rtt_ms=%.2f rss_mb=%.1f iface=%@ tier=%@",
                "\(ack?.succeeded == true)",
                sizeMB,
                packSec,
                endToEndSec,
                mbps,
                hsMs,
                col.lastRTT ?? -1.0,
                rss,
                col.lastInterface,
                col.lastTier.chineseLabel
            ))
            return (ack?.succeeded == true) ? 0 : 1
        } catch {
            print("STREAM_CLIENT_ERR \(error)")
            return 1
        }
    }

    private static func makeRawArchive(entries: [(type: UInt8, mode: UInt16, path: String, payload: Data)]) -> Data {
        var out = Data(MacLinkConstants.archiveMagic)
        var cnt = UInt32(entries.count).bigEndian
        withUnsafeBytes(of: &cnt) { out.append(contentsOf: $0) }
        for e in entries {
            out.append(e.type)
            var m = e.mode.bigEndian
            withUnsafeBytes(of: &m) { out.append(contentsOf: $0) }
            let pb = Data(e.path.utf8)
            var pl = UInt32(pb.count).bigEndian
            withUnsafeBytes(of: &pl) { out.append(contentsOf: $0) }
            out.append(pb)
            var dl = UInt64(e.payload.count).bigEndian
            withUnsafeBytes(of: &dl) { out.append(contentsOf: $0) }
            out.append(e.payload)
        }
        return out
    }

    private static func runLocalUnitSuite() -> Int32 {
        var passed = 0
        var failed = 0

        func run(_ name: String, _ block: () throws -> Void) {
            do {
                try block()
                print("[PASS] \(name)")
                passed += 1
            } catch {
                print("[FAIL] \(name): \(error)")
                failed += 1
            }
        }

        // 1. Frame codec
        run("1. FrameCodec fragmented & coalesced stream") {
            let p1 = try FrameCodec.encodeWirePacket(body: Data("hello-maclink".utf8))
            let p2 = try FrameCodec.encodeWirePacket(body: Data("second-frame".utf8))
            var combined = Data()
            combined.append(p1)
            combined.append(p2)
            let stream = StreamFrameBuffer()
            var extracted: [Data] = []
            for byte in combined { extracted.append(contentsOf: try stream.append(Data([byte]))) }
            try check(extracted.count == 2, "Expected 2 frames")
            try check(String(data: extracted[0], encoding: .utf8) == "hello-maclink", "Frame 1 mismatch")
            try check(String(data: extracted[1], encoding: .utf8) == "second-frame", "Frame 2 mismatch")

            let bad = StreamFrameBuffer()
            var threw = false
            do { _ = try bad.append(Data("XXXX0000".utf8)) } catch MacLinkError.invalidMagic { threw = true }
            try check(threw, "Bad magic must throw")
        }

        // 2. Crypto handshake v3, empty-code reject, mandatory Ed25519 identity proof, replay & tamper defense
        run("2. PairingCrypto v3 handshake, empty-code reject, mandatory Ed25519 identity, tamper & replay defense") {
            try check(MacLinkConstants.protocolVersion == 3, "Protocol version must be 3")
            let (idA, keyA) = makeCryptoIdentity(name: "MacBook Pro")
            let (idB, keyB) = makeCryptoIdentity(name: "Mac mini")

            var emptyRejected = false
            do { _ = try PairingCrypto.makeClientInit(identity: idA, pairingCode: "", signingKey: keyA) } catch MacLinkError.authenticationFailed { emptyRejected = true }
            try check(emptyRejected, "Empty pairing code must be rejected")

            let code = "M4CL-9K2P"
            let (initMsg, privA) = try PairingCrypto.makeClientInit(identity: idA, pairingCode: code, signingKey: keyA)

            // Unsigned/spoofed peerID MUST be rejected unconditionally in v3!
            let spoofInit = HandshakeInitMessage(
                identity: PeerIdentity(peerID: "forged-peer", deviceName: "Evil", osVersion: "15.8"),
                ephemeralPublicKey: initMsg.ephemeralPublicKey,
                clientNonce: initMsg.clientNonce,
                authTag: initMsg.authTag,
                identitySignature: nil
            )
            var spoofRejected = false
            do {
                _ = try PairingCrypto.acceptClientInit(spoofInit, serverIdentity: idB, pairingCode: code, serverSigningKey: keyB)
            } catch MacLinkError.authenticationFailed {
                spoofRejected = true
            }
            try check(spoofRejected, "Unsigned spoofed peerID must be rejected in v3")

            // Tampered signature must also fail!
            var badSig = initMsg.identitySignature!
            badSig[0] ^= 0xFF
            let badInit = HandshakeInitMessage(identity: initMsg.identity, ephemeralPublicKey: initMsg.ephemeralPublicKey, clientNonce: initMsg.clientNonce, authTag: initMsg.authTag, identitySignature: badSig)
            var badSigRejected = false
            do {
                _ = try PairingCrypto.acceptClientInit(badInit, serverIdentity: idB, pairingCode: code, serverSigningKey: keyB)
            } catch MacLinkError.authenticationFailed {
                badSigRejected = true
            }
            try check(badSigRejected, "Tampered Ed25519 signature must fail")

            let (acceptMsg, serverSession) = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: idB, pairingCode: code, serverSigningKey: keyB)
            let clientSession = try PairingCrypto.finalizeClient(acceptMsg: acceptMsg, clientPrivateKey: privA, clientNonce: initMsg.clientNonce, pairingCode: code)

            let clock = HybridLogicalClock()
            let frameOut = WireFrame(type: .clipOffer, hlc: clock.tick(), payload: Data("secret-payload".utf8))
            let encrypted = try clientSession.encrypt(frameOut)
            let decrypted = try serverSession.decrypt(encrypted)
            try check(decrypted.payload == Data("secret-payload".utf8), "Payload mismatch")

            var replayBlocked = false
            do { _ = try serverSession.decrypt(encrypted) } catch MacLinkError.replayDetected { replayBlocked = true }
            try check(replayBlocked, "Replay must fail")

            var tampered = try clientSession.encrypt(frameOut)
            tampered[tampered.count - 1] ^= 0xFF
            var tamperBlocked = false
            do { _ = try serverSession.decrypt(tampered) } catch MacLinkError.cryptoFailure { tamperBlocked = true }
            try check(tamperBlocked, "Tampered frame must fail")
        }

        // 3. LoopGuard
        run("3. LoopGuard 4-layer anti-loop, multi-hash echo guard & intentional A->B->A repeat copy") {
            let g = LoopGuard(localPeerID: "local-mac", remoteEchoTTL: 4.0, writeGraceWindow: 0.5)
            try check(g.shouldInspectLocalChange(changeCount: 10), "Initial change should inspect")
            try check(!g.shouldInspectLocalChange(changeCount: 10), "Same changeCount must skip")
            try check(g.shouldBroadcastLocalContent(sha256: "hash-A"), "Local A must broadcast")
            try check(g.shouldBroadcastLocalContent(sha256: "hash-B"), "Local B must broadcast")
            try check(g.shouldBroadcastLocalContent(sha256: "hash-A"), "Deliberate re-copy A->B->A must broadcast")

            g.beginRemoteWrite(contentHashes: ["hash-tiff", "hash-png"])
            try check(!g.shouldInspectLocalChange(changeCount: 11), "During remote write must skip")
            g.endRemoteWrite(resultingChangeCount: 11)
            try check(!g.shouldBroadcastLocalContent(sha256: "hash-tiff"), "Original TIFF hash must not bounce back")
            try check(!g.shouldBroadcastLocalContent(sha256: "hash-png"), "Transcoded PNG hash must not bounce back")

            let hlc1 = HLCStamp(timestampMs: 1000, counter: 1)
            try check(!g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "local-mac", hlc: hlc1, sha256: "x"), "Self origin must reject")
            try check(g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "remote-mac", hlc: hlc1, sha256: "x"), "Fresh remote must accept")
            try check(!g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "remote-mac", hlc: hlc1, sha256: "y"), "Stale HLC must reject")
        }

        // 4. Streaming MLAR1 + RESTORED case collision + APFS σ/ς + F05 NFC/NFD + duplicate explicit dir + UInt64 overflow
        run("4. Streaming DirectoryArchive (case collision, APFS σ/ς, NFC/NFD F05, duplicate dir & UInt64 overflow)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("maclink-t4-\(UUID().uuidString)", isDirectory: true)
            defer {
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("测试文件夹/只读目录").path)
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("out1/测试文件夹/只读目录").path)
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("out1-2/测试文件夹/只读目录").path)
                try? fm.removeItem(at: tmp)
            }

            let srcFolder = tmp.appendingPathComponent("测试文件夹", isDirectory: true)
            let roDir = srcFolder.appendingPathComponent("只读目录", isDirectory: true)
            try fm.createDirectory(at: roDir, withIntermediateDirectories: true)
            let payload = Data("MacLinkAll 流式归档与只读目录权限测试 🚀".utf8)
            try payload.write(to: roDir.appendingPathComponent("文档.txt"))
            try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: roDir.path)

            let topSymlink = tmp.appendingPathComponent("top_evil_link")
            try? fm.createSymbolicLink(atPath: topSymlink.path, withDestinationPath: "/etc/hosts")

            let archiveFile = tmp.appendingPathComponent("stream.mlar")
            let art = try DirectoryArchive.packToFile(urls: [topSymlink, srcFolder], destinationArchiveURL: archiveFile)
            try check(art.topLevelNames == ["测试文件夹"], "Symlink must be excluded")

            let dest = tmp.appendingPathComponent("out1", isDirectory: true)
            let res1 = try DirectoryArchive.unpackFromFile(archiveURL: archiveFile, expectedSHA256: art.sha256, to: dest)
            let res2 = try DirectoryArchive.unpackFromFile(archiveURL: archiveFile, expectedSHA256: art.sha256, to: dest)
            try check(res1[0].path != res2[0].path, "Second unpack must not overwrite first")
            try check(try Data(contentsOf: res1[0].appendingPathComponent("只读目录/文档.txt")) == payload, "Read-only dir child mismatch")

            // RESTORED (N05): Filename case collision rejection ("Readme.txt" vs "readme.txt")
            let caseFile = tmp.appendingPathComponent("case_collision.mlar")
            try makeRawArchive(entries: [
                (0, 0o644, "Readme.txt", Data("A".utf8)),
                (0, 0o644, "readme.txt", Data("B".utf8)),
            ]).write(to: caseFile)
            var caseBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: caseFile, to: tmp.appendingPathComponent("case_out"))
            } catch MacLinkError.unsafeArchivePath { caseBlocked = true }
            try check(caseBlocked, "Case-colliding filenames must be rejected (N05 restored)")

            // RESTORED (N05): APFS Greek σ/ς equivalent directory collision rejection
            let sigmaFile = tmp.appendingPathComponent("sigma_collision.mlar")
            try makeRawArchive(entries: [
                (0, 0o644, "λόγος/a.txt", Data("A".utf8)), // U+03C2 final sigma
                (0, 0o644, "λόγοσ/b.txt", Data("B".utf8)), // U+03C3 medial sigma
            ]).write(to: sigmaFile)
            var sigmaBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: sigmaFile, to: tmp.appendingPathComponent("sigma_out"))
            } catch MacLinkError.unsafeArchivePath { sigmaBlocked = true }
            try check(sigmaBlocked, "APFS σ/ς equivalent directory collision must be rejected (N05 restored)")

            // F05: Canonical-equivalent NFC vs NFD ancestor directory bytes
            let nfcFile = tmp.appendingPathComponent("nfc_nfd.mlar")
            try makeRawArchive(entries: [
                (0, 0o644, "caf\u{00E9}/a.txt", Data("A".utf8)),
                (0, 0o644, "cafe\u{0301}/b.txt", Data("B".utf8)),
            ]).write(to: nfcFile)
            var nfcBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: nfcFile, to: tmp.appendingPathComponent("nfc_out"))
            } catch MacLinkError.unsafeArchivePath { nfcBlocked = true }
            try check(nfcBlocked, "NFC vs NFD canonical-equivalent ancestor directory reuse must be rejected (F05)")

            // F05: Duplicate explicit directory entry rejection
            let dupDirFile = tmp.appendingPathComponent("dup_dir.mlar")
            try makeRawArchive(entries: [
                (1, 0o755, "sub", Data()),
                (1, 0o755, "sub", Data()),
            ]).write(to: dupDirFile)
            var dupDirBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: dupDirFile, to: tmp.appendingPathComponent("dup_out"))
            } catch MacLinkError.unsafeArchivePath { dupDirBlocked = true }
            try check(dupDirBlocked, "Duplicate explicit directory entry must be rejected (F05)")

            // UInt64 carry overflow guard
            var overflow = Data(MacLinkConstants.archiveMagic)
            var cnt2 = UInt32(2).bigEndian
            withUnsafeBytes(of: &cnt2) { overflow.append(contentsOf: $0) }
            overflow.append(0)
            var m = UInt16(0o644).bigEndian
            withUnsafeBytes(of: &m) { overflow.append(contentsOf: $0) }
            let n1 = Data("ok.bin".utf8)
            var n1Len = UInt32(n1.count).bigEndian
            withUnsafeBytes(of: &n1Len) { overflow.append(contentsOf: $0) }
            overflow.append(n1)
            var d1Len = UInt64(10).bigEndian
            withUnsafeBytes(of: &d1Len) { overflow.append(contentsOf: $0) }
            overflow.append(Data(repeating: 0x42, count: 10))
            overflow.append(0)
            withUnsafeBytes(of: &m) { overflow.append(contentsOf: $0) }
            let n2 = Data("boom.bin".utf8)
            var n2Len = UInt32(n2.count).bigEndian
            withUnsafeBytes(of: &n2Len) { overflow.append(contentsOf: $0) }
            overflow.append(n2)
            var huge = (UInt64.max - 5).bigEndian
            withUnsafeBytes(of: &huge) { overflow.append(contentsOf: $0) }
            let ovFile = tmp.appendingPathComponent("overflow.mlar")
            try overflow.write(to: ovFile)
            var overflowBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: ovFile, to: tmp.appendingPathComponent("ov_out"))
            } catch MacLinkError.archiveTooLarge { overflowBlocked = true }
            try check(overflowBlocked, "UInt64 addition carry overflow must throw archiveTooLarge")

            // J04 (N05/#4): Craft a RAW archive with entryCount=1 (passes header limit <= 3!) whose nested path
            // forces creation of 4 implicit directories, hitting `ensureDirectoryBudgetAvailable()` strictly BEFORE `mkdirat`!
            let j04Parent = tmp.appendingPathComponent("j04_parent", isDirectory: true)
            try fm.createDirectory(at: j04Parent, withIntermediateDirectories: true)
            var j04Arch = Data(MacLinkConstants.archiveMagic)
            var j04One = UInt32(1).bigEndian
            withUnsafeBytes(of: &j04One) { j04Arch.append(contentsOf: $0) }
            j04Arch.append(0) // regular file
            var j04Mode = UInt16(0o644).bigEndian
            withUnsafeBytes(of: &j04Mode) { j04Arch.append(contentsOf: $0) }
            let j04Path = Data("d1/d2/d3/d4/leaf.txt".utf8)
            var j04PathLen = UInt32(j04Path.count).bigEndian
            withUnsafeBytes(of: &j04PathLen) { j04Arch.append(contentsOf: $0) }
            j04Arch.append(j04Path)
            var j04DataLen = UInt64(3).bigEndian
            withUnsafeBytes(of: &j04DataLen) { j04Arch.append(contentsOf: $0) }
            j04Arch.append(Data("j04".utf8))
            let j04File = tmp.appendingPathComponent("j04_implicit.mlar")
            try j04Arch.write(to: j04File)
            var j04Blocked = false
            do {
                _ = try DirectoryArchive.unpackFromFileWithRoot(
                    archiveURL: j04File,
                    to: j04Parent.appendingPathComponent("out"),
                    maxArchiveEntries: 3
                )
            } catch MacLinkError.archiveTooLarge { j04Blocked = true }
            try check(j04Blocked, "Implicit directory count exceeding maxArchiveEntries must throw archiveTooLarge (J04)")
            let j04Leftovers = try fm.contentsOfDirectory(atPath: j04Parent.path)
            try check(j04Leftovers.isEmpty, "J04 must leave ZERO staging directories after implicit dir-budget rejection, found \(j04Leftovers)")

            // K01: Archive exceeding 64 restrictive directories MUST fail cleanly while still in staging (zero leftovers!)
            var k01Arch = Data(MacLinkConstants.archiveMagic)
            var k01Cnt = UInt32(65).bigEndian
            withUnsafeBytes(of: &k01Cnt) { k01Arch.append(contentsOf: $0) }
            var k01Mode = UInt16(0o000).bigEndian
            var k01Zero = UInt64(0).bigEndian
            for idx in 0..<65 {
                k01Arch.append(1)
                withUnsafeBytes(of: &k01Mode) { k01Arch.append(contentsOf: $0) }
                let rn = Data("r\(idx)".utf8)
                var rl = UInt32(rn.count).bigEndian
                withUnsafeBytes(of: &rl) { k01Arch.append(contentsOf: $0) }
                k01Arch.append(rn)
                withUnsafeBytes(of: &k01Zero) { k01Arch.append(contentsOf: $0) }
            }
            let k01Parent = tmp.appendingPathComponent("k01_parent", isDirectory: true)
            try fm.createDirectory(at: k01Parent, withIntermediateDirectories: true)
            let k01File = tmp.appendingPathComponent("k01_65.mlar")
            try k01Arch.write(to: k01File)
            var k01Rejected = false
            do {
                _ = try DirectoryArchive.unpackFromFileWithRoot(archiveURL: k01File, to: k01Parent.appendingPathComponent("out"))
            } catch MacLinkError.unsafeArchivePath { k01Rejected = true }
            try check(k01Rejected, "K01 archive with 65 restrictive dirs must fail cleanly before publish")
            let k01Leftovers = try fm.contentsOfDirectory(atPath: k01Parent.path)
            try check(k01Leftovers.isEmpty, "K01 staging rollback must leave ZERO directories, found \(k01Leftovers)")

            // H01: Restrictive 0o000 child directory retains 0o700 in staging & applies exact mode post-publish via held verified FD + `fchmod` (zero `fchmodat` / `O_EVTONLY`)!
            var h01Arch = Data(MacLinkConstants.archiveMagic)
            var h01Cnt = UInt32(2).bigEndian
            withUnsafeBytes(of: &h01Cnt) { h01Arch.append(contentsOf: $0) }
            // Entry 1: dir "locked" mode 0o000
            h01Arch.append(1)
            var m000 = UInt16(0o000).bigEndian
            withUnsafeBytes(of: &m000) { h01Arch.append(contentsOf: $0) }
            let dName = Data("locked".utf8)
            var dLen = UInt32(dName.count).bigEndian
            withUnsafeBytes(of: &dLen) { h01Arch.append(contentsOf: $0) }
            h01Arch.append(dName)
            var z64 = UInt64(0).bigEndian
            withUnsafeBytes(of: &z64) { h01Arch.append(contentsOf: $0) }
            // Entry 2: invalid path triggering failure after dir creation/restore
            h01Arch.append(0)
            var m644 = UInt16(0o644).bigEndian
            withUnsafeBytes(of: &m644) { h01Arch.append(contentsOf: $0) }
            let badName = Data("../escape.txt".utf8)
            var bLen = UInt32(badName.count).bigEndian
            withUnsafeBytes(of: &bLen) { h01Arch.append(contentsOf: $0) }
            h01Arch.append(badName)
            withUnsafeBytes(of: &z64) { h01Arch.append(contentsOf: $0) }
            let h01Parent = tmp.appendingPathComponent("h01_parent", isDirectory: true)
            try fm.createDirectory(at: h01Parent, withIntermediateDirectories: true)
            let h01File = tmp.appendingPathComponent("h01_bad.mlar")
            try h01Arch.write(to: h01File)
            var h01Rejected = false
            do {
                _ = try DirectoryArchive.unpackFromFileWithRoot(archiveURL: h01File, to: h01Parent.appendingPathComponent("out"))
            } catch MacLinkError.unsafeArchivePath { h01Rejected = true }
            try check(h01Rejected, "H01 unsafe archive must fail cleanly")
            let h01Leftovers = try fm.contentsOfDirectory(atPath: h01Parent.path)
            try check(h01Leftovers.isEmpty, "H01 rollback must remove staging dir including 0o000 subdir via verified FD (no fchmodat), found \(h01Leftovers)")
            // Also verify 0o000 directory restored by post-order DFS cleans up if publish fails (simulate target dir as file? No, rename handles EEXIST; test via unpack succeeding + 0o000 mode + chmod back to clean tmp!)
            var h01OKArch = Data(MacLinkConstants.archiveMagic)
            var h01One = UInt32(1).bigEndian
            withUnsafeBytes(of: &h01One) { h01OKArch.append(contentsOf: $0) }
            h01OKArch.append(1)
            withUnsafeBytes(of: &m000) { h01OKArch.append(contentsOf: $0) }
            withUnsafeBytes(of: &dLen) { h01OKArch.append(contentsOf: $0) }
            h01OKArch.append(dName)
            withUnsafeBytes(of: &z64) { h01OKArch.append(contentsOf: $0) }
            let h01OKFile = tmp.appendingPathComponent("h01_000.mlar")
            try h01OKArch.write(to: h01OKFile)
            let h01OKOut = h01Parent.appendingPathComponent("ok000")
            let h01OKRes = try DirectoryArchive.unpackFromFileWithRoot(archiveURL: h01OKFile, to: h01OKOut)
            let lockedDir = h01OKRes.publishedDirectory.appendingPathComponent("locked")
            var stLocked = Darwin.stat()
            try check(Darwin.lstat(lockedDir.path, &stLocked) == 0 && (stLocked.st_mode & 0o777) == 0o000, "Published restrictive dir must retain exact 0o000 mode via post-publish verified-FD fchmod (H01), got \(String(stLocked.st_mode & 0o777, radix: 8))")
            Darwin.chmod(lockedDir.path, 0o700)
        }

        // 5. RichTextCodec
        run("5. RichTextCodec MLRT1 binary multi-representation roundtrip") {
            let orig = RichTextRepresentation(
                plainText: "飞书表格标题",
                htmlData: Data("<b>飞书表格标题</b>".utf8),
                rtfData: Data("{\\rtf1\\ansi Hello}".utf8)
            )
            try check(try RichTextCodec.decode(RichTextCodec.encode(orig)) == orig, "RichText roundtrip mismatch")
        }

        // 6. ImageTranscoder
        run("6. ImageTranscoder metadata, TIFF<->PNG, detectFormat & 96px thumbnail") {
            let tiff = try makeSyntheticTIFF(width: 240, height: 160)
            let meta = ImageTranscoder.inspectMetadata(tiff)
            try check(meta?.width == 240 && meta?.height == 160, "Metadata dimensions mismatch")
            try check(ImageTranscoder.detectFormat(tiff)?.mime == "image/tiff", "TIFF detectFormat mismatch")
            guard let png = ImageTranscoder.transcodeToPNG(tiff) else { throw TestFailure(message: "TIFF->PNG failed") }
            try check(ImageTranscoder.isPNG(png), "Must be PNG")
            try check(ImageTranscoder.detectFormat(png)?.mime == "image/png", "PNG detectFormat mismatch")
            guard let thumb = ImageTranscoder.makeThumbnailPNG(png, maxPixelSize: 96),
                  let tMeta = ImageTranscoder.inspectMetadata(thumb) else {
                throw TestFailure(message: "Thumbnail failed")
            }
            try check(max(tMeta.width, tMeta.height) <= 96, "Thumbnail exceeded 96px")
            try check(ImageTranscoder.transcodeToTIFF(png) != nil, "PNG->TIFF failed")
        }

        // 7. NetworkInterfaceInspector
        run("7. NetworkInterfaceInspector strict classification & priority ordering") {
            let tBridge = NetworkInterfaceInspector.classify(name: "bridge0", displayName: "Thunderbolt Bridge")
            let tWired = NetworkInterfaceInspector.classify(name: "en0", displayName: "Ethernet")
            let tWifi = NetworkInterfaceInspector.classify(name: "en1", displayName: "Wi-Fi")
            let tVpn = NetworkInterfaceInspector.classify(name: "utun4")
            try check(tBridge < tWired && tWired < tWifi && tWifi < tVpn, "Expected bridge < wired < wifi < vpn")
            try check(NetworkInterfaceInspector.classify(name: "bridge100") == .other, "Unknown bridge must be .other")
            try check(NetworkInterfaceInspector.classify(name: "en5") == .other, "Unknown en* without SC metadata must be .other")
            let liveIfaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)
            print("       Live interfaces: \(liveIfaces.map { "\($0.name)(\($0.tier.chineseLabel)\($0.isIPv6 ? "/v6" : ""))" }.joined(separator: ", "))")
        }

        // 8. Live loopback E2E + RESTORED network E2E richText integrity!
        run("8. LinkManager loopback E2E (Protocol v3 Ed25519, peerID guard, post-unpack FileDropAck & E2E richText)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-e2e-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            let testPort: UInt16 = 43942
            let code = "TEST-V016"
            let (srvID, srvKey) = makeCryptoIdentity(name: "Test-Server")
            let (cliID, cliKey) = makeCryptoIdentity(name: "Test-Client")
            let server = LinkManager(
                localIdentity: srvID,
                config: LinkConfig(listenPort: testPort, pairingCode: code),
                deviceSigningKey: srvKey,
                cacheBaseDirectory: tmp.appendingPathComponent("srv-cache"),
                enableBonjour: false
            )
            let client = LinkManager(
                localIdentity: cliID,
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort),
                deviceSigningKey: cliKey,
                cacheBaseDirectory: tmp.appendingPathComponent("cli-cache"),
                enableBonjour: false
            )
            let sCol = SyncCollector()
            sCol.postUnpackAckManager = server
            sCol.unpackRoot = tmp.appendingPathComponent("srv-unpack", isDirectory: true)
            let cCol = SyncCollector()
            server.delegate = sCol
            client.delegate = cCol

            server.start()
            Thread.sleep(forTimeInterval: 0.25)
            client.start()
            defer { client.stop(); server.stop() }

            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Client handshake timed out")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server handshakeConfirm timed out")
            try check(client.activeConnectionSummary?.peerID == srvID.peerID, "Non-blocking activeConnectionSummary mismatch")

            // RESTORED (N05): End-to-end RichText MLRT1 integrity over encrypted Protocol v3 transport!
            let richOrig = RichTextRepresentation(
                plainText: "飞书端到端富文本测试",
                htmlData: Data("<strong>飞书端到端富文本测试</strong>".utf8),
                rtfData: Data("{\\rtf1\\ansi MacLinkV3}".utf8)
            )
            let richBytes = RichTextCodec.encode(richOrig)
            let richOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: cliID.peerID,
                kind: .richText,
                sha256: PairingCrypto.sha256Hex(richBytes),
                totalBytes: UInt64(richBytes.count),
                chunkCount: 1,
                isConcealed: false,
                mimeHint: "application/x-maclink-richtext",
                summary: "富文本测试"
            )
            let sendResultBox = LockedBox<[ClipboardSendResult]>([])
            let sentWireSem = DispatchSemaphore(value: 0)
            client.sendClipboard(offer: richOffer, source: .inline(richBytes), expectedPeerID: srvID.peerID) { res in
                sendResultBox.mutate { $0.append(res) }
                if res == .sentToWire { sentWireSem.signal() }
            }
            try check(sentWireSem.wait(timeout: .now() + 3.0) == .success, "sendClipboard must report .sentToWire after clipCommit (F21)")
            try check(sCol.clipSem.wait(timeout: .now() + 3.0) == .success, "Server did not receive E2E richText")
            if case .inline(let rxRich) = sCol.clips.last?.transfer.payload {
                let decodedRich = try RichTextCodec.decode(rxRich)
                try check(decodedRich == richOrig, "E2E richText payload corrupted (N05 restored)")
            } else {
                throw TestFailure(message: "Expected inline richText payload")
            }

            let srcFile = tmp.appendingPathComponent("样本.bin")
            try Data((0..<(3 * 1024 * 1024)).map { UInt8($0 & 0xFF) }).write(to: srcFile)
            let archURL = tmp.appendingPathComponent("drop.mlar")
            let art = try DirectoryArchive.packToFile(urls: [srcFile], destinationArchiveURL: archURL)

            let dropOffer = FileDropOfferPayload(
                transferID: UUID(),
                originPeerID: cliID.peerID,
                sha256: art.sha256,
                totalBytes: art.archiveByteCount,
                chunkCount: UInt32((art.archiveByteCount + UInt64(MacLinkConstants.defaultChunkSize) - 1) / UInt64(MacLinkConstants.defaultChunkSize)),
                topLevelNames: art.topLevelNames
            )

            let wrongSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: dropOffer,
                source: .file(url: archURL, byteCount: art.archiveByteCount, cleanupAfterSend: false),
                expectedPeerID: "WRONG-PEER-ID",
                onQueued: { ok in if !ok { wrongSem.signal() } }
            )
            try check(wrongSem.wait(timeout: .now() + 2.0) == .success, "Mismatched expectedPeerID must reject")

            server.sendFileDropAck(FileDropAckPayload(transferID: UUID(), succeeded: true, savedPath: "/secret/wrong"), targetPeerID: "OTHER-MAC")
            try check(cCol.ackSem.wait(timeout: .now() + 0.3) == .timedOut, "ACK for wrong targetPeerID must not be delivered")

            let queuedSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: dropOffer,
                source: .file(url: archURL, byteCount: art.archiveByteCount, cleanupAfterSend: true),
                expectedPeerID: srvID.peerID,
                onQueued: { ok in if ok { queuedSem.signal() } }
            )
            try check(queuedSem.wait(timeout: .now() + 2.0) == .success, "FileDrop failed to queue")
            try check(sCol.dropSem.wait(timeout: .now() + 8.0) == .success, "Server did not receive FileDrop")
            try check(sCol.drops.last?.drop.authenticatedPeerID == cliID.peerID, "ReceivedFileDrop must carry cryptographic peerID")
            try check(cCol.ackSem.wait(timeout: .now() + 8.0) == .success, "Client did not receive post-unpack FileDropAck")
            try check(cCol.acks.last?.succeeded == true && sCol.lastUnpackOK, "Post-unpack FileDropAck failed")
            if let dropURL = sCol.drops.last?.drop.archiveURL { try? fm.removeItem(at: dropURL) }
        }

        // 9. S0-A + F10: Empty pairing code & missing Ed25519 identity lock across sleep/wake/reconnect
        run("9. S0-A & F10 Empty pairing code or missing Ed25519 key stays locked across sleep, wake & reconnect") {
            let testPort: UInt16 = 43946
            let (srvID, srvKey) = makeCryptoIdentity(name: "EmptySrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "EmptyCli")
            let server = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: testPort, pairingCode: ""), deviceSigningKey: srvKey, enableBonjour: false)
            let client = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: testPort + 1, pairingCode: "", manualPeerHost: "127.0.0.1", manualPeerPort: testPort), deviceSigningKey: cliKey, enableBonjour: false)
            let noKeyClient = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: testPort + 2, pairingCode: "RECOVER-99", manualPeerHost: "127.0.0.1", manualPeerPort: testPort), deviceSigningKey: nil, identityLockReason: "keychain_locked", enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector(); let nkCol = SyncCollector()
            server.delegate = sCol; client.delegate = cCol; noKeyClient.delegate = nkCol

            server.start(); client.start(); noKeyClient.start()
            defer { client.stop(); noKeyClient.stop(); server.stop() }
            Thread.sleep(forTimeInterval: 0.25)

            server.handleSystemWillSleep(); client.handleSystemWillSleep()
            Thread.sleep(forTimeInterval: 0.1)
            server.handleSystemDidWake(); client.handleSystemDidWake()
            Thread.sleep(forTimeInterval: 0.15)
            client.reconnectNow(); server.reconnectNow(); noKeyClient.reconnectNow()

            try check(cCol.connectedSem.wait(timeout: .now() + 0.8) == .timedOut, "Empty pairing code must never connect")
            try check(!sCol.isConnected && !cCol.isConnected && !nkCol.isConnected, "Locked peers must never connect")

            server.updateConfig(LinkConfig(listenPort: testPort, pairingCode: "RECOVER-99"))
            Thread.sleep(forTimeInterval: 0.2)
            client.updateConfig(LinkConfig(listenPort: testPort + 1, pairingCode: "RECOVER-99", manualPeerHost: "127.0.0.1", manualPeerPort: testPort))
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Peers must recover once valid pairing code is restored")
            try check(nkCol.connectedSem.wait(timeout: .now() + 0.6) == .timedOut, "Client without persisted Ed25519 key must remain locked (F10)")
        }

        // 10. S0-03 + F04 + N05: DIRECT sender-side slot/queue cancellation assertions!
        run("10. S0-03, F04 & N05 Independent sender dual-lane concealed cancel & remote cancel slot assertions") {
            let testPort: UInt16 = 43950
            let code = "CONCEAL-10"
            let (srvID, srvKey) = makeCryptoIdentity(name: "CSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "CCli")
            let server = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: testPort, pairingCode: code), deviceSigningKey: srvKey, concealedSyncEnabled: true, enableBonjour: false)
            let client = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort), deviceSigningKey: cliKey, concealedSyncEnabled: true, enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector()
            server.delegate = sCol; client.delegate = cCol

            server.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
            defer { client.stop(); server.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            // 10a: Receiver keeps concealed enabled; verify SENDER ITSELF populates BOTH large-lane & small-lane slots, THEN clears them cleanly!
            let largeSecret = Data(repeating: 0x4C, count: 48 * 1024 * 1024)
            let queuedSecret = Data(repeating: 0x51, count: 32 * 1024 * 1024)
            let smallSecret = Data(repeating: 0x52, count: 1536 * 1024) // 1.5 MiB (<= 2 MiB -> small lane!)
            let lOffer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(largeSecret), totalBytes: UInt64(largeSecret.count), chunkCount: 96, isConcealed: true, mimeHint: "image/png", summary: "secret-large-1")
            let qOffer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(queuedSecret), totalBytes: UInt64(queuedSecret.count), chunkCount: 64, isConcealed: true, mimeHint: "image/png", summary: "secret-large-2")
            let smallSHA = PairingCrypto.sha256Hex(smallSecret)
            let sOffers = (0..<4).map { idx in
                ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .image, sha256: smallSHA, totalBytes: UInt64(smallSecret.count), chunkCount: 3, isConcealed: true, mimeHint: "image/png", summary: "secret-small-\(idx)")
            }
            let orderBox1 = LockedBox<[String]>([])
            let orderBox2 = LockedBox<[String]>([])
            let smallLastOrderBox = LockedBox<[String]>([])
            let l1AcceptedSem = DispatchSemaphore(value: 0)
            let l2AcceptedSem = DispatchSemaphore(value: 0)
            let sLastAcceptedSem = DispatchSemaphore(value: 0)
            let l1RejectedSem = DispatchSemaphore(value: 0)
            let l2RejectedSem = DispatchSemaphore(value: 0)
            let sLastRejectedSem = DispatchSemaphore(value: 0)
            client.sendClipboard(offer: lOffer, source: .inline(largeSecret), expectedPeerID: srvID.peerID) { res in
                switch res {
                case .acceptedForSend:
                    orderBox1.mutate { $0.append("A") }
                    l1AcceptedSem.signal()
                case .rejected:
                    orderBox1.mutate { $0.append("R") }
                    l1RejectedSem.signal()
                case .sentToWire:
                    orderBox1.mutate { $0.append("W") }
                }
            }
            client.sendClipboard(offer: qOffer, source: .inline(queuedSecret), expectedPeerID: srvID.peerID) { res in
                switch res {
                case .acceptedForSend:
                    orderBox2.mutate { $0.append("A") }
                    l2AcceptedSem.signal()
                case .rejected:
                    orderBox2.mutate { $0.append("R") }
                    l2RejectedSem.signal()
                case .sentToWire:
                    orderBox2.mutate { $0.append("W") }
                }
            }
            for (idx, sOff) in sOffers.enumerated() {
                let isLast = (idx == sOffers.count - 1)
                client.sendClipboard(offer: sOff, source: .inline(smallSecret), expectedPeerID: srvID.peerID) { res in
                    guard isLast else { return }
                    switch res {
                    case .acceptedForSend:
                        smallLastOrderBox.mutate { $0.append("A") }
                        sLastAcceptedSem.signal()
                    case .rejected:
                        smallLastOrderBox.mutate { $0.append("R") }
                        sLastRejectedSem.signal()
                    case .sentToWire:
                        smallLastOrderBox.mutate { $0.append("W") }
                    }
                }
            }
            try check(
                l1AcceptedSem.wait(timeout: .now() + 2.0) == .success
                && l2AcceptedSem.wait(timeout: .now() + 2.0) == .success
                && sLastAcceptedSem.wait(timeout: .now() + 2.0) == .success,
                "Large & small concealed transfers must be accepted before cancel check (N05/#10)"
            )
            let beforeLocalCancel = client.laneCountersSnapshotForTesting
            try check(
                beforeLocalCancel.activeSmall == 1
                && beforeLocalCancel.activeLarge == 1
                && beforeLocalCancel.queuedSmall >= 1
                && beforeLocalCancel.queuedLarge >= 1,
                "Sender must simultaneously occupy BOTH activeSmall & activeLarge AND queuedSmall & queuedLarge BEFORE cancel (N05/#10), got \(beforeLocalCancel)"
            )
            client.cancelConcealedClipboardTransfers()
            try check(
                l1RejectedSem.wait(timeout: .now() + 2.0) == .success
                && l2RejectedSem.wait(timeout: .now() + 2.0) == .success
                && sLastRejectedSem.wait(timeout: .now() + 2.0) == .success,
                "Large & queued small concealed transfers must emit .rejected after cancel (F21/#10)"
            )
            let afterLocalCancel = client.laneCountersSnapshotForTesting
            try check(
                afterLocalCancel.activeSmall == 0
                && afterLocalCancel.activeLarge == 0
                && afterLocalCancel.queuedSmall == 0
                && afterLocalCancel.queuedLarge == 0
                && afterLocalCancel.deferred == 0,
                "All sender lanes must be empty after concealed cancel (N05/#10), got \(afterLocalCancel)"
            )
            try check(orderBox1.value == ["A", "R"] && orderBox2.value == ["A", "R"] && smallLastOrderBox.value == ["A", "R"], "Callback order must be exact [A, R] across large & small lanes (F21), got \(orderBox1.value) / \(orderBox2.value) / \(smallLastOrderBox.value)")
            // Also verify pre-enqueue concealed rejection when policy is off emits exact ["R"] (never "A" after "R")!
            client.setConcealedSyncEnabled(false)
            let preRejectSecret = Data(repeating: 0x53, count: 64 * 1024)
            let preRejectOffer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(preRejectSecret), totalBytes: UInt64(preRejectSecret.count), chunkCount: 1, isConcealed: true, mimeHint: "image/png", summary: "secret-pre-reject")
            let preRejectBox = LockedBox<[String]>([])
            let preRejectSem = DispatchSemaphore(value: 0)
            client.sendClipboard(offer: preRejectOffer, source: .inline(preRejectSecret), expectedPeerID: srvID.peerID) { res in
                switch res {
                case .acceptedForSend: preRejectBox.mutate { $0.append("A") }
                case .rejected:
                    preRejectBox.mutate { $0.append("R") }
                    preRejectSem.signal()
                case .sentToWire: preRejectBox.mutate { $0.append("W") }
                }
            }
            try check(preRejectSem.wait(timeout: .now() + 2.0) == .success && preRejectBox.value == ["R"], "Pre-enqueue concealed rejection must emit exact [R] (F21), got \(preRejectBox.value)")
            Thread.sleep(forTimeInterval: 0.4)
            let forbiddenIDs: Set<UUID> = [lOffer.transferID, qOffer.transferID, sOffers[sOffers.count - 1].transferID, preRejectOffer.transferID]
            let leakedForbidden = sCol.clips.contains { forbiddenIDs.contains($0.transfer.offer.transferID) }
            try check(!leakedForbidden, "Cancelled large/small/pre-rejected concealed transfers must NEVER be delivered to peer (N05/#10)")

            // Drain any pre-cancel small clip semaphore signal from 10a before verifying 10b zero delivery!
            while sCol.clipSem.wait(timeout: .now()) == .success {}

            // 10b (F04): Receiver disables concealed -> sends remote `.transferCancel` -> assert sender slot drops to 0!
            client.setConcealedSyncEnabled(true)
            server.setConcealedSyncEnabled(false)
            Thread.sleep(forTimeInterval: 0.1)
            let countBefore10b = sCol.clips.count
            let hugeSecret = Data(repeating: 0x4D, count: 48 * 1024 * 1024)
            let remoteCancelOffer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(hugeSecret), totalBytes: UInt64(hugeSecret.count), chunkCount: 96, isConcealed: true, mimeHint: "image/png", summary: "secret-remote-cancel")
            let remoteRejectedSem = DispatchSemaphore(value: 0)
            client.sendClipboard(offer: remoteCancelOffer, source: .inline(hugeSecret), expectedPeerID: srvID.peerID) { res in
                if case .rejected = res { remoteRejectedSem.signal() }
            }
            try check(remoteRejectedSem.wait(timeout: .now() + 3.0) == .success, "Remote cancel must abort sender transfer and report rejection (F04/#10)")
            let afterRemoteCancel = client.transferCountersSnapshot
            try check(afterRemoteCancel.activeOutbound == 0, "Sender activeOutbound must be 0 after remote cancel, got \(afterRemoteCancel)")
            try check(sCol.clipSem.wait(timeout: .now() + 0.6) == .timedOut && sCol.clips.count == countBefore10b, "Receiver-rejected concealed clip must yield zero delivery")

            // Normal clip still flows cleanly!
            let normal = Data("normal-text-ok".utf8)
            let nOffer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(normal), totalBytes: UInt64(normal.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "normal")
            client.sendClipboard(offer: nOffer, source: .inline(normal), expectedPeerID: srvID.peerID)
            try check(sCol.clipSem.wait(timeout: .now() + 3.0) == .success && sCol.clips.contains { $0.transfer.offer.transferID == nOffer.transferID }, "Non-concealed clip must still flow normally")
        }

        // 11. S1-12 + F10: Independent revocation-only & allowlist-only (using valid 24-hex pk- ID!)
        run("11. S1-12 & F10 Independent revocation-only & allowlist-only rejection") {
            let code = "TRUST-11"
            let (srvID, srvKey) = makeCryptoIdentity(name: "TSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "TCli")

            do {
                let port: UInt16 = 43954
                let srv = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: port, pairingCode: code, revokedPeerIDs: [cliID.peerID], requireTrustedPeersOnly: false), deviceSigningKey: srvKey, enableBonjour: false)
                let cli = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, enableBonjour: false)
                let sCol = SyncCollector(); let cCol = SyncCollector()
                srv.delegate = sCol; cli.delegate = cCol
                srv.start(); Thread.sleep(forTimeInterval: 0.2); cli.start()
                defer { cli.stop(); srv.stop() }
                try check(cCol.connectedSem.wait(timeout: .now() + 0.9) == .timedOut, "Revocation-only must block peer")
            }

            do {
                let port: UInt16 = 43956
                let otherValidPK = "pk-0123456789abcdef01234567"
                let srv = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: port, pairingCode: code, trustedPeerIDs: [otherValidPK], revokedPeerIDs: [], requireTrustedPeersOnly: true), deviceSigningKey: srvKey, enableBonjour: false)
                let cli = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, enableBonjour: false)
                let sCol = SyncCollector(); let cCol = SyncCollector()
                srv.delegate = sCol; cli.delegate = cCol
                srv.start(); Thread.sleep(forTimeInterval: 0.2); cli.start()
                defer { cli.stop(); srv.stop() }
                try check(cCol.connectedSem.wait(timeout: .now() + 0.9) == .timedOut, "Allowlist-only must block unlisted peer")
            }
        }

        // 12. S1-11 outbound stall timeout
        run("12. S1-11 Outbound stall timeout triggers onTransferTerminated(false)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-stall-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            let testPort: UInt16 = 43958
            let code = "STALL-11"
            let (srvID, srvKey) = makeCryptoIdentity(name: "SSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "SCli")
            let server = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: testPort, pairingCode: code), deviceSigningKey: srvKey, enableBonjour: false)
            let client = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort), deviceSigningKey: cliKey, enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector()
            server.delegate = sCol; client.delegate = cCol
            server.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
            defer { client.stop(); server.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            let bigURL = tmp.appendingPathComponent("stall.mlar")
            try Data(repeating: 0xAA, count: 64 * 1024 * 1024).write(to: bigURL)
            let offer = FileDropOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, sha256: "0000", totalBytes: UInt64(64 * 1024 * 1024), chunkCount: 128, topLevelNames: ["stall.mlar"])
            let termSem = DispatchSemaphore(value: 0)
            let terminatedWithFailure = LockedBox(false)

            client.sendFileDrop(
                offer: offer,
                source: .file(url: bigURL, byteCount: offer.totalBytes, cleanupAfterSend: true),
                expectedPeerID: srvID.peerID,
                onQueued: { _ in },
                onAllChunksSent: nil,
                onTransferTerminated: { ok in
                    if !ok {
                        terminatedWithFailure.value = true
                        termSem.signal()
                    }
                }
            )
            client.runMaintenanceSweepForTesting(simulatedOutboundNowOffset: 40.0)
            try check(termSem.wait(timeout: .now() + 3.0) == .success, "Stall sweep must fire onTransferTerminated(false)")
            try check(terminatedWithFailure.value, "Expected failure termination flag")
        }

        // 13. S1-A + S0-04 + F21 + F22
        run("13. S1-A, S0-04, F21 & F22 Large TIFF->PNG replay, corrupted reject, honest status & raw TIFF fidelity") {
            let noisyTiff = try makeSyntheticTIFF(width: 1100, height: 900, noisy: true)
            try check(noisyTiff.count > 2 * 1024 * 1024, "Synthetic noisy TIFF should exceed 2 MiB")
            let origTiffSHA = PairingCrypto.sha256Hex(noisyTiff)

            try MainActor.assumeIsolated {
                let replayedPayloads = LockedBox<[OutboundClipboardPayload]>([])
                let notices = LockedBox<[String]>([])
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                let t13Cache = FileManager.default.temporaryDirectory.appendingPathComponent("mla-t13-cache-\(UUID().uuidString)", isDirectory: true)
                defer { try? FileManager.default.removeItem(at: t13Cache) }
                let engine = ClipboardEngine(localPeerID: "mac-rx", settings: ClipboardSettings(), pasteboard: pb, cacheBaseDirectory: t13Cache)
                engine.activeRemotePeerIDProvider = { "mac-tx" }
                engine.onOutboundReady = { payload, done in
                    replayedPayloads.mutate { $0.append(payload) }
                    done(.sentToWire)
                }
                engine.onStatusNotice = { msg in notices.mutate { $0.append(msg) } }

                let offer = ClipOfferPayload(transferID: UUID(), originPeerID: "mac-tx", kind: .image, sha256: origTiffSHA, totalBytes: UInt64(noisyTiff.count), chunkCount: UInt32((noisyTiff.count + MacLinkConstants.defaultChunkSize - 1) / MacLinkConstants.defaultChunkSize), isConcealed: false, mimeHint: "image/tiff", summary: "大图TIFF测试")
                engine.applyRemoteTransfer(offer: offer, hlc: HLCStamp(timestampMs: 9999999, counter: 1), payload: .inline(noisyTiff))
                try check(pumpMainRunLoop(until: { !engine.history.isEmpty }, timeout: 8.0), "Received large TIFF must record into history")

                let item = engine.history[0]
                guard case .cachedFile(let cachedURL) = item.storage else { throw TestFailure(message: "Expected .cachedFile storage") }
                defer { try? FileManager.default.removeItem(at: cachedURL) }
                try check(item.storedSHA256 != origTiffSHA, "storedSHA256 must reflect transcoded PNG digest")

                engine.replayHistoryItem(item)
                try check(pumpMainRunLoop(until: { !replayedPayloads.value.isEmpty }, timeout: 8.0), "Valid transcoded replay must succeed")
                try check(replayedPayloads.value[0].offer.sha256 == item.storedSHA256, "Replayed offer SHA must match stored PNG")

                var corrupted = try Data(contentsOf: cachedURL)
                corrupted[corrupted.count - 1] ^= 0xFF
                try corrupted.write(to: cachedURL, options: .atomic)

                let prevCount = replayedPayloads.value.count
                engine.replayHistoryItem(item)
                try check(pumpMainRunLoop(until: { !engine.history[0].canReplay }, timeout: 4.0), "Corrupted cache must be invalidated")
                try check(replayedPayloads.value.count == prevCount, "Corrupted cache must NEVER broadcast")

                let smallTiff = try makeSyntheticTIFF(width: 64, height: 48, noisy: false)
                let tiffSHA = PairingCrypto.sha256Hex(smallTiff)
                let rawTiffItem = ClipboardHistoryItem(kind: .image, summary: "本地原始TIFF", byteCount: smallTiff.count, fromRemote: false, storage: .inline(smallTiff), sha256: tiffSHA, storedSHA256: tiffSHA)
                engine.settings.wechatDualWriteEnabled = false
                let beforeTiffReplay = replayedPayloads.value.count
                engine.replayHistoryItem(rawTiffItem)
                try check(pumpMainRunLoop(until: { replayedPayloads.value.count > beforeTiffReplay }, timeout: 4.0), "Raw TIFF replay should complete")
                if let pbPNG = pb.data(forType: .png) {
                    try check(ImageTranscoder.isPNG(pbPNG), "Pasteboard .png slot must NEVER contain raw TIFF bytes (F22)")
                }
                try check(pb.data(forType: .tiff) == smallTiff, "Pasteboard .tiff slot must carry raw TIFF bytes (F22)")
            }
        }

        // 14. S0-09 + S1-08
        run("14. S0-09 & S1-08 Disconnected Finder capture rejected & in-flight Finder pack cancelled by history replay") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-t14-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
            let sampleFile = tmp.appendingPathComponent("big.bin")
            try Data(repeating: 0x33, count: 16 * 1024 * 1024).write(to: sampleFile)

            try MainActor.assumeIsolated {
                let sentOffers = LockedBox<[ClipOfferPayload]>([])
                let currentPeer = LockedBox<String?>(nil)
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                let engine = ClipboardEngine(localPeerID: "mac-a", settings: ClipboardSettings(), pasteboard: pb, cacheBaseDirectory: tmp.appendingPathComponent("clip-cache"))
                engine.activeRemotePeerIDProvider = { currentPeer.value }
                engine.onOutboundReady = { payload, done in
                    sentOffers.mutate { $0.append(payload.offer) }
                    done(.sentToWire)
                }

                try check(!engine.scheduleLocalFileBroadcastForTesting(urls: [sampleFile]), "Offline Finder capture must reject")

                currentPeer.value = "mac-b"
                try check(engine.scheduleLocalFileBroadcastForTesting(urls: [sampleFile]), "Online Finder capture should schedule")

                let textBytes = Data("newer-history-replay-text".utf8)
                let textItem = ClipboardHistoryItem(kind: .text, summary: "newer-history-replay-text", byteCount: textBytes.count, fromRemote: false, storage: .inline(textBytes), sha256: PairingCrypto.sha256Hex(textBytes))
                engine.replayHistoryItem(textItem)

                _ = pumpMainRunLoop(until: { false }, timeout: 0.8)
                let offers = sentOffers.value
                try check(offers.count == 1 && offers[0].kind == .text, "Newer history replay must cancel older Finder pack; got \(offers.map(\.kind))")
            }
        }

        // 15. F01 + F02
        run("15. F01 & F02 Real pollTick debounce: concealed toggle off->on & offline/peer-switch freeze") {
            try MainActor.assumeIsolated {
                let sent = LockedBox<[OutboundClipboardPayload]>([])
                let currentPeer = LockedBox<String?>("mac-A")
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                let t15Cache = FileManager.default.temporaryDirectory.appendingPathComponent("mla-t15-cache-\(UUID().uuidString)", isDirectory: true)
                defer { try? FileManager.default.removeItem(at: t15Cache) }
                let engine = ClipboardEngine(localPeerID: "mac-local", settings: ClipboardSettings(), pasteboard: pb, cacheBaseDirectory: t15Cache)
                engine.activeRemotePeerIDProvider = { currentPeer.value }
                engine.onOutboundReady = { p, done in
                    sent.mutate { $0.append(p) }
                    done(.sentToWire)
                }

                pb.clearContents()
                let secretItem = NSPasteboardItem()
                secretItem.setString("TopSecret-Password-123", forType: .string)
                secretItem.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                pb.writeObjects([secretItem])
                engine.triggerPollTickForTesting()

                engine.settings.syncConcealedPasswords = false
                engine.settings.syncConcealedPasswords = true
                _ = pumpMainRunLoop(until: { false }, timeout: 0.25)
                try check(sent.value.isEmpty, "Old concealed debounce task MUST NOT resurrect after off->on toggle (F01)")

                currentPeer.value = nil
                pb.clearContents()
                pb.setString("Offline-Copied-Text", forType: .string)
                engine.triggerPollTickForTesting()
                currentPeer.value = "mac-B"
                _ = pumpMainRunLoop(until: { false }, timeout: 0.25)
                try check(sent.value.isEmpty, "Content copied while offline MUST NOT deliver to peer connected during debounce (F02)")

                currentPeer.value = "mac-A"
                pb.clearContents()
                pb.setString("Copied-For-MacA-Only", forType: .string)
                engine.triggerPollTickForTesting()
                currentPeer.value = "mac-B"
                _ = pumpMainRunLoop(until: { false }, timeout: 0.25)
                try check(sent.value.isEmpty, "Content copied while connected to A MUST NOT deliver to B after mid-debounce switch (F02)")

                pb.clearContents()
                pb.setString("Stable-For-MacB", forType: .string)
                engine.triggerPollTickForTesting()
                try check(pumpMainRunLoop(until: { sent.value.count == 1 }, timeout: 0.5), "Stable connected copy should deliver")
                try check(sent.value[0].targetPeerID == "mac-B", "Expected targetPeerID mac-B")
            }
        }

        // 16. F06 + F12 STRENGTHENED: REAL ClipboardEngine image lease + lstat fail-closed + legacy flat files NOT age-deleted!
        run("16. F06 & F12 Real ClipboardEngine image memory lease, fail-closed readyDirectoryBytes & PID-only sweep") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-t16-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            // 16a (F12): Live PID dir NOT deleted; dead PID dir reclaimed; regular file named pid-* & legacy flat files NOT deleted!
            let fakeBase = tmp.appendingPathComponent("IncomingReady", isDirectory: true)
            let parentPID = Darwin.getppid()
            let liveDir = fakeBase.appendingPathComponent("pid-\(parentPID)", isDirectory: true)
            let deadDir = fakeBase.appendingPathComponent("pid-999998", isDirectory: true)
            let nonDirPIDFile = fakeBase.appendingPathComponent("pid-999997")
            let legacyFlat = fakeBase.appendingPathComponent("ready-legacy.mlar")
            try fm.createDirectory(at: liveDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: deadDir, withIntermediateDirectories: true)
            try Data("live".utf8).write(to: liveDir.appendingPathComponent("ready-live.mlar"))
            try Data("dead".utf8).write(to: deadDir.appendingPathComponent("ready-dead.mlar"))
            try Data("not-a-dir".utf8).write(to: nonDirPIDFile)
            try Data("legacy".utf8).write(to: legacyFlat)
            try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-7200)], ofItemAtPath: legacyFlat.path)

            LinkManager.sweepDeadProcessTempDirectories(in: fakeBase)
            try check(fm.fileExists(atPath: liveDir.appendingPathComponent("ready-live.mlar").path), "Live process temp dir MUST NOT be deleted (F12)")
            try check(fm.fileExists(atPath: nonDirPIDFile.path), "Regular file matching pid-* MUST NOT be deleted (F12)")
            try check(fm.fileExists(atPath: legacyFlat.path), "Legacy flat file MUST NOT be age-deleted without process ownership proof (F12)")
            if Darwin.kill(999998, 0) != 0 && errno == ESRCH {
                try check(!fm.fileExists(atPath: deadDir.path), "Dead process temp dir MUST be reclaimed (F12)")
            }

            // 16b (F06): Fail-closed disk budget when `IncomingReady` is corrupted into a regular file instead of directory!
            let badCacheRoot = tmp.appendingPathComponent("bad-cache", isDirectory: true)
            try fm.createDirectory(at: badCacheRoot, withIntermediateDirectories: true)
            try Data("not-a-dir".utf8).write(to: badCacheRoot.appendingPathComponent("IncomingReady"))
            let (dummyID, dummyKey) = makeCryptoIdentity(name: "BadCache")
            let badMgr = LinkManager(localIdentity: dummyID, config: LinkConfig(listenPort: 43960, pairingCode: "X"), deviceSigningKey: dummyKey, cacheBaseDirectory: badCacheRoot, enableBonjour: false)
            try check(badMgr.readyDirectoryBytesForTesting() == nil, "Non-directory IncomingReady must fail closed (return nil) (F06)")

            // 16c (F06 REAL ClipboardEngine image consumption chain!)
            let port: UInt16 = 43962
            let code = "LEASE-06"
            let (srvID, srvKey) = makeCryptoIdentity(name: "LSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "LCli")
            let server = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: port, pairingCode: code), deviceSigningKey: srvKey, cacheBaseDirectory: tmp.appendingPathComponent("srv-cache"), enableBonjour: false)
            let client = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, cacheBaseDirectory: tmp.appendingPathComponent("cli-cache"), enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector()
            let leaseHeldDuringImageWork = LockedBox(false)
            let imageCommitDone = LockedBox(false)
            let pasteboardAlreadyWroteAtRelease = LockedBox(false)
            var pumpedOK = false

            let tiffImg = try makeSyntheticTIFF(width: 900, height: 600, noisy: false)
            guard let pngImg = ImageTranscoder.transcodeToPNG(tiffImg) else { throw TestFailure(message: "PNG generation failed") }

            MainActor.assumeIsolated {
                let pb = NSPasteboard.withUniqueName()
                let pbNameRaw = pb.name.rawValue
                let engine = ClipboardEngine(localPeerID: srvID.peerID, settings: ClipboardSettings(), pasteboard: pb, concealedPolicy: server.concealedPolicy, cacheBaseDirectory: tmp.appendingPathComponent("clip-cache"))
                sCol.onClipReceived = { transfer in
                    let memLease = transfer.memoryLease
                    Task { @MainActor in
                        engine.applyRemoteTransfer(
                            offer: transfer.offer,
                            hlc: transfer.hlc,
                            payload: transfer.payload,
                            capturedConcealedEpoch: transfer.capturedConcealedEpoch,
                            onPayloadConsumed: {
                                let verifyAndRelease: @MainActor () -> Void = {
                                    // Verify `pb.writeObjects` already completed BEFORE lease release!
                                    let livePB = NSPasteboard(name: NSPasteboard.Name(pbNameRaw))
                                    if livePB.data(forType: .png) != nil || livePB.data(forType: .tiff) != nil {
                                        pasteboardAlreadyWroteAtRelease.value = true
                                    }
                                    memLease?.release()
                                    imageCommitDone.value = true
                                }
                                if Thread.isMainThread {
                                    MainActor.assumeIsolated(verifyAndRelease)
                                } else {
                                    Task { @MainActor in verifyAndRelease() }
                                }
                            }
                        )
                        // Immediately after applyRemoteTransfer returns, image async work is still in flight -> lease MUST still be held!
                        if server.activeDeliveredInboundMemoryBytes == UInt64(pngImg.count) {
                            leaseHeldDuringImageWork.value = true
                        }
                    }
                }
                server.delegate = sCol; client.delegate = cCol
                server.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
                defer { client.stop(); server.stop(); pb.releaseGlobally() }

                let okConn = cCol.connectedSem.wait(timeout: .now() + 5.0) == .success && sCol.connectedSem.wait(timeout: .now() + 5.0) == .success
                guard okConn else { return }

                let offer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(pngImg), totalBytes: UInt64(pngImg.count), chunkCount: UInt32((pngImg.count + MacLinkConstants.defaultChunkSize - 1) / MacLinkConstants.defaultChunkSize), isConcealed: false, mimeHint: "image/png", summary: "real-image-lease")
                client.sendClipboard(offer: offer, source: .inline(pngImg), expectedPeerID: srvID.peerID)
                pumpedOK = pumpMainRunLoop(until: { imageCommitDone.value && !engine.history.isEmpty }, timeout: 8.0)
            }
            try check(pumpedOK, "Image async commit timed out (F06)")
            try check(leaseHeldDuringImageWork.value, "Real ClipboardEngine PNG image path must retain memory lease until commit completes (F06)")
            try check(pasteboardAlreadyWroteAtRelease.value, "Pasteboard MUST already contain image data when lease releases (F06/N05)")
            try check(imageCommitDone.value && server.activeDeliveredInboundMemoryBytes == 0, "Memory lease must release cleanly to 0 after image pasteboard commit (F06)")
        }

        // 17. F14 STRENGTHENED: Hot policy update DURING an active streaming 64 MiB fileDrop!
        run("17. F14 Hot trust-policy update DURING active 64 MiB transfer keeps connection & transfer uninterrupted") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-t17-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            let port: UInt16 = 43966
            let code = "HOT-14"
            let (srvID, srvKey) = makeCryptoIdentity(name: "HotSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "HotCli")
            var srvCfg = LinkConfig(listenPort: port, pairingCode: code)
            let server = LinkManager(localIdentity: srvID, config: srvCfg, deviceSigningKey: srvKey, cacheBaseDirectory: tmp.appendingPathComponent("srv"), enableBonjour: false)
            let client = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, cacheBaseDirectory: tmp.appendingPathComponent("cli"), enableBonjour: false)
            let sCol = SyncCollector()
            sCol.postUnpackAckManager = server
            sCol.unpackRoot = tmp.appendingPathComponent("unpack")
            let cCol = SyncCollector()
            server.delegate = sCol; client.delegate = cCol
            server.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
            defer { client.stop(); server.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            let srcFile = tmp.appendingPathComponent("hot64.bin")
            try Data(repeating: 0x6B, count: 64 * 1024 * 1024).write(to: srcFile)
            let archURL = tmp.appendingPathComponent("hot64.mlar")
            let art = try DirectoryArchive.packToFile(urls: [srcFile], destinationArchiveURL: archURL)
            let offer = FileDropOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, sha256: art.sha256, totalBytes: art.archiveByteCount, chunkCount: UInt32((art.archiveByteCount + UInt64(MacLinkConstants.defaultChunkSize) - 1) / UInt64(MacLinkConstants.defaultChunkSize)), topLevelNames: art.topLevelNames)

            let statesBefore = sCol.states.count
            let qSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(offer: offer, source: .file(url: archURL, byteCount: art.archiveByteCount, cleanupAfterSend: true), expectedPeerID: srvID.peerID, onQueued: { _ in qSem.signal() })
            _ = qSem.wait(timeout: .now() + 2.0)

            // N05/#17 fix: Wait until server has received >= 1 chunk (< totalChunks), apply hot update,
            // AND verify via serial-queue `inboundProgressSnapshot` IMMEDIATELY AFTER `updateConfig` that
            // the transfer was STILL mid-stream (`1 <= receivedChunks < totalChunks`) when `updateConfig` ran!
            let waitDeadline = Date().addingTimeInterval(3.0)
            var observedMidChunk = false
            while Date() < waitDeadline {
                if server.inboundProgressSnapshot.contains(where: { $0.receivedChunks >= 1 && $0.receivedChunks < Int($0.totalChunks) }) && sCol.drops.isEmpty {
                    observedMidChunk = true
                    break
                }
                if !sCol.drops.isEmpty { break }
                Thread.sleep(forTimeInterval: 0.001)
            }
            try check(observedMidChunk, "Server must have received >= 1 chunk before hot policy update (N05/#17)")
            srvCfg.trustedPeerIDs.insert(cliID.peerID)
            server.updateConfig(srvCfg)
            // Runs on `server.queue.sync` STRICTLY AFTER `updateConfig`'s `queue.async`!
            let postUpdateSnap = server.inboundProgressSnapshot
            try check(postUpdateSnap.contains(where: { $0.receivedChunks >= 1 && $0.receivedChunks < Int($0.totalChunks) }), "Hot update MUST execute on network queue while chunks are actively mid-stream (N05/#17), got \(postUpdateSnap)")

            try check(cCol.ackSem.wait(timeout: .now() + 18.0) == .success, "In-flight 64 MiB transfer must finish after hot policy update (F14)")
            try check(cCol.acks.last?.succeeded == true && sCol.lastUnpackOK, "In-flight 64 MiB transfer must unpack cleanly")
            let statesAfter = sCol.states.dropFirst(statesBefore)
            let dropped = statesAfter.contains { if case .listening = $0 { return true }; if case .idle = $0 { return true }; return false }
            try check(!dropped, "Hot policy update MUST NOT tear down active streaming connection (F14)")
            if let dropURL = sCol.drops.last?.drop.archiveURL { try? fm.removeItem(at: dropURL) }
        }

        // 18. F13 + F09 STRENGTHENED: Atomic multi-candidate failover + unrelated pending inbound + STRICT fair-chunk order check!
        run("18. F13 & F09 Atomic EOF failover (with pending inbound) & strict <=3 small-chunk fair interleaving order") {
            let badPort: UInt16 = 43970
            let goodPort: UInt16 = 43972
            let code = "FAILOVER-18"
            let ((cliID, cliKey), (goodID, goodKey)) = makeSortedCryptoPair(lowName: "FailoverCli", highName: "GoodSrv")

            let badHits = LockedBox(0)
            let badClosedUptime = LockedBox<TimeInterval?>(nil)
            let badListener = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: badPort)!)
            let badQueue = DispatchQueue(label: "test.bad.eof")
            badListener.newConnectionHandler = { conn in
                badHits.mutate { $0 += 1 }
                conn.start(queue: badQueue)
                badQueue.asyncAfter(deadline: .now() + 0.25) {
                    badClosedUptime.value = badClosedUptime.value ?? ProcessInfo.processInfo.systemUptime
                    conn.cancel()
                }
            }
            defer { badListener.cancel() }
            try startAndWaitListenerReady(badListener, queue: badQueue)

            // Raw v3 listener for good peer so we can record exact wire frame order (with transferID & chunkIndex) for strict F09 verification!
            let goodQueue = DispatchQueue(label: "test.good.v3")
            let goodListener = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: goodPort)!)
            struct WireChunkEvent {
                let isLarge: Bool
                let transferID: UUID
                let chunkIndex: UInt32
            }
            let wireEvents = LockedBox<[WireChunkEvent]>([])
            let allDoneSem = DispatchSemaphore(value: 0)
            let largeChunkCountBox = LockedBox(0)
            let smallChunkCountBox = LockedBox(0)
            let largeTransferID = UUID()
            let goodSessions = LockedBox<[RawV3TestPeerSession]>([])
            let clientConnectedOnce = DispatchSemaphore(value: 0)
            let goodAcceptedUptime = LockedBox<TimeInterval?>(nil)
            let goodConfirmAt = LockedBox<Date?>(nil)

            goodListener.newConnectionHandler = { conn in
                goodAcceptedUptime.value = goodAcceptedUptime.value ?? ProcessInfo.processInfo.systemUptime
                let peerSess = RawV3TestPeerSession(conn: conn, queue: goodQueue, serverIdentity: goodID, serverKey: goodKey, pairingCode: code) { sess, frame in
                    if frame.type == .handshakeConfirm {
                        goodConfirmAt.value = goodConfirmAt.value ?? Date()
                        clientConnectedOnce.signal()
                    } else if frame.type == .ping {
                        sess.sendEncrypted(type: .pong, payload: frame.payload)
                    } else if frame.type == .clipChunk {
                        if let (tid, idx, _) = try? FrameCodec.decodeChunkPayload(frame.payload) {
                            if tid == largeTransferID {
                                wireEvents.mutate { $0.append(WireChunkEvent(isLarge: true, transferID: tid, chunkIndex: idx)) }
                                largeChunkCountBox.mutate { $0 += 1 }
                            } else {
                                wireEvents.mutate { $0.append(WireChunkEvent(isLarge: false, transferID: tid, chunkIndex: idx)) }
                                smallChunkCountBox.mutate { $0 += 1 }
                            }
                        }
                    } else if frame.type == .clipCommit {
                        if largeChunkCountBox.value == 32 && smallChunkCountBox.value == 8 {
                            allDoneSem.signal()
                        }
                    }
                }
                goodSessions.mutate { $0.append(peerSess) }
                peerSess.start()
            }
            defer { goodListener.cancel(); goodSessions.value.forEach { $0.close() } }
            try startAndWaitListenerReady(goodListener, queue: goodQueue)

            let clientPort: UInt16 = 43973
            let client = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: clientPort, pairingCode: code), deviceSigningKey: cliKey, enableBonjour: false)
            let cCol = SyncCollector()
            client.delegate = cCol
            client.start()
            defer { client.stop() }
            Thread.sleep(forTimeInterval: 0.25)

            // Open an unrelated silent inbound TCP connection to client and CONFIRM `pendingInboundCountForTesting >= 1`!
            let silentInbound = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: clientPort)!, using: .tcp)
            silentInbound.start(queue: badQueue)
            defer { silentInbound.cancel() }
            let inboundDeadline = Date().addingTimeInterval(2.0)
            while Date() < inboundDeadline && client.pendingInboundCountForTesting == 0 {
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(client.pendingInboundCountForTesting >= 1, "Unrelated silent inbound must be pending before failover test (N05/#18)")

            // Register BOTH endpoints atomically: "bonjour-1-bad" strictly sorts BEFORE "bonjour-2-good"!
            client.registerDiscoveredEndpointsForTesting([
                (peerID: "bonjour-1-bad", name: "BadPeer", host: "127.0.0.1", port: badPort),
                (peerID: "bonjour-2-good", name: "GoodPeer", host: "127.0.0.1", port: goodPort),
            ])

            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Client must fail over past EOF candidate even with pending inbound (F13)")
            try check(clientConnectedOnce.wait(timeout: .now() + 2.0) == .success, "Good v3 server must receive handshakeConfirm")
            try check(badHits.value >= 1, "Atomic registration must dial bad candidate FIRST before failover (N05/#18)")
            try check(badClosedUptime.value != nil && goodAcceptedUptime.value != nil && badClosedUptime.value! <= goodAcceptedUptime.value!, "Bad candidate cancel/EOF must precede good failover dial accept (N05/#18): badHits=\(badHits.value), badClosed=\(String(describing: badClosedUptime.value)), goodAccepted=\(String(describing: goodAcceptedUptime.value))")
            try check(cCol.lastConnectedPeerID == goodID.peerID, "Expected failover to \(goodID.peerID), got \(cCol.lastConnectedPeerID)")

            // 18b (F09 + N05): Stream 16 MiB (32 chunks) large image + 4 TWO-CHUNK small clips (1 MiB = 2 chunks each, 8 small chunks)
            // so the 2+1=3 remaining-quota boundary across clips is deterministically exercised while L chunks remain!
            let bigData = Data(repeating: 0x5A, count: 16 * 1024 * 1024)
            let bigOffer = ClipOfferPayload(transferID: largeTransferID, originPeerID: cliID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(bigData), totalBytes: UInt64(bigData.count), chunkCount: 32, isConcealed: false, mimeHint: "image/png", summary: "fair-large")
            client.sendClipboard(offer: bigOffer, source: .inline(bigData), expectedPeerID: goodID.peerID)
            let smallTwoChunk = Data(repeating: 0x3C, count: 1024 * 1024) // 2 chunks, <= 2 MiB -> small lane!
            let smallSHA = PairingCrypto.sha256Hex(smallTwoChunk)
            for i in 0..<4 {
                client.sendClipboard(offer: ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .image, sha256: smallSHA, totalBytes: UInt64(smallTwoChunk.count), chunkCount: 2, isConcealed: false, mimeHint: "image/png", summary: "sm\(i)"), source: .inline(smallTwoChunk), expectedPeerID: goodID.peerID)
            }
            try check(allDoneSem.wait(timeout: .now() + 10.0) == .success, "All 32 large + 8 two-chunk small slices must complete")
            let events = wireEvents.value
            var maxConsecutiveSWhileLRemains = 0
            var smallChunksWhileLRemains = 0
            var sawLInterruptingSmall = false
            var sawCrossMessageQuota3ThenL = false
            var sawAnyS = false
            var sawLAfterS = false
            var curSRun: [WireChunkEvent] = []
            var seenL = 0
            for ev in events {
                if ev.isLarge {
                    if curSRun.count == 3
                        && Set(curSRun.map(\.transferID)).count >= 2
                        && curSRun.map(\.chunkIndex) == [0, 1, 0]
                        && seenL < 32 {
                        sawCrossMessageQuota3ThenL = true
                    }
                    seenL += 1
                    curSRun.removeAll()
                    if sawAnyS { sawLAfterS = true }
                } else {
                    if sawLAfterS { sawLInterruptingSmall = true }
                    sawAnyS = true
                    if seenL < 32 {
                        smallChunksWhileLRemains += 1
                        curSRun.append(ev)
                        maxConsecutiveSWhileLRemains = max(maxConsecutiveSWhileLRemains, curSRun.count)
                    }
                }
            }
            let trace = events.map { $0.isLarge ? "L\($0.chunkIndex)" : "S(\($0.transferID.uuidString.prefix(4)):\($0.chunkIndex))" }.joined(separator: ",")
            try check(smallChunksWhileLRemains > 0 && sawLInterruptingSmall, "Large stream MUST genuinely interleave between small chunks (S->L->S) before completing (N05/#18), order=\(trace)")
            try check(maxConsecutiveSWhileLRemains <= MacLinkConstants.smallFramesPerFairLargeChunk, "Small chunks exceeded strict fair cap of 3 while large stream active (got \(maxConsecutiveSWhileLRemains), order=\(trace)) (F09)")
            try check(sawCrossMessageQuota3ThenL, "Expected deterministic 2+1=3 cross-message small-chunk quota followed immediately by L (N05/#18), order=\(trace)")
        }

        // 19. F08 + N03: Reject v2 handshake, reject v0.1.3 ping-as-upgrade-confirm, AND verify NFC vs NFD pairing code restart!
        run("19. F08 & N03 Protocol v3 strictness, no v0.1.3 upgrade fallback & UTF-8 pairingCode comparison") {
            let (idA, keyA) = makeCryptoIdentity(name: "V3A")
            let (idB, keyB) = makeCryptoIdentity(name: "V3B")
            let v2ID = PeerIdentity(peerID: idA.peerID, deviceName: "OldV2", osVersion: "15.8", protocolVersion: 2, identityPublicKey: idA.identityPublicKey)
            var v2Rejected = false
            do { _ = try PairingCrypto.makeClientInit(identity: v2ID, pairingCode: "CODE-3", signingKey: keyA) } catch MacLinkError.unsupportedProtocolVersion(2) { v2Rejected = true }
            try check(v2Rejected, "Protocol v2 must be rejected in v3 (F08)")

            // N03: NFC vs NFD canonically-equivalent strings MUST compare unequal in LinkConfig!
            let cfgNFC = LinkConfig(listenPort: 43974, pairingCode: "caf\u{00E9}")
            let cfgNFD = LinkConfig(listenPort: 43974, pairingCode: "cafe\u{0301}")
            try check(cfgNFC != cfgNFD, "LinkConfig must compare pairingCode by UTF-8 bytes, not Unicode canonical equivalence (N03)")

            // Real updateConfig NFC -> NFD reconnect rejection test!
            let port: UInt16 = 43974
            let srv = LinkManager(localIdentity: idB, config: LinkConfig(listenPort: port, pairingCode: "caf\u{00E9}"), deviceSigningKey: keyB, enableBonjour: false)
            let cli = LinkManager(localIdentity: idA, config: LinkConfig(listenPort: port + 1, pairingCode: "caf\u{00E9}", manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: keyA, enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector()
            srv.delegate = sCol; cli.delegate = cCol
            srv.start(); Thread.sleep(forTimeInterval: 0.35); cli.start()
            defer { cli.stop(); srv.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 6.0) == .success, "Initial NFC pairing should connect; cStates=\(cCol.states) sStates=\(sCol.states)")
            try check(sCol.connectedSem.wait(timeout: .now() + 4.0) == .success, "Server initial NFC confirm should complete")
            cli.updateConfig(LinkConfig(listenPort: port + 1, pairingCode: "cafe\u{0301}", manualPeerHost: "127.0.0.1", manualPeerPort: port))
            try check(sCol.authFailSem.wait(timeout: .now() + 8.0) == .success, "NFC -> NFD updateConfig MUST restart & fail auth on NFC server (N03); cStates=\(cCol.states) sStates=\(sCol.states)")
            Thread.sleep(forTimeInterval: 0.15)
            try check(cli.activeConnectionSummary == nil, "NFD client must NOT stay connected to NFC server (N03)")

            // F08: Probe receiving `.ping` instead of reverse `handshakeConfirm` MUST NOT promote!
            let probePort: UInt16 = 43976
            let pingQueue = DispatchQueue(label: "test.f08.ping")
            let pingListener = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: probePort)!)
            let pingSessions = LockedBox<[RawV3TestPeerSession]>([])
            let probeSawPing = DispatchSemaphore(value: 0)
            let pCode = "PROBE-V3"
            let (pCliID, pCliKey) = makeCryptoIdentity(name: "PCli")
            let (pSrvID, pSrvKey) = makeCryptoIdentity(name: "PSrv")
            pingListener.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: pingQueue, serverIdentity: pSrvID, serverKey: pSrvKey, pairingCode: pCode, sendPingInsteadOfUpgradeConfirm: true) { _, frame in
                    if frame.type == .handshakeConfirm { probeSawPing.signal() }
                }
                pingSessions.mutate { $0.append(s) }
                s.start()
            }
            defer { pingListener.cancel(); pingSessions.value.forEach { $0.close() } }
            try startAndWaitListenerReady(pingListener, queue: pingQueue)

            let realSrvPort: UInt16 = 43978
            let realSrv = LinkManager(localIdentity: pSrvID, config: LinkConfig(listenPort: realSrvPort, pairingCode: pCode), deviceSigningKey: pSrvKey, enableBonjour: false)
            let probeCli = LinkManager(localIdentity: pCliID, config: LinkConfig(listenPort: realSrvPort + 1, pairingCode: pCode, manualPeerHost: "127.0.0.1", manualPeerPort: realSrvPort), deviceSigningKey: pCliKey, enableBonjour: false)
            let rsCol = SyncCollector(); let pcCol = SyncCollector()
            realSrv.delegate = rsCol; probeCli.delegate = pcCol
            realSrv.start(); Thread.sleep(forTimeInterval: 0.2); probeCli.start()
            defer { probeCli.stop(); realSrv.stop() }
            try check(pcCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Initial link failed")
            let statesBefore = pcCol.states.count
            _ = probeCli.startUpgradeProbeForTesting(targetPeerID: pSrvID.peerID, host: "127.0.0.1", port: probePort)
            try check(probeSawPing.wait(timeout: .now() + 3.0) == .success, "Fake v0.1.3 ping probe did not complete")
            Thread.sleep(forTimeInterval: 0.35)
            // Original connection stays active (zero teardown/reconnect), and the spoofed ping probe must be dropped!
            let teardownEvents = pcCol.states.dropFirst(statesBefore).filter {
                if case .listening = $0 { return true }
                if case .idle = $0 { return true }
                if case .connecting = $0 { return true }
                return false
            }
            try check(teardownEvents.isEmpty, "v0.1.3 `.ping` frame MUST NOT disturb healthy link (F08), saw \(teardownEvents)")
            let probeClosed = pingSessions.value.allSatisfy { $0.isClosedFlag }
            try check(probeClosed, "v0.1.3 `.ping` upgrade probe must be rejected & closed by Protocol v3 client (F08)")
        }

        // 20. F07 Gap A + Gap B: Old-link EOF before confirm preserves deferred; stale confirm drains cleanly without dropping newer link!
        run("20. F07 Gap A (old-link EOF before upgrade confirm) & Gap B (stale confirm drains deferred safely)") {
            let code = "UPGRADE-07"
            let (srvID, srvKey) = makeCryptoIdentity(name: "UpSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "UpCli")
            let q = DispatchQueue(label: "test.f07")
            let portA: UInt16 = 43980
            let portP: UInt16 = 43982
            let listenerA = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portA)!)
            let listenerP = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP)!)
            let sessA = LockedBox<RawV3TestPeerSession?>(nil)
            let sessP = LockedBox<RawV3TestPeerSession?>(nil)
            let gotProbeConfirmSem = DispatchSemaphore(value: 0)
            let gotDeferredOnPSem = DispatchSemaphore(value: 0)
            let deferredTextBox = LockedBox<String?>(nil)
            let deferredChunks = LockedBox<Data>(Data())
            let deferredExpectedID = LockedBox<UUID?>(nil)
            let framesOnP = LockedBox<[String]>([])

            listenerA.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code) { sess, frame in
                    if frame.type == .ping { sess.sendEncrypted(type: .pong, payload: frame.payload) }
                }
                sessA.value = s; s.start()
            }
            let sendConfirmErr = LockedBox<String>("not_sent")
            listenerP.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code, holdUpgradeConfirm: true) { sess, frame in
                    framesOnP.mutate { $0.append("\(frame.type)") }
                    if frame.type == .handshakeConfirm {
                        gotProbeConfirmSem.signal()
                    } else if frame.type == .ping {
                        sess.sendEncrypted(type: .pong, payload: frame.payload)
                    } else if frame.type == .clipOffer {
                        if let off = try? JSONDecoder().decode(ClipOfferPayload.self, from: frame.payload) {
                            deferredExpectedID.value = off.transferID
                            deferredChunks.value = Data()
                        }
                    } else if frame.type == .clipChunk {
                        if let (tid, _, d) = try? FrameCodec.decodeChunkPayload(frame.payload), tid == deferredExpectedID.value {
                            deferredChunks.mutate { $0.append(d) }
                        }
                    } else if frame.type == .clipCommit {
                        deferredTextBox.value = String(data: deferredChunks.value, encoding: .utf8)
                        gotDeferredOnPSem.signal()
                    }
                }
                sessP.value = s; s.start()
            }
            _ = sendConfirmErr
            defer { listenerA.cancel(); listenerP.cancel(); sessA.value?.close(); sessP.value?.close() }
            try startAndWaitListenerReady(listenerA, queue: q)
            try startAndWaitListenerReady(listenerP, queue: q)

            let cli = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: 43983, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: portA), deviceSigningKey: cliKey, enableBonjour: false)
            let cCol = SyncCollector()
            cli.delegate = cCol
            cli.start()
            defer { cli.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Initial A connect failed")

            // Initiate upgrade probe P (server holds reverse confirm!)
            guard let txID = cli.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP) else {
                throw TestFailure(message: "Failed to start upgrade probe P")
            }
            try check(gotProbeConfirmSem.wait(timeout: .now() + 3.0) == .success, "Probe P confirm did not arrive at server")
            Thread.sleep(forTimeInterval: 0.1)

            // Queue clipboard T while P awaits reverse confirm
            let deferredPayload = Data("survives-old-link-eof".utf8)
            let offer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(deferredPayload), totalBytes: UInt64(deferredPayload.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "deferred")
            cli.sendClipboard(offer: offer, source: .inline(deferredPayload), expectedPeerID: srvID.peerID)
            Thread.sleep(forTimeInterval: 0.1)
            try check(cli.transferCountersSnapshot.deferredOutbound == 1, "Transfer T must be deferred under probe transaction")

            // Gap A: Close old link A BEFORE server releases reverse confirm on P!
            sessA.value?.close()
            let nilDeadline = Date().addingTimeInterval(2.0)
            while Date() < nilDeadline && cli.activeConnectionSummary != nil {
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(cli.activeConnectionSummary == nil, "Old activePeer must become nil after EOF before probe confirm (F07 Gap A)")
            try check(cli.transferCountersSnapshot.deferredOutbound == 1, "Old-link EOF MUST NOT destroy deferred transfer while upgrade probe is live (F07 Gap A)")

            // F07 REAL HIJACK TEST (N05/#20): Dial ordinary inbound peer B immediately (`reconnectNow()` bypasses 400ms delay!)
            // and DETERMINISTICALLY assert `cli` actually completed handshake with B and rejected it via the F07 guard!
            let (hijackID, hijackKey) = makeCryptoIdentity(name: "HijackB")
            let hijacker = LinkManager(localIdentity: hijackID, config: LinkConfig(listenPort: 43992, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: 43983), deviceSigningKey: hijackKey, enableBonjour: false)
            let hCol = SyncCollector()
            hijacker.delegate = hCol
            hijacker.start()
            hijacker.reconnectNow()
            defer { hijacker.stop() }
            let rejectDeadline = Date().addingTimeInterval(2.5)
            while Date() < rejectDeadline && cli.rejectedOrdinaryDuringUpgradeCountForTesting == 0 {
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(cli.rejectedOrdinaryDuringUpgradeCountForTesting >= 1, "Hijack peer B MUST actually complete handshake and be rejected by F07 guard (N05/#20)")
            try check(cli.activeConnectionSummary == nil, "Ordinary inbound peer B MUST NOT hijack activePeer while upgrade probe awaits confirm (F07)")
            try check(cli.transferCountersSnapshot.deferredOutbound == 1, "Rejected hijack B must leave deferred transfer T intact (F07)")
            hijacker.stop()

            // Now server releases matching reverse confirm on P -> P promotes & delivers T!
            let sentConfirm = sessP.value != nil
            let pClosedBefore = sessP.value?.isClosedFlag ?? true
            let capturedID = sessP.value?.capturedUpgradeConfirm?.upgradeID?.uuidString ?? "nil"
            sessP.value?.sendUpgradeConfirm(upgradeID: txID)
            try check(gotDeferredOnPSem.wait(timeout: .now() + 4.0) == .success, "Deferred transfer must arrive over promoted probe P (F07 Gap A); sentConfirm=\(sentConfirm) pClosedBefore=\(pClosedBefore) pClosedAfter=\(sessP.value?.isClosedFlag ?? true) txID=\(txID) capturedID=\(capturedID) framesOnP=\(framesOnP.value) counters=\(cli.transferCountersSnapshot) states=\(cCol.states)")
            try check(deferredTextBox.value == "survives-old-link-eof", "Deferred payload mismatch")
            try check(cli.transferCountersSnapshot.deferredOutbound == 0, "Deferred queue must be empty after promotion")

            // Gap B (N05/#20): Test VALID `upgradeID` from stale probe P2 arriving AFTER another probe P3 already replaced P!
            let portP2: UInt16 = 43984
            let portP3: UInt16 = 43985
            let listenerP2 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP2)!)
            let listenerP3 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP3)!)
            let sessP2 = LockedBox<RawV3TestPeerSession?>(nil)
            let sessP3 = LockedBox<RawV3TestPeerSession?>(nil)
            let gotP2Sem = DispatchSemaphore(value: 0)
            let gotP3Sem = DispatchSemaphore(value: 0)
            let p3PromotedPingSem = DispatchSemaphore(value: 0)
            let p2ClosedSem = DispatchSemaphore(value: 0)
            let p3DrainedClipSem = DispatchSemaphore(value: 0)
            let p3ClipChunks = LockedBox(Data())
            let p3ClipText = LockedBox<String?>(nil)
            let gapBExpectedID = LockedBox<UUID?>(nil)
            listenerP2.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(
                    conn: conn,
                    queue: q,
                    serverIdentity: srvID,
                    serverKey: srvKey,
                    pairingCode: code,
                    holdUpgradeConfirm: true,
                    onEncryptedFrame: { _, frame in
                        if frame.type == .handshakeConfirm { gotP2Sem.signal() }
                    },
                    onClosed: { p2ClosedSem.signal() }
                )
                sessP2.value = s; s.start()
            }
            listenerP3.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code, holdUpgradeConfirm: true, ignorePeerHalfClose: true) { sess, frame in
                    if frame.type == .handshakeConfirm {
                        gotP3Sem.signal()
                    } else if frame.type == .ping {
                        sess.sendEncrypted(type: .pong, payload: frame.payload)
                        p3PromotedPingSem.signal()
                    } else if frame.type == .clipOffer {
                        if let off = try? JSONDecoder().decode(ClipOfferPayload.self, from: frame.payload) {
                            gapBExpectedID.value = off.transferID
                        }
                    } else if frame.type == .clipChunk {
                        if let (tid, _, d) = try? FrameCodec.decodeChunkPayload(frame.payload), tid == gapBExpectedID.value {
                            p3ClipChunks.mutate { $0.append(d) }
                        }
                    } else if frame.type == .clipCommit {
                        p3ClipText.value = String(data: p3ClipChunks.value, encoding: .utf8)
                        p3DrainedClipSem.signal()
                    }
                }
                sessP3.value = s; s.start()
            }
            defer { listenerP2.cancel(); listenerP3.cancel(); sessP2.value?.close(); sessP3.value?.close() }
            try startAndWaitListenerReady(listenerP2, queue: q)
            try startAndWaitListenerReady(listenerP3, queue: q)

            guard let txID2 = cli.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP2) else {
                throw TestFailure(message: "Failed to start probe P2")
            }
            try check(gotP2Sem.wait(timeout: .now() + 3.0) == .success, "Probe P2 confirm missing")
            Thread.sleep(forTimeInterval: 0.1)
            let gapBOffer = ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(Data("gap-b".utf8)), totalBytes: 5, chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "gap-b")
            cli.sendClipboard(offer: gapBOffer, source: .inline(Data("gap-b".utf8)), expectedPeerID: srvID.peerID)
            Thread.sleep(forTimeInterval: 0.1)

            // Promote P3 first and DETERMINISTICALLY verify P3 received initial ping as activePeer before sending stale P2 confirm!
            guard let txID3 = cli.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP3) else {
                throw TestFailure(message: "Failed to start probe P3")
            }
            try check(gotP3Sem.wait(timeout: .now() + 3.0) == .success, "Probe P3 confirm missing")
            sessP3.value?.sendUpgradeConfirm(upgradeID: txID3)
            try check(p3PromotedPingSem.wait(timeout: .now() + 3.0) == .success, "P3 must be promoted and send active ping BEFORE stale P2 confirm (N05/#20)")

            // Now deliver P2's VALID `txID2` -> hits `existing.id != expectedExistingID` arbitration rejection directly!
            sessP2.value?.sendUpgradeConfirm(upgradeID: txID2)
            try check(p2ClosedSem.wait(timeout: .now() + 3.0) == .success, "Stale probe P2 must be closed by arbitration rejection (N05/#20)")
            try check(p3DrainedClipSem.wait(timeout: .now() + 3.0) == .success && p3ClipText.value == "gap-b", "Deferred clip from rejected P2 MUST drain and deliver onto active P3 (N05/#20)")
            try check(cli.transferCountersSnapshot.deferredOutbound == 0, "Stale valid-txID probe rejection MUST drain deferred queue (F07 Gap B)")
            try check(cli.activeConnectionSummary?.peerID == srvID.peerID, "Newer active connection P3 must stay alive after stale probe reject (F07 Gap B)")
            try check(sessP3.value?.isClosedFlag == false, "P3 socket must NOT be closed by stale P2 confirm (F07 Gap B)")

            // 20c (E01): Upgrade confirmation while old link P3 STILL has an in-flight inbound transfer!
            // Both sides MUST promote P4 (zero split-brain) while P3 gracefully drains its remaining inbound chunk + commit!
            let portP4: UInt16 = 43993
            let listenerP4 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP4)!)
            let sessP4 = LockedBox<RawV3TestPeerSession?>(nil)
            let gotP4Sem = DispatchSemaphore(value: 0)
            let p4OutSem = DispatchSemaphore(value: 0)
            let p4OutChunks = LockedBox(Data())
            let p4OutText = LockedBox<String?>(nil)
            let p4OutExpectedID = LockedBox<UUID?>(nil)
            listenerP4.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code, holdUpgradeConfirm: true, ignorePeerHalfClose: true) { sess, frame in
                    if frame.type == .handshakeConfirm {
                        gotP4Sem.signal()
                    } else if frame.type == .ping {
                        sess.sendEncrypted(type: .pong, payload: frame.payload)
                    } else if frame.type == .clipOffer {
                        if let off = try? JSONDecoder().decode(ClipOfferPayload.self, from: frame.payload) {
                            p4OutExpectedID.value = off.transferID
                        }
                    } else if frame.type == .clipChunk {
                        if let (tid, _, d) = try? FrameCodec.decodeChunkPayload(frame.payload), tid == p4OutExpectedID.value {
                            p4OutChunks.mutate { $0.append(d) }
                        }
                    } else if frame.type == .clipCommit {
                        p4OutText.value = String(data: p4OutChunks.value, encoding: .utf8)
                        p4OutSem.signal()
                    }
                }
                sessP4.value = s; s.start()
            }
            defer { listenerP4.cancel(); sessP4.value?.close() }
            try startAndWaitListenerReady(listenerP4, queue: q)

            guard let txID4 = cli.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP4) else {
                throw TestFailure(message: "Failed to start probe P4")
            }
            try check(gotP4Sem.wait(timeout: .now() + 3.0) == .success, "Probe P4 confirm missing")
            Thread.sleep(forTimeInterval: 0.1)

            // Queue deferred outbound clip on cli under txID4 AND start an in-flight 2-chunk inbound transfer on old link P3!
            let e01OutData = Data("e01-deferred-ok".utf8)
            cli.sendClipboard(
                offer: ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(e01OutData), totalBytes: UInt64(e01OutData.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "e01-out"),
                source: .inline(e01OutData),
                expectedPeerID: srvID.peerID
            )
            let e01InPart0 = Data(repeating: 0x45, count: MacLinkConstants.defaultChunkSize)
            let e01InPart1 = Data("e01-drain-survived".utf8)
            let e01InFull = e01InPart0 + e01InPart1
            let e01InID = UUID()
            let e01InOffer = ClipOfferPayload(transferID: e01InID, originPeerID: srvID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(e01InFull), totalBytes: UInt64(e01InFull.count), chunkCount: 2, isConcealed: false, mimeHint: "image/png", summary: "e01-in")
            if let offerBytes = try? JSONEncoder().encode(e01InOffer) {
                sessP3.value?.sendEncrypted(type: .clipOffer, payload: offerBytes)
            }
            sessP3.value?.sendEncrypted(type: .clipChunk, payload: FrameCodec.encodeChunkPayload(transferID: e01InID, chunkIndex: 0, data: e01InPart0))
            let inActiveDeadline = Date().addingTimeInterval(2.0)
            while Date() < inActiveDeadline && cli.transferCountersSnapshot.activeInbound == 0 {
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(cli.transferCountersSnapshot.activeInbound == 1, "Old link P3 must have active inbound transfer before P4 confirm (E01)")

            // Now confirm P4 while P3 still has active inbound transfer -> P4 promotes AND P3 enters graceful drain!
            sessP4.value?.sendUpgradeConfirm(upgradeID: txID4)
            try check(p4OutSem.wait(timeout: .now() + 3.0) == .success && p4OutText.value == "e01-deferred-ok", "P4 MUST promote and deliver deferred outbound despite P3 inbound drain (E01)")
            try check(cli.drainingConnectionCountForTesting == 1, "Old link P3 must remain in graceful read-only drain until inbound completes (E01)")

            // Finish sending remaining chunk + commit + write-side FIN on draining P3 -> cli receives full inbound AND closes draining P3!
            sessP3.value?.sendEncrypted(type: .clipChunk, payload: FrameCodec.encodeChunkPayload(transferID: e01InID, chunkIndex: 1, data: e01InPart1))
            if let commitBytes = try? JSONEncoder().encode(ClipCommitPayload(transferID: e01InID, sha256: e01InOffer.sha256)) {
                sessP3.value?.sendEncrypted(type: .clipCommit, payload: commitBytes)
            }
            sessP3.value?.sendHalfClose()
            try check(cCol.clipSem.wait(timeout: .now() + 3.0) == .success, "In-flight inbound on draining P3 MUST complete cleanly without aborting (E01)")
            if let lastClip = cCol.clips.last?.transfer, case .inline(let rxBytes) = lastClip.payload {
                try check(rxBytes == e01InFull, "Drained inbound payload mismatch (E01)")
            } else {
                throw TestFailure(message: "Expected inline drained inbound payload (E01)")
            }
            let drainDoneDeadline = Date().addingTimeInterval(2.0)
            while Date() < drainDoneDeadline && cli.drainingConnectionCountForTesting > 0 {
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(cli.drainingConnectionCountForTesting == 0, "Draining connection P3 must close immediately after FIN & inbound completion (E01)")

            // 20d (E01 unregistered pre-cutoff Offer + J02 global draining memory budget + J01 hot revoke & pause cancel + J03 peer ACK isolation):
            let portP5: UInt16 = 43994
            let listenerP5 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP5)!)
            let sessP5 = LockedBox<RawV3TestPeerSession?>(nil)
            let gotP5Sem = DispatchSemaphore(value: 0)
            let p5PingSem = DispatchSemaphore(value: 0)
            let p5BadAckCount = LockedBox(0)
            listenerP5.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code, holdUpgradeConfirm: true, ignorePeerHalfClose: true) { sess, frame in
                    if frame.type == .handshakeConfirm { gotP5Sem.signal() }
                    else if frame.type == .ping { sess.sendEncrypted(type: .pong, payload: frame.payload); p5PingSem.signal() }
                    else if frame.type == .fileDropAck { p5BadAckCount.mutate { $0 += 1 } }
                }
                sessP5.value = s; s.start()
            }
            defer { listenerP5.cancel(); sessP5.value?.close() }
            try startAndWaitListenerReady(listenerP5, queue: q)

            guard let txID5 = cli.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP5) else {
                throw TestFailure(message: "Failed to start probe P5")
            }
            try check(gotP5Sem.wait(timeout: .now() + 3.0) == .success, "Probe P5 confirm missing")
            // Confirm P5 FIRST (P4 has zero registered inbound transfers), then immediately deliver a pre-cutoff
            // unregistered Offer + Chunk + Commit + FIN on draining P4!
            sessP5.value?.sendUpgradeConfirm(upgradeID: txID5)
            try check(p5PingSem.wait(timeout: .now() + 3.0) == .success, "P5 must promote before unregistered pre-FIN offer test (E01)")
            let unregBytes = Data("unregistered-offer-survived-upgrade".utf8)
            let unregID = UUID()
            let unregOffer = ClipOfferPayload(transferID: unregID, originPeerID: srvID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(unregBytes), totalBytes: UInt64(unregBytes.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "e01-unreg")
            if let b = try? JSONEncoder().encode(unregOffer) { sessP4.value?.sendEncrypted(type: .clipOffer, payload: b) }
            sessP4.value?.sendEncrypted(type: .clipChunk, payload: FrameCodec.encodeChunkPayload(transferID: unregID, chunkIndex: 0, data: unregBytes))
            if let cb = try? JSONEncoder().encode(ClipCommitPayload(transferID: unregID, sha256: unregOffer.sha256)) { sessP4.value?.sendEncrypted(type: .clipCommit, payload: cb) }
            sessP4.value?.sendHalfClose()
            try check(cCol.clipSem.wait(timeout: .now() + 3.0) == .success, "Pre-FIN unregistered Offer on draining P4 MUST be registered & delivered (E01)")
            if let gotLast = cCol.clips.last?.transfer, case .inline(let rxB) = gotLast.payload {
                try check(rxB == unregBytes, "Unregistered drained Offer bytes mismatch (E01)")
            } else {
                throw TestFailure(message: "Expected inline unregistered drained payload (E01)")
            }
            let p4DrainDeadline = Date().addingTimeInterval(2.0)
            while Date() < p4DrainDeadline && cli.drainingConnectionCountForTesting > 0 {
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(cli.drainingConnectionCountForTesting == 0, "P4 must close immediately after FIN (E01)")

            // J02 + J01: Start a 64 MiB concealed memory rx on P5, upgrade to P6 (P5 drains 64 MiB),
            // verify P6 CANNOT reserve another 65 MiB (wait: maxImageBytes=64 MiB, so try 64 MiB + 1 MiB -> verify 64 MiB + 64 MiB = 128 OK, 64+64+1 > 128 rejected!),
            // then test hot pause cancels draining clipboard rx AND hot revoke closes draining connection!
            let portP6: UInt16 = 43995
            let listenerP6 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP6)!)
            let sessP6 = LockedBox<RawV3TestPeerSession?>(nil)
            let gotP6Sem = DispatchSemaphore(value: 0)
            let p6PingSem = DispatchSemaphore(value: 0)
            let p6AckSem = DispatchSemaphore(value: 0)
            let p6AckIDs = LockedBox<[UUID]>([])
            let p6AckPayloads = LockedBox<[FileDropAckPayload]>([])
            let p6CancelIDs = LockedBox<[UUID]>([])
            let p6CancelSem = DispatchSemaphore(value: 0)
            listenerP6.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code, holdUpgradeConfirm: true, ignorePeerHalfClose: true) { sess, frame in
                    if frame.type == .handshakeConfirm { gotP6Sem.signal() }
                    else if frame.type == .ping { sess.sendEncrypted(type: .pong, payload: frame.payload); p6PingSem.signal() }
                    else if frame.type == .transferCancel {
                        if let c = try? JSONDecoder().decode(TransferCancelPayload.self, from: frame.payload), c.reason == "memory_budget_exceeded" {
                            p6CancelIDs.mutate { $0.append(c.transferID) }
                            p6CancelSem.signal()
                        }
                    }
                    else if frame.type == .fileDropAck {
                        if let ack = try? JSONDecoder().decode(FileDropAckPayload.self, from: frame.payload) {
                            p6AckIDs.mutate { $0.append(ack.transferID) }
                            p6AckPayloads.mutate { $0.append(ack) }
                            p6AckSem.signal()
                        }
                    }
                }
                sessP6.value = s; s.start()
            }
            defer { listenerP6.cancel(); sessP6.value?.close() }
            try startAndWaitListenerReady(listenerP6, queue: q)

            let m64ID = UUID()
            let m64Offer = ClipOfferPayload(transferID: m64ID, originPeerID: srvID.peerID, kind: .image, sha256: String(repeating: "0", count: 64), totalBytes: 64 * 1024 * 1024, chunkCount: 128, isConcealed: true, mimeHint: "image/png", summary: "j02-mem64")
            if let b = try? JSONEncoder().encode(m64Offer) { sessP5.value?.sendEncrypted(type: .clipOffer, payload: b) }
            let j02RegDeadline = Date().addingTimeInterval(2.0)
            while Date() < j02RegDeadline && cli.inboundBudgetSnapshotForTesting.memoryBytes < 64 * 1024 * 1024 {
                Thread.sleep(forTimeInterval: 0.01)
            }
            try check(cli.inboundBudgetSnapshotForTesting.memoryBytes == 64 * 1024 * 1024, "Expected 64 MiB active inbound reservation (J02)")
            guard let txID6 = cli.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP6) else {
                throw TestFailure(message: "Failed to start probe P6")
            }
            try check(gotP6Sem.wait(timeout: .now() + 3.0) == .success, "Probe P6 confirm missing")
            sessP6.value?.sendUpgradeConfirm(upgradeID: txID6)
            try check(p6PingSem.wait(timeout: .now() + 3.0) == .success, "P6 must promote while P5 drains 64 MiB")
            try check(cli.inboundBudgetSnapshotForTesting.drainingCount == 1 && cli.inboundBudgetSnapshotForTesting.memoryBytes == 64 * 1024 * 1024, "Global inbound budget MUST keep counting draining 64 MiB (J02), got \(cli.inboundBudgetSnapshotForTesting)")

            // Accept second 64 MiB on P6 -> hits 128 MiB global cap; third 1 MiB MUST emit `memory_budget_exceeded` cancel!
            let m64bOffer = ClipOfferPayload(transferID: UUID(), originPeerID: srvID.peerID, kind: .image, sha256: String(repeating: "1", count: 64), totalBytes: 64 * 1024 * 1024, chunkCount: 128, isConcealed: true, mimeHint: "image/png", summary: "j02-mem64b")
            let m1ID = UUID()
            let m1Offer = ClipOfferPayload(transferID: m1ID, originPeerID: srvID.peerID, kind: .text, sha256: String(repeating: "2", count: 64), totalBytes: 1024 * 1024, chunkCount: 2, isConcealed: false, mimeHint: "text/plain", summary: "j02-over")
            if let b = try? JSONEncoder().encode(m64bOffer) { sessP6.value?.sendEncrypted(type: .clipOffer, payload: b) }
            if let b = try? JSONEncoder().encode(m1Offer) { sessP6.value?.sendEncrypted(type: .clipOffer, payload: b) }
            try check(p6CancelSem.wait(timeout: .now() + 3.0) == .success && p6CancelIDs.value.contains(m1ID), "Third +1 MiB Offer exceeding global 128 MiB budget MUST emit memory_budget_exceeded cancel deterministically (J02/N05)")
            try check(cli.inboundBudgetSnapshotForTesting.memoryBytes == 128 * 1024 * 1024 && cli.inboundBudgetSnapshotForTesting.totalTransferCount == 2, "Draining 64 MiB + Active 64 MiB must fill 128 MiB budget and reject +1 MiB overflow (J02), got \(cli.inboundBudgetSnapshotForTesting)")

            // J01: Pause clipboard cancels draining clipboard rx cleanly!
            cli.cancelPendingClipboardTransfers()
            let j01PauseDeadline = Date().addingTimeInterval(2.0)
            while Date() < j01PauseDeadline && cli.inboundBudgetSnapshotForTesting.memoryBytes > 0 {
                Thread.sleep(forTimeInterval: 0.01)
            }
            try check(cli.inboundBudgetSnapshotForTesting.memoryBytes == 0 && cli.inboundBudgetSnapshotForTesting.totalTransferCount == 0, "Pause cancel MUST abort draining AND active clipboard inbound transfers (J01), got \(cli.inboundBudgetSnapshotForTesting)")

            // J03 (N05/#20d): Send a VALID Offer (`totalBytes: 1024, chunkCount: 1`), confirm it REGISTERED in
            // `totalTransferCount`, THEN send corrupt `chunkIndex: 99` so the actual corrupt-chunk negative ACK branch runs!
            let j03DropID = UUID()
            let j03Offer = FileDropOfferPayload(transferID: j03DropID, originPeerID: srvID.peerID, sha256: String(repeating: "3", count: 64), totalBytes: 1024, chunkCount: 1, topLevelNames: ["j03.bin"])
            if let ob = try? JSONEncoder().encode(j03Offer) { sessP5.value?.sendEncrypted(type: .fileDropOffer, payload: ob) }
            let j03RegDeadline = Date().addingTimeInterval(2.0)
            while Date() < j03RegDeadline && cli.inboundBudgetSnapshotForTesting.totalTransferCount == 0 {
                Thread.sleep(forTimeInterval: 0.01)
            }
            try check(cli.inboundBudgetSnapshotForTesting.totalTransferCount == 1, "J03 valid Offer must register before sending corrupt chunk (N05)")
            sessP5.value?.sendEncrypted(type: .clipChunk, payload: FrameCodec.encodeChunkPayload(transferID: j03DropID, chunkIndex: 99, data: Data([0x01])))
            try check(p6AckSem.wait(timeout: .now() + 3.0) == .success, "Negative ACK from draining P5 corrupt chunk MUST route onto writable active P6 for same peer (J03)")
            let j03Ack = p6AckPayloads.value.last
            try check(p6AckIDs.value == [j03DropID] && p5BadAckCount.value == 0 && j03Ack?.succeeded == false && (j03Ack?.errorMessage?.lowercased().contains("chunk") == true), "Expected J03 corrupt-chunk negative ACK strictly on P6, got p6=\(p6AckPayloads.value) p5=\(p5BadAckCount.value)")
            cli.sendFileDropAck(FileDropAckPayload(transferID: UUID(), succeeded: false, errorMessage: "wrong-peer"), targetPeerID: hijackID.peerID)
            Thread.sleep(forTimeInterval: 0.15)
            try check(p6AckIDs.value == [j03DropID], "Mismatched targetPeerID ACK MUST NEVER leak to P6 (J03), got \(p6AckIDs.value)")

            // J01 pause-before-drain inheritance: pause while P6 is ACTIVE -> promote P7 -> delayed Offer on draining P6 MUST be rejected!
            let portP7: UInt16 = 43996
            let listenerP7 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP7)!)
            let sessP7 = LockedBox<RawV3TestPeerSession?>(nil)
            let gotP7Sem = DispatchSemaphore(value: 0)
            let p7PingSem = DispatchSemaphore(value: 0)
            listenerP7.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code, holdUpgradeConfirm: true, ignorePeerHalfClose: true) { sess, frame in
                    if frame.type == .handshakeConfirm { gotP7Sem.signal() }
                    else if frame.type == .ping { sess.sendEncrypted(type: .pong, payload: frame.payload); p7PingSem.signal() }
                }
                sessP7.value = s; s.start()
            }
            defer { listenerP7.cancel(); sessP7.value?.close() }
            try startAndWaitListenerReady(listenerP7, queue: q)
            guard let txID7 = cli.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP7) else {
                throw TestFailure(message: "Failed to start probe P7")
            }
            try check(gotP7Sem.wait(timeout: .now() + 3.0) == .success, "Probe P7 confirm missing")
            cli.cancelPendingClipboardTransfers() // Pause while P6 is STILL active!
            sessP7.value?.sendUpgradeConfirm(upgradeID: txID7)
            try check(p7PingSem.wait(timeout: .now() + 3.0) == .success, "P7 must promote after pause")
            let latePauseBytes = Data("must-not-resurrect-after-pause".utf8)
            let latePauseID = UUID()
            let latePauseOffer = ClipOfferPayload(transferID: latePauseID, originPeerID: srvID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(latePauseBytes), totalBytes: UInt64(latePauseBytes.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "j01-late-pause")
            if let b = try? JSONEncoder().encode(latePauseOffer) { sessP6.value?.sendEncrypted(type: .clipOffer, payload: b) }
            sessP6.value?.sendEncrypted(type: .clipChunk, payload: FrameCodec.encodeChunkPayload(transferID: latePauseID, chunkIndex: 0, data: latePauseBytes))
            if let cb = try? JSONEncoder().encode(ClipCommitPayload(transferID: latePauseID, sha256: latePauseOffer.sha256)) { sessP6.value?.sendEncrypted(type: .clipCommit, payload: cb) }
            try check(cCol.clipSem.wait(timeout: .now() + 0.35) == .timedOut, "Delayed pre-switch Offer on connection paused BEFORE retiring to drain MUST be rejected (J01)")

            // J01 hot revoke: Revoking srvID MUST immediately close ALL draining connections (P5, P6) AND active P7!
            cli.updateConfig(LinkConfig(listenPort: 43983, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: portA, revokedPeerIDs: [srvID.peerID]))
            let j01RevokeDeadline = Date().addingTimeInterval(2.0)
            while Date() < j01RevokeDeadline && (cli.drainingConnectionCountForTesting > 0 || cli.activeConnectionSummary != nil) {
                Thread.sleep(forTimeInterval: 0.01)
            }
            try check(cli.drainingConnectionCountForTesting == 0 && cli.activeConnectionSummary == nil, "Hot revocation MUST immediately close draining AND active connections (J01)")

            // 20e (E01-A / S2-5): Client receives explicit TCP FIN on old link BEFORE P8's reverse confirm!
            // Verify client retains oldConn in `drainingReplacedConnections` long enough to emit write-side FIN back,
            // closes draining cleanly down to 0, preserves deferred transfer, and delivers it once P8 confirms!
            let portA8: UInt16 = 44010
            let portP8: UInt16 = 44011
            let listenerA8 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portA8)!)
            let listenerP8 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: portP8)!)
            let sessA8 = LockedBox<RawV3TestPeerSession?>(nil)
            let sessP8 = LockedBox<RawV3TestPeerSession?>(nil)
            let a8PeerHalfClosedSem = DispatchSemaphore(value: 0)
            let gotP8ConfirmSem = DispatchSemaphore(value: 0)
            let gotT8Sem = DispatchSemaphore(value: 0)
            let t8Chunks = LockedBox(Data())
            let t8Text = LockedBox<String?>(nil)
            let t8ExpectedID = LockedBox<UUID?>(nil)
            listenerA8.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(
                    conn: conn,
                    queue: q,
                    serverIdentity: srvID,
                    serverKey: srvKey,
                    pairingCode: code,
                    ignorePeerHalfClose: true,
                    onEncryptedFrame: { sess, frame in
                        if frame.type == .ping { sess.sendEncrypted(type: .pong, payload: frame.payload) }
                    },
                    onPeerHalfClose: { a8PeerHalfClosedSem.signal() }
                )
                sessA8.value = s; s.start()
            }
            listenerP8.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code, holdUpgradeConfirm: true, ignorePeerHalfClose: true) { sess, frame in
                    if frame.type == .handshakeConfirm { gotP8ConfirmSem.signal() }
                    else if frame.type == .ping { sess.sendEncrypted(type: .pong, payload: frame.payload) }
                    else if frame.type == .clipOffer {
                        if let off = try? JSONDecoder().decode(ClipOfferPayload.self, from: frame.payload) {
                            t8ExpectedID.value = off.transferID
                            t8Chunks.value = Data()
                        }
                    } else if frame.type == .clipChunk {
                        if let (tid, _, d) = try? FrameCodec.decodeChunkPayload(frame.payload), tid == t8ExpectedID.value {
                            t8Chunks.mutate { $0.append(d) }
                        }
                    } else if frame.type == .clipCommit {
                        t8Text.value = String(data: t8Chunks.value, encoding: .utf8)
                        gotT8Sem.signal()
                    }
                }
                sessP8.value = s; s.start()
            }
            defer { listenerA8.cancel(); listenerP8.cancel(); sessA8.value?.close(); sessP8.value?.close() }
            try startAndWaitListenerReady(listenerA8, queue: q)
            try startAndWaitListenerReady(listenerP8, queue: q)

            let cli8 = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: 44012, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: portA8), deviceSigningKey: cliKey, enableBonjour: false)
            let c8Col = SyncCollector()
            cli8.delegate = c8Col
            cli8.start()
            defer { cli8.stop() }
            try check(c8Col.connectedSem.wait(timeout: .now() + 5.0) == .success, "20e initial A8 connect failed")
            guard let txID8 = cli8.startUpgradeProbeForTesting(targetPeerID: srvID.peerID, host: "127.0.0.1", port: portP8) else {
                throw TestFailure(message: "Failed to start probe P8")
            }
            try check(gotP8ConfirmSem.wait(timeout: .now() + 3.0) == .success, "Probe P8 confirm missing")
            let t8Payload = Data("fin-before-reverse-confirm-ok".utf8)
            cli8.sendClipboard(
                offer: ClipOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(t8Payload), totalBytes: UInt64(t8Payload.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "e01a-fin-first"),
                source: .inline(t8Payload),
                expectedPeerID: srvID.peerID
            )
            let t8DefDeadline = Date().addingTimeInterval(2.0)
            while Date() < t8DefDeadline && cli8.transferCountersSnapshot.deferredOutbound == 0 {
                Thread.sleep(forTimeInterval: 0.01)
            }
            try check(cli8.transferCountersSnapshot.deferredOutbound == 1, "20e transfer T8 must be deferred under P8")

            // Send explicit TCP half-close FIN on old link A8 BEFORE P8's reverse confirm!
            sessA8.value?.sendHalfClose()
            try check(a8PeerHalfClosedSem.wait(timeout: .now() + 3.0) == .success, "Client MUST stay strongly retained in draining pool and emit write-side FIN on A8 after remote FIN (E01-A/S2-5)")
            let drain8Deadline = Date().addingTimeInterval(2.0)
            while Date() < drain8Deadline && (cli8.drainingConnectionCountForTesting > 0 || cli8.activeConnectionSummary != nil) {
                Thread.sleep(forTimeInterval: 0.01)
            }
            try check(cli8.activeConnectionSummary == nil && cli8.drainingConnectionCountForTesting == 0, "Client fast FIN drain MUST close cleanly to 0 without leaking (E01-A)")
            try check(cli8.transferCountersSnapshot.deferredOutbound == 1, "Deferred T8 must survive old-link FIN before P8 confirm (E01-A)")
            sessP8.value?.sendUpgradeConfirm(upgradeID: txID8)
            try check(gotT8Sem.wait(timeout: .now() + 3.0) == .success && t8Text.value == "fin-before-reverse-confirm-ok", "P8 MUST promote and deliver T8 after old-link FIN (E01-A/S2-5)")

            // 20f (E01-B / S2-3): Server upgrade probe fails while `activePeer` already sent FIN -> MUST NOT leave green-light zombie `activePeer`, AND MUST prune orphan queued ACK!
            let portSrvB: UInt16 = 44013
            let (srvBID, srvBKey) = makeCryptoIdentity(name: "SrvB")
            let (cliBID, cliBKey) = makeCryptoIdentity(name: "CliB")
            let srvB = LinkManager(localIdentity: srvBID, config: LinkConfig(listenPort: portSrvB, pairingCode: code), deviceSigningKey: srvBKey, enableBonjour: false)
            let cliB = LinkManager(localIdentity: cliBID, config: LinkConfig(listenPort: 44014, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: portSrvB), deviceSigningKey: cliBKey, enableBonjour: false)
            let sbCol = SyncCollector(); let cbCol = SyncCollector()
            srvB.delegate = sbCol; cliB.delegate = cbCol
            srvB.start(); Thread.sleep(forTimeInterval: 0.15); cliB.start()
            defer { cliB.stop(); srvB.stop() }
            try check(sbCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "20f server connect failed")
            guard let sim = srvB.simulateServerUpgradeProbeFailureDuringFINForTesting() else {
                throw TestFailure(message: "20f simulateServerUpgradeProbeFailureDuringFINForTesting returned nil")
            }
            try check(sim.queuedBefore == 1 && sim.queuedAfter == 0, "S2-3 failing server upgrade probe MUST prune orphaned queued fileDrop ACK, got \(sim)")
            try check(sim.activeCleared && srvB.activeConnectionSummary == nil, "E01-B half-closed activePeer MUST NOT remain active after server upgrade probe fails")
            let sawListening = sbCol.states.contains { if case .listening = $0 { return true }; return false }
            try check(sawListening, "E01-B server must transition state to .listening after retiring half-closed activePeer, states=\(sbCol.states)")
        }

        // 21. N01 + N08: Legacy non-`pk-` authorization migration gate & zero-friction default upgrade!
        run("21. N01 & N08 Legacy non-pk- migration policy (zero-friction default, lock on legacy revoked/strict allowlist)") {
            let validPK = "pk-abcdef0123456789abcdef01"
            let legacyUUID = "3F2504E0-4F89-11D3-9A0C-0305E82C3301"
            try check(PairingCrypto.isCryptographicPeerID(validPK), "Valid pk-24hex must pass")
            try check(!PairingCrypto.isCryptographicPeerID(legacyUUID), "Legacy UUID must fail")
            try check(!PairingCrypto.isCryptographicPeerID("pk-ABCDEF0123456789abcdef01"), "Uppercase hex must fail")

            // Default user upgrade (legacy trusted, NO legacy revoked, requireTrustedPeersOnly == false) -> UNLOCKED & silently pruned!
            let defaultRes = LegacyIdentityMigration.evaluate(trustedPeerIDs: [legacyUUID, validPK], revokedPeerIDs: [], requireTrustedPeersOnly: false)
            try check(defaultRes == .unlocked(prunedTrustedPeerIDs: [validPK]), "Normal default upgrade must stay zero-friction unlocked (N01)")

            // Legacy revoked peer -> LOCKED!
            let revokedRes = LegacyIdentityMigration.evaluate(trustedPeerIDs: [], revokedPeerIDs: [legacyUUID], requireTrustedPeersOnly: false)
            try check(revokedRes == .locked(reason: .legacyRevokedPeers), "Legacy revoked ID must lock until resolved (N01)")

            // Strict allowlist with legacy trusted peer -> LOCKED!
            let strictRes = LegacyIdentityMigration.evaluate(trustedPeerIDs: [legacyUUID], revokedPeerIDs: [], requireTrustedPeersOnly: true)
            try check(strictRes == .locked(reason: .legacyStrictAllowlist), "Strict allowlist with legacy ID must lock (N01)")

            // Modern cryptographic revoked peer -> UNLOCKED (enforced normally by revokedPeerIDs!)
            let modernRevRes = LegacyIdentityMigration.evaluate(trustedPeerIDs: [], revokedPeerIDs: [validPK], requireTrustedPeersOnly: false)
            try check(modernRevRes == .unlocked(prunedTrustedPeerIDs: []), "Valid pk- revoked ID must not trigger migration lock")

            // Live LinkManager enforcement: legacy revoked ID blocks connection even to a brand-new pk- peer with same pairing code!
            let port: UInt16 = 43986
            let (srvID, srvKey) = makeCryptoIdentity(name: "MigSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "MigCli")
            let srv = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: port, pairingCode: "SAME-CODE", revokedPeerIDs: [legacyUUID]), deviceSigningKey: srvKey, enableBonjour: false)
            let cli = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: "SAME-CODE", manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector()
            srv.delegate = sCol; cli.delegate = cCol
            srv.start(); Thread.sleep(forTimeInterval: 0.2); cli.start()
            defer { cli.stop(); srv.stop() }
            try check(sCol.authFailSem.wait(timeout: .now() + 2.0) == .success, "Server with legacy revoked ID must lock and emit authFailed (N01)")
            try check(cCol.connectedSem.wait(timeout: .now() + 0.8) == .timedOut, "Upgraded peer with preserved pairing code must NOT bypass legacy revocation (N01)")
        }

        // 22. N02 + N06 + N09 + F21: Consecutive copy, shared concealed epoch across MainActor, fake .png UTI, honest reject status
        run("22. N02, N06, N09 & F21 Consecutive copy, shared concealed epoch, spoofed .png UTI & honest replay rejection") {
            let tiffBytes = try makeSyntheticTIFF(width: 64, height: 48, noisy: false)

            try MainActor.assumeIsolated {
                // N02: Offline copy A -> connect B -> copy C during debounce -> C MUST deliver to B!
                let sent = LockedBox<[OutboundClipboardPayload]>([])
                let currentPeer = LockedBox<String?>(nil)
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                // K02 fix: Isolate ClipboardEngine strictly to a dedicated per-test temp cache dir (never touch real user caches!)
                let t22Cache = FileManager.default.temporaryDirectory.appendingPathComponent("mla-t22-cache-\(UUID().uuidString)", isDirectory: true)
                defer { try? FileManager.default.removeItem(at: t22Cache) }
                let policy = ConcealedPolicyState(enabled: true)
                let engine = ClipboardEngine(localPeerID: "mac-local", settings: ClipboardSettings(), pasteboard: pb, concealedPolicy: policy, cacheBaseDirectory: t22Cache)
                engine.activeRemotePeerIDProvider = { currentPeer.value }
                engine.onOutboundReady = { p, done in
                    sent.mutate { $0.append(p) }
                    done(.sentToWire)
                }

                pb.clearContents(); pb.setString("A-offline", forType: .string)
                engine.triggerPollTickForTesting()
                currentPeer.value = "mac-B"
                pb.clearContents(); pb.setString("C-online", forType: .string)
                try check(pumpMainRunLoop(until: { sent.value.count == 1 }, timeout: 0.7), "Event C copied during A's debounce MUST NOT be swallowed (N02)")
                try check(sent.value[0].targetPeerID == "mac-B", "Event C must target mac-B")

                // N06: Inbound concealed payload captured at old epoch MUST be dropped after OFF->ON toggle!
                let oldEpoch = policy.captureIfAllowed()!
                engine.settings.syncConcealedPasswords = false
                engine.settings.syncConcealedPasswords = true
                let secret = Data("stale-inbound-secret".utf8)
                let secOffer = ClipOfferPayload(transferID: UUID(), originPeerID: "mac-B", kind: .text, sha256: PairingCrypto.sha256Hex(secret), totalBytes: UInt64(secret.count), chunkCount: 1, isConcealed: true, mimeHint: "text/plain", summary: "secret")
                let leaseReleased = LockedBox(false)
                let prevPB = pb.string(forType: .string)
                engine.applyRemoteTransfer(offer: secOffer, hlc: HLCStamp(timestampMs: 9999999, counter: 5), payload: .inline(secret), capturedConcealedEpoch: oldEpoch) {
                    leaseReleased.value = true
                }
                try check(leaseReleased.value, "Rejected stale concealed transfer must release lease (N06)")
                try check(pb.string(forType: .string) == prevPB, "Stale inbound concealed payload must NOT overwrite pasteboard after OFF->ON toggle (N06)")

                // N09: Fake `.png` UTI holding TIFF bytes must accurately emit `image/tiff` when transcode disabled!
                engine.settings.transcodeLargeTiffToPNG = false
                let beforeImgCount = sent.value.count
                pb.clearContents()
                let spoofItem = NSPasteboardItem()
                spoofItem.setData(tiffBytes, forType: .png)
                pb.writeObjects([spoofItem])
                engine.triggerPollTickForTesting()
                try check(pumpMainRunLoop(until: { sent.value.count > beforeImgCount }, timeout: 1.5), "Spoofed .png capture failed")
                try check(sent.value.last?.offer.mimeHint == "image/tiff", "Actual TIFF bytes under .png UTI must NOT be mislabeled image/png (N09)")

                // F21: Honest replay status when transport rejects!
                let notices = LockedBox<[String]>([])
                engine.onStatusNotice = { msg in notices.mutate { $0.append(msg) } }
                engine.onOutboundReady = { _, done in done(.rejected("队列已满")) }
                let txt = Data("honest-status".utf8)
                let item = ClipboardHistoryItem(kind: .text, summary: "honest", byteCount: txt.count, fromRemote: false, storage: .inline(txt), sha256: PairingCrypto.sha256Hex(txt))
                engine.replayHistoryItem(item)
                try check(pumpMainRunLoop(until: { notices.value.contains { $0.contains("失败") && $0.contains("队列已满") } }, timeout: 1.0), "Replay rejection must display honest failure notice (F21)")
                try check(!notices.value.contains { $0.contains("已重新复制并同步到对端") }, "Must NEVER claim synced on failure (F21)")

                // H03: Offline concealed copy MUST NOT prematurely claim "已加密同步密码"!
                notices.value = []
                currentPeer.value = nil
                pb.clearContents()
                let secItem = NSPasteboardItem()
                secItem.setString("Offline-Secret-999", forType: .string)
                secItem.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                pb.writeObjects([secItem])
                engine.triggerPollTickForTesting()
                try check(pumpMainRunLoop(until: { !notices.value.isEmpty }, timeout: 0.6), "Offline concealed copy notice missing")
                try check(!notices.value.contains { $0.contains("已加密同步密码") || $0.contains("已加密发送密码") }, "Offline concealed copy MUST NOT claim synced (H03), got \(notices.value)")

                // Q01: Toggling hideConcealedFromHistory AFTER capture MUST NOT make callback claim "历史已隐身" when item WAS recorded!
                notices.value = []
                currentPeer.value = "mac-B"
                engine.settings.hideConcealedFromHistory = false
                let heldDone = LockedBox<(@Sendable (ClipboardSendResult) -> Void)?>(nil)
                engine.onOutboundReady = { _, done in heldDone.value = done }
                pb.clearContents()
                let q01Item = NSPasteboardItem()
                q01Item.setString("Recorded-Secret-Q01", forType: .string)
                q01Item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                pb.writeObjects([q01Item])
                engine.triggerPollTickForTesting()
                try check(pumpMainRunLoop(until: { heldDone.value != nil }, timeout: 1.0), "Q01 concealed capture did not fire")
                engine.settings.hideConcealedFromHistory = true
                heldDone.value?(.sentToWire)
                _ = pumpMainRunLoop(until: { false }, timeout: 0.15)
                try check(!notices.value.contains { $0.contains("历史已隐身") }, "Q01 callback must freeze capture-time hideConcealedFromHistory flag, got \(notices.value)")

                // R03 (N05/#22): LOCAL JPEG capture -> history replay with dual-write & TIFF transcode disabled!
                // Directly exercises `commitImageToLocalPasteboardAsync` local JPEG -> PNG fallback (NOT pre-transcoded inbound)!
                let jpegData = try makeSyntheticJPEG(width: 48, height: 32)
                engine.settings.wechatDualWriteEnabled = false
                engine.settings.transcodeLargeTiffToPNG = false
                engine.onOutboundReady = { _, done in done(.sentToWire) }
                let historyCountBeforeJPEG = engine.history.count
                pb.clearContents()
                let localJpegItem = NSPasteboardItem()
                localJpegItem.setData(jpegData, forType: .png) // Real-world JPEG bytes under .png UTI -> N09 detects image/jpeg & stores raw JPEG
                pb.writeObjects([localJpegItem])
                engine.triggerPollTickForTesting()
                try check(pumpMainRunLoop(until: { engine.history.count > historyCountBeforeJPEG }, timeout: 3.0), "Local JPEG capture did not enter history (R03)")
                let capturedJPEGHistory = engine.history[0]
                if case .inline(let storedBytes) = capturedJPEGHistory.storage {
                    try check(ImageTranscoder.detectFormat(storedBytes)?.mime == "image/jpeg", "Expected raw image/jpeg history bytes for R03 fallback test, got \(ImageTranscoder.detectFormat(storedBytes)?.mime ?? "nil")")
                } else {
                    throw TestFailure(message: "Expected inline raw JPEG history storage for R03 test")
                }
                pb.clearContents(); pb.setString("keep-me-safe", forType: .string)
                engine.replayHistoryItem(capturedJPEGHistory)
                try check(pumpMainRunLoop(until: { pb.data(forType: .png) != nil }, timeout: 3.0), "Local JPEG replay with dualWrite=false & transcode=false MUST transcode to PNG rather than wiping pasteboard (R03)")

                // E04 (K02 isolated cache + deterministic completion signal):
                let bigLocalImg = try makeSyntheticTIFF(width: 1100, height: 800, noisy: true) // >2 MiB raw TIFF
                try check(bigLocalImg.count > 2 * 1024 * 1024, "Expected >2 MiB local TIFF for E04 test, got \(bigLocalImg.count)")
                engine.clearHistory()
                let imgCacheDir = t22Cache.appendingPathComponent("ClipboardImages", isDirectory: true)
                engine.onOutboundReady = { p, done in
                    sent.mutate { $0.append(p) }
                    done(.sentToWire)
                }
                engine.settings.transcodeLargeTiffToPNG = false
                engine.settings.wechatDualWriteEnabled = false
                let sentCountBeforeE04 = sent.value.count
                pb.clearContents()
                let e04Item = NSPasteboardItem()
                e04Item.setData(bigLocalImg, forType: .tiff)
                pb.writeObjects([e04Item])
                engine.triggerPollTickForTesting()
                let wroteLocal = pumpMainRunLoop(until: {
                    ((try? FileManager.default.contentsOfDirectory(atPath: imgCacheDir.path)) ?? []).contains { $0.hasPrefix("local-") }
                }, timeout: 2.0)
                try check(wroteLocal, "E04 setup: workQueue must write local-*.tiff before clearHistory() race trigger")
                engine.clearHistory()
                try check(pumpMainRunLoop(until: { sent.value.count > sentCountBeforeE04 }, timeout: 3.0), "E04 local large image outbound callback must complete (N05)")
                // Deterministic MainActor barrier ensuring any queued `recordHistory` Task already ran before assertions
                let localBarrierDone = LockedBox(false)
                Task { @MainActor in localBarrierDone.value = true }
                try check(pumpMainRunLoop(until: { localBarrierDone.value }, timeout: 1.0), "E04 MainActor barrier failed")
                try check(engine.history.isEmpty, "E04: In-flight >2 MiB local image MUST NOT resurrect into history after clearHistory()")
                let lingeringLocal = (try FileManager.default.contentsOfDirectory(atPath: imgCacheDir.path)).filter { $0.hasPrefix("local-") }
                try check(lingeringLocal.isEmpty, "E04: No orphaned local-*.tiff cache files may survive clearHistory(), found \(lingeringLocal)")

                // E04 remote image + clearHistoryRevision: enable dual-write so workQueue stages `clip-*.tiff`,
                // fire `clearHistory()` mid-flight, wait deterministically on `onPayloadConsumed` (runs inside MainActor defer!),
                // and verify the remote image does NOT resurrect into history!
                engine.settings.wechatDualWriteEnabled = true
                let remoteE04ID = UUID()
                let remoteImgOffer = ClipOfferPayload(
                    transferID: remoteE04ID,
                    originPeerID: "mac-B",
                    kind: .image,
                    sha256: PairingCrypto.sha256Hex(bigLocalImg),
                    totalBytes: UInt64(bigLocalImg.count),
                    chunkCount: 1,
                    isConcealed: false,
                    mimeHint: "image/tiff",
                    summary: "e04-remote-img"
                )
                let remoteE04Done = LockedBox(false)
                engine.applyRemoteTransfer(
                    offer: remoteImgOffer,
                    hlc: HLCStamp(timestampMs: 99999999, counter: 1),
                    payload: .inline(bigLocalImg)
                ) {
                    remoteE04Done.value = true
                }
                let wroteRemote = pumpMainRunLoop(until: {
                    ((try? FileManager.default.contentsOfDirectory(atPath: imgCacheDir.path)) ?? []).contains { $0.hasPrefix("clip-\(remoteE04ID.uuidString)") }
                }, timeout: 2.0)
                try check(wroteRemote, "E04 remote setup: workQueue must write clip-*.tiff before clearHistory() race trigger")
                engine.clearHistory()
                try check(pumpMainRunLoop(until: { remoteE04Done.value }, timeout: 3.0), "E04 remote image MainActor commit barrier timed out")
                try check(engine.history.isEmpty, "E04: In-flight remote image MUST NOT resurrect into history after clearHistory()")

                // S2-4: MainActor `isPeerAuthorizedProvider` rejecting `.files` MUST delete unpacked `actualDestDir` immediately!
                let s24Tmp = FileManager.default.temporaryDirectory.appendingPathComponent("mla-s24-\(UUID().uuidString)", isDirectory: true)
                defer { try? FileManager.default.removeItem(at: s24Tmp) }
                try FileManager.default.createDirectory(at: s24Tmp, withIntermediateDirectories: true)
                let s24Src = s24Tmp.appendingPathComponent("deny.txt")
                try Data("deny-me".utf8).write(to: s24Src)
                let s24Arch = s24Tmp.appendingPathComponent("deny.mlar")
                let s24Art = try DirectoryArchive.packToFile(urls: [s24Src], destinationArchiveURL: s24Arch)
                let s24FilesDir = t22Cache.appendingPathComponent("ClipboardFiles", isDirectory: true)
                try? FileManager.default.removeItem(at: s24FilesDir)
                let s24Offer = ClipOfferPayload(
                    transferID: UUID(),
                    originPeerID: "mac-B",
                    kind: .files,
                    sha256: s24Art.sha256,
                    totalBytes: s24Art.archiveByteCount,
                    chunkCount: 1,
                    isConcealed: false,
                    mimeHint: "application/x-maclink-archive",
                    summary: "s24-deny-files"
                )
                let authCalls = LockedBox(0)
                engine.isPeerAuthorizedProvider = { _ in
                    var n = 0
                    authCalls.mutate { c in
                        c += 1
                        n = c
                    }
                    return n == 1 // Allow stage-0 entry, reject MainActor post-unpack commit!
                }
                let s24LeaseDone = LockedBox(false)
                engine.applyRemoteTransfer(
                    offer: s24Offer,
                    hlc: HLCStamp(timestampMs: 99999999, counter: 2),
                    payload: .file(url: s24Arch, byteCount: s24Art.archiveByteCount, cleanupAfterSend: false)
                ) {
                    s24LeaseDone.value = true
                }
                try check(pumpMainRunLoop(until: { s24LeaseDone.value }, timeout: 3.0), "S2-4 unpack lease timed out")
                let s24Cleaned = pumpMainRunLoop(until: {
                    let entries = (try? FileManager.default.contentsOfDirectory(atPath: s24FilesDir.path)) ?? []
                    return authCalls.value >= 2 && entries.isEmpty
                }, timeout: 2.0)
                engine.isPeerAuthorizedProvider = nil
                try check(s24Cleaned, "S2-4 rejected .files payload MUST delete actualDestDir immediately on MainActor auth denial (authCalls=\(authCalls.value))")
            }

            // Q04: Duplicate destination directory returns actual suffixed `publishedDirectory`!
            do {
                let q04Tmp = FileManager.default.temporaryDirectory.appendingPathComponent("mla-q04-\(UUID().uuidString)", isDirectory: true)
                defer { try? FileManager.default.removeItem(at: q04Tmp) }
                try FileManager.default.createDirectory(at: q04Tmp, withIntermediateDirectories: true)
                let srcF = q04Tmp.appendingPathComponent("hello.txt")
                try Data("q04-content".utf8).write(to: srcF)
                let archF = q04Tmp.appendingPathComponent("q04.mlar")
                let art = try DirectoryArchive.packToFile(urls: [srcF], destinationArchiveURL: archF)
                let dest = q04Tmp.appendingPathComponent("DropBox", isDirectory: true)
                let first = try DirectoryArchive.unpackFromFileWithRoot(archiveURL: archF, expectedSHA256: art.sha256, to: dest)
                let second = try DirectoryArchive.unpackFromFileWithRoot(archiveURL: archF, expectedSHA256: art.sha256, to: dest)
                try check(first.publishedDirectory.lastPathComponent == "DropBox", "First unpack must publish to DropBox")
                try check(second.publishedDirectory.lastPathComponent == "DropBox-2", "Collision unpack must report actual DropBox-2 root (Q04), got \(second.publishedDirectory.path)")
                try check(second.topLevelItems.first?.path.hasPrefix(second.publishedDirectory.path + "/") == true, "Extracted items must reside inside reported publishedDirectory (Q04)")
            }

            // H02: Full 4-case verification:
            //   (a) explicit stale capturedConcealedEpoch,
            //   (b) default nil frozen synchronously while disabled before immediate re-enable,
            //   (c) mid-stream OFF->ON flip AFTER receiver already received offer/chunks (`activeInbound > 0`),
            //   (d) direct `ConcealedPolicyState.withAllowedLock` serialization check!
            let h02Port: UInt16 = 43990
            let (hSrvID, hSrvKey) = makeCryptoIdentity(name: "H02Srv")
            let (hCliID, hCliKey) = makeCryptoIdentity(name: "H02Cli")
            let sharedEpoch = ConcealedPolicyState(enabled: true)
            let hSrv = LinkManager(localIdentity: hSrvID, config: LinkConfig(listenPort: h02Port, pairingCode: "H02-CODE"), deviceSigningKey: hSrvKey, enableBonjour: false)
            let hCli = LinkManager(localIdentity: hCliID, config: LinkConfig(listenPort: h02Port + 1, pairingCode: "H02-CODE", manualPeerHost: "127.0.0.1", manualPeerPort: h02Port), deviceSigningKey: hCliKey, concealedPolicy: sharedEpoch, enableBonjour: false)
            let hsCol = SyncCollector(); let hcCol = SyncCollector()
            hSrv.delegate = hsCol; hCli.delegate = hcCol
            hSrv.start(); Thread.sleep(forTimeInterval: 0.2); hCli.start()
            defer { hCli.stop(); hSrv.stop() }
            try check(hcCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "H02 handshake failed")

            // H02d (N05/#22): Deterministic concurrent contention barrier proving `setEnabled(false)` truly BLOCKS inside NSLock
            // until the holder finishes `withAllowedLock`!
            let epDirect = sharedEpoch.captureIfAllowed()!
            let enteredLockSem = DispatchSemaphore(value: 0)
            let flipAboutToCallSem = DispatchSemaphore(value: 0)
            let lockBodyFinished = LockedBox(false)
            let flipFinishedSem = DispatchSemaphore(value: 0)
            let lockFinishedBeforeFlipReturned = LockedBox(false)
            let flipFinishedEarly = LockedBox(false)
            DispatchQueue.global(qos: .userInitiated).async {
                let ok = sharedEpoch.withAllowedLock(capturedEpoch: epDirect) {
                    enteredLockSem.signal()
                    _ = flipAboutToCallSem.wait(timeout: .now() + 2.0)
                    // Give waiter thread time to enter NSLock wait, then verify it has NOT returned yet!
                    Thread.sleep(forTimeInterval: 0.08)
                    flipFinishedEarly.value = (flipFinishedSem.wait(timeout: .now()) == .success)
                    lockBodyFinished.value = true
                    return 1
                }
                _ = ok
            }
            try check(enteredLockSem.wait(timeout: .now() + 2.0) == .success, "Worker thread did not enter withAllowedLock (H02)")
            DispatchQueue.global(qos: .userInitiated).async {
                flipAboutToCallSem.signal()
                sharedEpoch.setEnabled(false)
                lockFinishedBeforeFlipReturned.value = lockBodyFinished.value
                flipFinishedSem.signal()
            }
            try check(flipFinishedSem.wait(timeout: .now() + 2.0) == .success, "setEnabled(false) did not finish after withAllowedLock released (H02)")
            try check(!flipFinishedEarly.value && lockFinishedBeforeFlipReturned.value, "setEnabled(false) MUST block until active withAllowedLock critical section exits (H02d/N05)")
            sharedEpoch.setEnabled(true)
            var ranAfterFlip = false
            let staleLock = sharedEpoch.withAllowedLock(capturedEpoch: epDirect) { ranAfterFlip = true; return 1 }
            try check(staleLock == nil && !ranAfterFlip, "withAllowedLock must refuse stale epoch after OFF->ON toggle (H02)")

            // H02a: Explicit stale capturedConcealedEpoch rejected
            let outSecretStale = Data("explicit-stale-epoch".utf8)
            let staleRejSem = DispatchSemaphore(value: 0)
            hCli.sendClipboard(
                offer: ClipOfferPayload(transferID: UUID(), originPeerID: hCliID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(outSecretStale), totalBytes: UInt64(outSecretStale.count), chunkCount: 1, isConcealed: true, mimeHint: "text/plain", summary: "h02a-stale"),
                source: .inline(outSecretStale),
                expectedPeerID: hSrvID.peerID,
                capturedConcealedEpoch: epDirect
            ) { res in
                if case .rejected = res { staleRejSem.signal() }
            }
            try check(staleRejSem.wait(timeout: .now() + 2.0) == .success, "Explicit stale capturedConcealedEpoch must be rejected (H02a)")

            // H02b: Default `capturedConcealedEpoch: nil` while disabled MUST freeze nil synchronously even if immediately re-enabled!
            sharedEpoch.setEnabled(false)
            let outSecretA = Data("sync-frozen-nil-secret".utf8)
            let outRejSemA = DispatchSemaphore(value: 0)
            hCli.sendClipboard(
                offer: ClipOfferPayload(transferID: UUID(), originPeerID: hCliID.peerID, kind: .text, sha256: PairingCrypto.sha256Hex(outSecretA), totalBytes: UInt64(outSecretA.count), chunkCount: 1, isConcealed: true, mimeHint: "text/plain", summary: "h02b"),
                source: .inline(outSecretA),
                expectedPeerID: hSrvID.peerID
            ) { res in
                if case .rejected = res { outRejSemA.signal() }
            }
            sharedEpoch.setEnabled(true)
            try check(outRejSemA.wait(timeout: .now() + 2.0) == .success, "Default nil epoch captured while disabled must stay rejected after immediate re-enable (H02b)")

            // H02c: Multi-chunk concealed stream toggled OFF->ON AFTER server ALREADY observed activeInbound > 0!
            let bigSecretB = Data(repeating: 0x7A, count: 48 * 1024 * 1024)
            let rejectedBSem = DispatchSemaphore(value: 0)
            hCli.sendClipboard(
                offer: ClipOfferPayload(transferID: UUID(), originPeerID: hCliID.peerID, kind: .image, sha256: PairingCrypto.sha256Hex(bigSecretB), totalBytes: UInt64(bigSecretB.count), chunkCount: 96, isConcealed: true, mimeHint: "image/png", summary: "h02c"),
                source: .inline(bigSecretB),
                expectedPeerID: hSrvID.peerID
            ) { res in
                if case .rejected = res { rejectedBSem.signal() }
            }
            let h02ActiveDeadline = Date().addingTimeInterval(3.0)
            while Date() < h02ActiveDeadline && !hSrv.inboundProgressSnapshot.contains(where: { $0.receivedChunks >= 1 && $0.receivedChunks < Int($0.totalChunks) }) {
                Thread.sleep(forTimeInterval: 0.002)
            }
            try check(hSrv.inboundProgressSnapshot.contains(where: { $0.receivedChunks >= 1 && $0.receivedChunks < Int($0.totalChunks) }), "Server must have received >= 1 concealed chunk (not merely offer) BEFORE mid-stream flip (H02c/N05)")
            sharedEpoch.setEnabled(false)
            sharedEpoch.setEnabled(true)
            try check(rejectedBSem.wait(timeout: .now() + 3.0) == .success, "Mid-stream OFF->ON epoch flip must abort active concealed stream under withAllowedLock (H02c)")
            try check(hsCol.clipSem.wait(timeout: .now() + 0.5) == .timedOut, "Aborted outbound concealed secrets must NOT reach peer (H02)")
        }

        // 23. N07 + F16 + N10: Negative FileDropAck aborts outbound, oversized ACK dropped, bench CLI bounds check
        run("23. N07, F16 & N10 Negative ACK aborts outbound, oversized ACK dropped & bench CLI args validated") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-t23-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            let code = "NACK-23"
            let (srvID, srvKey) = makeCryptoIdentity(name: "NackSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "NackCli")
            let q = DispatchQueue(label: "test.n07")
            let port: UInt16 = 43988
            let listener = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: port)!)
            let activeSess = LockedBox<RawV3TestPeerSession?>(nil)
            let sentOversizedValidJSON = LockedBox(false)
            let oversizedSendErr = LockedBox<NWError?>(nil)
            let oversizedSendSem = DispatchSemaphore(value: 0)
            listener.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q, serverIdentity: srvID, serverKey: srvKey, pairingCode: code) { sess, frame in
                    if frame.type == .ping {
                        sess.sendEncrypted(type: .pong, payload: frame.payload)
                    } else if frame.type == .fileDropOffer {
                        if let off = try? JSONDecoder().decode(FileDropOfferPayload.self, from: frame.payload) {
                            // First send three oversized ACKs (F16): >512 err, >2048 path, and VALID JSON >16 KiB padded with legal JSON whitespace -> ALL must be ignored!
                            let badErrAck = FileDropAckPayload(transferID: off.transferID, succeeded: false, errorMessage: String(repeating: "X", count: 700))
                            if let d = try? JSONEncoder().encode(badErrAck) { sess.sendEncrypted(type: .fileDropAck, payload: d) }
                            let badPathAck = FileDropAckPayload(transferID: off.transferID, succeeded: true, savedPath: "/" + String(repeating: "a", count: 2200))
                            if let d = try? JSONEncoder().encode(badPathAck) { sess.sendEncrypted(type: .fileDropAck, payload: d) }
                            let validSmallAck = FileDropAckPayload(transferID: off.transferID, succeeded: true, savedPath: "/tmp/ok")
                            if let validJSON = try? JSONEncoder().encode(validSmallAck) {
                                var paddedValidJSON = Data(repeating: 0x20, count: MacLinkConstants.maxAckPayloadBytes + 64)
                                paddedValidJSON.append(validJSON)
                                // Independently verify this >16 KiB payload IS valid decodable JSON with legal field lengths!
                                if (try? JSONDecoder().decode(FileDropAckPayload.self, from: paddedValidJSON)) != nil {
                                    sess.sendEncrypted(type: .fileDropAck, payload: paddedValidJSON) { err in
                                        oversizedSendErr.value = err
                                        sentOversizedValidJSON.value = (err == nil)
                                        oversizedSendSem.signal()
                                    }
                                }
                            }
                            // Then send a valid negative ACK immediately (N07) -> must abort sender without duplicate failure callback!
                            let nack = FileDropAckPayload(transferID: off.transferID, succeeded: false, errorMessage: "磁盘已满")
                            if let nackData = try? JSONEncoder().encode(nack) {
                                sess.sendEncrypted(type: .fileDropAck, payload: nackData)
                            }
                        }
                    }
                }
                activeSess.value = s; s.start()
            }
            defer { listener.cancel(); activeSess.value?.close() }
            try startAndWaitListenerReady(listener, queue: q)

            let cli = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, enableBonjour: false)
            let cCol = SyncCollector()
            cli.delegate = cCol
            cli.start()
            defer { cli.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Connect failed")

            let bigURL = tmp.appendingPathComponent("nack.mlar")
            try Data(repeating: 0xEF, count: 32 * 1024 * 1024).write(to: bigURL)
            let offer = FileDropOfferPayload(transferID: UUID(), originPeerID: cliID.peerID, sha256: "0000", totalBytes: UInt64(32 * 1024 * 1024), chunkCount: 64, topLevelNames: ["nack.mlar"])
            let dupTermFired = LockedBox(false)
            cli.sendFileDrop(
                offer: offer,
                source: .file(url: bigURL, byteCount: offer.totalBytes, cleanupAfterSend: true),
                expectedPeerID: srvID.peerID,
                onQueued: { _ in },
                onAllChunksSent: nil,
                onTransferTerminated: { ok in
                    if !ok { dupTermFired.value = true }
                }
            )
            try check(oversizedSendSem.wait(timeout: .now() + 3.0) == .success && sentOversizedValidJSON.value && oversizedSendErr.value == nil, "Oversized valid-JSON >16 KiB ACK sample MUST be confirmed delivered to network (.contentProcessed err==nil) (F16/N05), err=\(String(describing: oversizedSendErr.value))")
            try check(cCol.ackSem.wait(timeout: .now() + 4.0) == .success, "Valid negative ACK must be delivered")
            try check(cCol.acks.count == 1 && cCol.acks[0].errorMessage == "磁盘已满", "Oversized ACK must be dropped (F16), got \(cCol.acks)")
            Thread.sleep(forTimeInterval: 0.2)
            try check(cli.transferCountersSnapshot.activeOutbound == 0, "Negative ACK must abort outbound fileDrop immediately (N07)")
            try check(!dupTermFired.value, "Negative ACK abort must suppress duplicate generic termination callback (N07)")

            // N10 + H04: Bounds check helper rejects unsafe or over-budget benchmark CLI args without trapping!
            try check(parseServerBenchArgs("0") == nil, "Server port 0 must fail")
            try check(parseClientBenchArgs(portStr: "65535", sizeStr: "10") == nil, "Client port 65535 must fail before port+1 overflow (N10)")
            try check(parseClientBenchArgs(portStr: "43989", sizeStr: "-5") == nil, "Negative sizeMB must fail before 0..<sizeMB trap (N10)")
            try check(parseClientBenchArgs(portStr: "43989", sizeStr: "0") == nil, "Zero sizeMB must fail (N10)")
            try check(parseClientBenchArgs(portStr: "43989", sizeStr: "4096") == nil, "sizeMB > 2048 default archive cap must fail (H04)")
            try check(parseClientBenchArgs(portStr: "43989", sizeStr: "16") != nil, "Valid bench args must pass")
        }

        // 24. Phase 2 ControlBridgeCodec & USBKeycodeMapper strict bounds & roundtrip
        run("24. Phase 2 ControlBridgeCodec binary roundtrip, clamping, reject malformed & USBKeycodeMapper") {
            let messages: [ControlBridgeMessage] = [
                .keepalive,
                .sessionEnter(edge: .right, normalizedPos: 6500),
                .sessionExit,
                .emergencyReleaseAll,
                .mouse(buttons: 0x03, dx: -150, dy: 280, wheelV: 2),
                .multiTouch(
                    buttons: 0x01,
                    flags: 0x00,
                    fingers: [
                        BridgeTouchPoint(id: 0, state: 3, fingerType: 2, x: -2000, y: 1200),
                        BridgeTouchPoint(id: 1, state: 4, fingerType: 3, x: 1800, y: -900),
                    ]
                ),
                .keyboard(modifiers: 0x0A, keycodes: [0x04, 0x16, 0x28]),
                .consumerKey(usage: 0x00E9),
                .edgeReturn(edge: .left, normalizedPos: 5000),
            ]
            for msg in messages {
                let wire = ControlBridgeCodec.encode(msg)
                try check(wire.count <= MacLinkConstants.maxControlBridgePayloadBytes, "Encoded bridge frame exceeds 256B")
                let decoded = try ControlBridgeCodec.decode(wire)
                try check(decoded == msg, "ControlBridgeCodec roundtrip mismatch for \(msg)")
            }

            // Coordinate, dedup & array clamping + isDroppable lift protection (B S1-2 + A S2-6)
            let clampedTouch = BridgeTouchPoint(id: 99, state: 4, fingerType: 2, x: -9999, y: 9999)
            try check(clampedTouch.x == BridgeTouchPoint.minX && clampedTouch.y == BridgeTouchPoint.maxY && clampedTouch.id == (99 & 0x0F), "BridgeTouchPoint clamping failed")
            let distinctEight = (0..<8).map { BridgeTouchPoint(id: UInt8($0), state: 4, fingerType: 2, x: Int16($0 * 100), y: 0) }
            let decodedOverTouch = try ControlBridgeCodec.decode(ControlBridgeCodec.encode(.multiTouch(buttons: 0, flags: 0, fingers: distinctEight)))
            if case .multiTouch(_, _, let decodedFingers) = decodedOverTouch {
                try check(decodedFingers.count == 5, "Finger array must clamp strictly to 5")
            } else {
                throw TestFailure(message: "Expected .multiTouch")
            }
            try check(ControlBridgeMessage.multiTouch(buttons: 0, flags: 0x00, fingers: [clampedTouch]).isDroppable, "Active multiTouch must remain droppable")
            try check(!ControlBridgeMessage.multiTouch(buttons: 0, flags: 0x01, fingers: []).isDroppable, "multiTouch lift (flags=0x01) MUST NOT be droppable (B S1-2)")
            try check(!ControlBridgeMessage.multiTouch(buttons: 0, flags: 0x00, fingers: []).isDroppable, "Empty multiTouch lift MUST NOT be droppable")
            try check(!ControlBridgeMessage.multiTouch(buttons: 0, flags: 0x00, fingers: [BridgeTouchPoint(id: 0, state: 7, x: 0, y: 0)]).isDroppable, "multiTouch contact with state=7 MUST NOT be droppable (A S2-7)")

            // Reject invalid payloads (A S2-6 + A S2-7)
            let badSamples: [Data] = [
                Data(),
                Data([0x02, 0x00]),
                Data([0x01, 0xFE]),
                Data([0x01, 0x00, 0xAA]),
                Data([0x01, 0x01, 0x09, 0x00, 0x00]), // bad edge
                Data([0x01, 0x10, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00]), // reserved mouse button bits
                Data([0x01, 0x11, 0x80, 0x00, 0x00]), // reserved multiTouch button bits
                Data([0x01, 0x11, 0x00, 0x00, 0x06]), // > 5 fingers
                Data([0x01, 0x11, 0x00, 0x02, 0x00]), // unsupported multiTouch flag bit
                Data([0x01, 0x11, 0x00, 0x00, 0x01, 0x70, 0x17, 0x00, 0x00, 0x00, 0x04, 0x02, 0x20, 0x20, 0x20]), // out-of-range x (+6000)
                Data([0x01, 0x11, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x02, 0x20, 0x20, 0x20]), // invalid MT state 5
                Data([0x01, 0x11, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x02, 0x20, 0x20, 0x20,
                                                    0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x02, 0x20, 0x20, 0x20]), // duplicate finger ID
                Data([0x01, 0x12, 0x00, 0x07]),       // > 6 keycodes
                Data([0x01, 0x12, 0x00, 0x01, 0x01]), // invalid HID error keycode 0x01
                Data([0x01, 0x12, 0x00, 0x01, 0xF0]), // out-of-range HID keycode
                Data([0x01, 0x12, 0x00, 0x02, 0x04, 0x04]), // duplicate keycode
                Data([0x01, 0x13, 0x30, 0x00]),       // disallowed consumer usage 0x0030 (Power)
                Data(repeating: 0x01, count: MacLinkConstants.maxControlBridgePayloadBytes + 1),
            ]
            for bad in badSamples {
                var threw = false
                do { _ = try ControlBridgeCodec.decode(bad) } catch { threw = true }
                try check(threw, "ControlBridgeCodec must reject invalid payload len=\(bad.count)")
            }

            // USBKeycodeMapper checks
            try check(USBKeycodeMapper.usbKeycode(for: 0x00) == 0x04, "Carbon 'A' must map to HID 0x04")
            try check(USBKeycodeMapper.usbKeycode(for: 0x24) == 0x28, "Carbon Return must map to HID 0x28")
            try check(USBKeycodeMapper.usbKeycode(for: 0x35) == 0x29, "Carbon Esc must map to HID 0x29")
            try check(USBKeycodeMapper.usbKeycode(for: 0x7B) == 0x50, "Carbon LeftArrow must map to HID 0x50")
            try check(USBKeycodeMapper.consumerUsage(forSystemMediaKeyType: 0) == 0x00E9, "SoundUp usage mismatch")
            try check(USBKeycodeMapper.consumerUsage(forSystemMediaKeyType: 16) == 0x00CD, "Play/Pause usage mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskControl.rawValue | 0x0000_0001)) == 0x01, "Left Control bitmask mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskControl.rawValue | 0x0000_2000)) == 0x10, "Right Control bitmask mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskShift.rawValue | 0x0000_0002)) == 0x02, "Left Shift bitmask mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskShift.rawValue | 0x0000_0004)) == 0x20, "Right Shift bitmask mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskAlternate.rawValue | 0x0000_0020)) == 0x04, "Left Alt bitmask mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskAlternate.rawValue | 0x0000_0040)) == 0x40, "Right Alt bitmask mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskCommand.rawValue | 0x0000_0008)) == 0x08, "Left Cmd bitmask mismatch")
            try check(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskCommand.rawValue | 0x0000_0010)) == 0x80, "Right Cmd bitmask mismatch")
        }

        // 25. Phase 2 LinkManager 0x80 E2E delivery, burst cap (32) + non-starvation, revocation block & legacy PeerStatus compat
        run("25. Phase 2 LinkManager 0x80 encrypted E2E, burst cap (32), revocation block & PeerStatus compat") {
            let legacyJSON = Data("{\"interfaceName\":\"bridge0\",\"linkTier\":0,\"bleKeepaliveActive\":true,\"universalClipboardDecoupled\":false}".utf8)
            let legacyDecoded = try JSONDecoder().decode(PeerStatusPayload.self, from: legacyJSON)
            try check(legacyDecoded.bridgeCapability == nil, "v0.1.12 PeerStatus JSON without bridgeCapability must decode cleanly")

            let port: UInt16 = 44020
            let code = "BRIDGE-25"
            let (srvID, srvKey) = makeCryptoIdentity(name: "BrSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "BrCli")
            let srv = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: port, pairingCode: code), deviceSigningKey: srvKey, enableBonjour: false)
            let cli = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector()
            srv.delegate = sCol; cli.delegate = cCol
            srv.start(); Thread.sleep(forTimeInterval: 0.15); cli.start()
            defer { cli.stop(); srv.stop() }
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success && cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "25 connect failed")

            // Burst 500 droppable mouse packets + critical multiTouch lift + 100 keyboard frames + post-burst lift eviction test + critical emergency + fileDropAck
            for i in 1...500 {
                let msg = ControlBridgeMessage.mouse(buttons: 0, dx: Int16(i % 20), dy: 1, wheelV: 0)
                cli.sendControlBridgePayload(ControlBridgeCodec.encode(msg), droppable: msg.isDroppable, expectedPeerID: srvID.peerID)
            }
            let liftFrameBefore = ControlBridgeCodec.encode(.multiTouch(buttons: 0, flags: 0x01, fingers: []))
            cli.sendControlBridgePayload(liftFrameBefore, droppable: false, expectedPeerID: srvID.peerID)
            let partialLiftFrame = ControlBridgeCodec.encode(.multiTouch(buttons: 0, flags: 0x00, fingers: [
                BridgeTouchPoint(id: 0, state: 4, x: -200, y: 0),
                BridgeTouchPoint(id: 1, state: 4, x: 0, y: 0),
                BridgeTouchPoint(id: 2, state: 7, x: 200, y: 0),
            ]))
            cli.sendControlBridgePayload(partialLiftFrame, droppable: false, expectedPeerID: srvID.peerID)
            for k in 0..<100 {
                let kbMsg = ControlBridgeMessage.keyboard(modifiers: 0, keycodes: [UInt8(0x04 + (k % 20))])
                cli.sendControlBridgePayload(ControlBridgeCodec.encode(kbMsg), droppable: kbMsg.isDroppable, expectedPeerID: srvID.peerID)
            }
            let liftFrameAfter = ControlBridgeCodec.encode(.multiTouch(buttons: 1, flags: 0x01, fingers: []))
            cli.sendControlBridgePayload(liftFrameAfter, droppable: false, expectedPeerID: srvID.peerID)
            let criticalExit = ControlBridgeCodec.encode(.emergencyReleaseAll)
            cli.sendControlBridgePayload(criticalExit, droppable: false, expectedPeerID: srvID.peerID)
            let criticalAck = FileDropAckPayload(transferID: UUID(), succeeded: true, savedPath: "/tmp/priority-ack")
            cli.sendFileDropAck(criticalAck, targetPeerID: srvID.peerID)

            try check(cli.droppableBridgeQueueCountForTesting <= MacLinkConstants.maxQueuedDroppableBridgeFrames, "Queued droppable 0x80 frames exceeded cap 32")
            try check(cli.reliableBridgeQueueCountForTesting <= MacLinkConstants.maxQueuedReliableBridgeFrames + 1, "Queued non-droppable 0x80 frames exceeded cap 64")
            try check(sCol.ackSem.wait(timeout: .now() + 4.0) == .success, "Critical fileDropAck starved behind 0x80 burst")
            let bridgeDeadline = Date().addingTimeInterval(4.0)
            while Date() < bridgeDeadline {
                let gotExit = sCol.bridgePayloads.contains { $0.payload == criticalExit && $0.peerID == cliID.peerID }
                let gotLift1 = sCol.bridgePayloads.contains { $0.payload == liftFrameBefore && $0.peerID == cliID.peerID }
                let gotPartialLift = sCol.bridgePayloads.contains { $0.payload == partialLiftFrame && $0.peerID == cliID.peerID }
                let gotLift2 = sCol.bridgePayloads.contains { $0.payload == liftFrameAfter && $0.peerID == cliID.peerID }
                if gotExit && gotLift1 && gotPartialLift && gotLift2 { break }
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(sCol.bridgePayloads.contains { $0.payload == criticalExit && $0.peerID == cliID.peerID }, "Critical non-droppable 0x80 emergencyReleaseAll did not arrive")
            try check(sCol.bridgePayloads.contains { $0.payload == liftFrameBefore && $0.peerID == cliID.peerID }, "Critical pre-burst multiTouch lift frame starved (B S1-2)")
            try check(sCol.bridgePayloads.contains { $0.payload == partialLiftFrame && $0.peerID == cliID.peerID }, "Critical pre-burst partial-lift (state=7) multiTouch frame evicted by keyboard burst")
            try check(sCol.bridgePayloads.contains { $0.payload == liftFrameAfter && $0.peerID == cliID.peerID }, "Critical post-burst multiTouch lift frame failed to evict/deliver (B S2-5)")

            // Oversized PeerStatus (>4 KiB) dropped deterministically BEFORE subsequent valid status arrives (A S2-2 + B S2-5)
            let prevStatusCount = sCol.peerStatuses.count
            let hugeStatus = PeerStatusPayload(
                interfaceName: String(repeating: "x", count: 5000),
                linkTier: .wifi,
                bleKeepaliveActive: true,
                universalClipboardDecoupled: false
            )
            cli.sendPeerStatus(hugeStatus)
            let sentStatus = PeerStatusPayload(
                interfaceName: "bridge0",
                linkTier: .thunderbolt,
                bleKeepaliveActive: true,
                universalClipboardDecoupled: true,
                bridgeCapability: ControlBridgeCapability(supported: true, hardwareBridgeReady: true, multitouchReady: true, keyboardReady: true, firmwareVersion: "v0.2")
            )
            cli.sendPeerStatus(sentStatus)
            try check(sCol.peerStatusSem.wait(timeout: .now() + 3.0) == .success, "Server did not receive PeerStatus")
            try check(sCol.peerStatuses.count == prevStatusCount + 1 && sCol.peerStatuses.last?.peerID == cliID.peerID && sCol.peerStatuses.last?.status.interfaceName == "bridge0" && sCol.peerStatuses.last?.status.bridgeCapability?.hardwareBridgeReady == true, "Oversized PeerStatus must be dropped while valid PeerStatus arrives with authenticated fromPeerID")

            // Revoked peer must NEVER send or receive 0x80 payloads (wait deterministically for disconnect)
            let beforeRevokeCount = sCol.bridgePayloads.count
            srv.updateConfig(LinkConfig(listenPort: port, pairingCode: code, revokedPeerIDs: [cliID.peerID]))
            let revokeDeadline = Date().addingTimeInterval(2.0)
            while Date() < revokeDeadline && cli.activeConnectionSummary != nil {
                Thread.sleep(forTimeInterval: 0.01)
            }
            cli.sendControlBridgePayload(ControlBridgeCodec.encode(.sessionEnter(edge: .right, normalizedPos: 5000)), droppable: false, expectedPeerID: srvID.peerID)
            Thread.sleep(forTimeInterval: 0.05)
            try check(sCol.bridgePayloads.count == beforeRevokeCount, "Revoked peer 0x80 payload must be rejected")
        }

        // 26. Phase 2 ControlBridgeCoordinator state machine, cursor restore & receiver dead-man release
        run("26. Phase 2 ControlBridgeCoordinator edge switch, Ctrl+Opt+Cmd+Esc release, sleep/disconnect cursor restore") {
            let drv = MockControlBridgeDriver()
            let coord = ControlBridgeCoordinator(driver: drv)
            let sent = LockedBox<[(ControlBridgeMessage, String)]>([])
            coord.onSendBridgeMessage = { msg, peer in
                sent.mutate { $0.append((msg, peer)) }
            }
            coord.start()
            defer { coord.stop() }
            // S1-3 + B S1-1 check: updateConfig(enabled:false) must flip hardwareBridgeReady=false SYNCHRONOUSLY before queue flush!
            coord.updatePeerConnection(activePeerID: "pk-remote01", capability: ControlBridgeCapability(supported: true, hardwareBridgeReady: true, multitouchReady: true, keyboardReady: true, firmwareVersion: "v0.2"))
            coord.updateConfig(ControlBridgeConfig(enabled: false, remoteScreenEdge: .right, edgeResistancePx: 12, enableMultitouchPassThrough: true, mouseSensitivity: 1.0))
            try check(!coord.localCapability.hardwareBridgeReady, "hardwareBridgeReady MUST be false immediately after updateConfig(enabled: false) (B S1-1)")
            coord.updateConfig(ControlBridgeConfig(enabled: true, remoteScreenEdge: .right, edgeResistancePx: 12, enableMultitouchPassThrough: true, mouseSensitivity: 1.0))
            let remoteCap = ControlBridgeCapability(supported: true, hardwareBridgeReady: true, multitouchReady: true, keyboardReady: true, firmwareVersion: "v0.2")
            coord.updatePeerConnection(activePeerID: "pk-remote01", capability: remoteCap)
            coord.syncForTesting()
            try check(coord.localCapability.hardwareBridgeReady, "hardwareBridgeReady must flip true once bridge.enabled=true and hardware ready (S1-3)")

            // Real MultitouchCaptureBridge staggered & simultaneous lift snapshot tests (S1-2 / B S1-1)
            var mtTracking = false
            let f1Active = BridgeTouchPoint(id: 0, state: 4, x: -100, y: 100)
            let f2Active = BridgeTouchPoint(id: 1, state: 4, x: 100, y: 100)
            let f1Stop = BridgeTouchPoint(id: 0, state: 7, x: -100, y: 100)
            let f2Stop = BridgeTouchPoint(id: 1, state: 7, x: 100, y: 100)
            try check(MultitouchCaptureBridge.processTouchContactSnapshot([f1Active], isTracking: &mtTracking) == nil && !mtTracking, "Single finger must not trigger multiTouch")
            try check(MultitouchCaptureBridge.processTouchContactSnapshot([f1Active, f2Active], isTracking: &mtTracking)?.count == 2 && mtTracking, "Two active fingers must enter tracking")
            let staggeredOut = MultitouchCaptureBridge.processTouchContactSnapshot([f1Active, f2Stop], isTracking: &mtTracking)
            try check(staggeredOut == [] && !mtTracking, "Staggered lift [active, stop] MUST emit [] and exit tracking immediately")
            try check(MultitouchCaptureBridge.processTouchContactSnapshot([f1Active], isTracking: &mtTracking) == nil, "Remaining single finger after staggered lift must stay ignored")
            try check(MultitouchCaptureBridge.processTouchContactSnapshot([f1Active, f2Active], isTracking: &mtTracking)?.count == 2 && mtTracking, "Re-engaging 2 fingers failed")
            let simLiftOut = MultitouchCaptureBridge.processTouchContactSnapshot([f1Stop, f2Stop], isTracking: &mtTracking)
            try check(simLiftOut == [] && !mtTracking, "Simultaneous lift [stop, stop] MUST emit [] and exit tracking immediately")

            // Toggle enter remote control
            try check(coord.toggleRemoteControlNow(), "toggleRemoteControlNow must enter remote control")
            try check(coord.currentRole == .controllingRemote(peerID: "pk-remote01"), "Coordinator must enter .controllingRemote")
            try check(drv.snapshot.captureActive && drv.snapshot.multitouchActive, "Capture and multitouch must be active")

            // Double-scroll prevention + staggered lift defense in coordinator
            let sentCountBeforeScroll = sent.value.count
            drv.injectMultitouch([f1Active, f2Active])
            _ = coord.handleCapturedInputEvent(.mouse(buttons: 0, dx: 0, dy: 0, wheelV: 3))
            try check(sent.value.dropFirst(sentCountBeforeScroll).allSatisfy {
                if case .mouse(_, _, _, let w) = $0.0 { return w == 0 }
                return true
            }, "wheelV must be suppressed while >=2-finger multitouch is active")
            let countBeforeStagger = sent.value.count
            drv.injectMultitouch([f1Active, f2Stop])
            try check(sent.value.dropFirst(countBeforeStagger).contains {
                if case .multiTouch(_, let fl, let pts) = $0.0 { return (fl & 0x01) != 0 && pts.isEmpty }
                return false
            }, "Staggered [active, stop] injected into coordinator MUST send lift flags=0x01, fingers=[]")
            let sentCountBeforeWheelRestore = sent.value.count
            _ = coord.handleCapturedInputEvent(.mouse(buttons: 0, dx: 0, dy: 0, wheelV: 3))
            try check(sent.value.dropFirst(sentCountBeforeWheelRestore).contains {
                if case .mouse(_, _, _, let w) = $0.0 { return w == 3 }
                return false
            }, "wheelV must resume normally immediately after staggered lift")

            // Same-peer remote hardware hot-unplug must exit .controllingRemote & restore cursor (A S2-2)
            let prevRestore = drv.snapshot.restoreCursorCount
            coord.updatePeerConnection(
                activePeerID: "pk-remote01",
                capability: ControlBridgeCapability(supported: true, hardwareBridgeReady: false, multitouchReady: true, keyboardReady: false, firmwareVersion: "v0.2")
            )
            let unplugDeadline = Date().addingTimeInterval(2.0)
            while Date() < unplugDeadline && coord.currentRole != .idle {
                Thread.sleep(forTimeInterval: 0.01)
            }
            try check(coord.currentRole == .idle && drv.snapshot.restoreCursorCount > prevRestore, "Peer hardware unplug must exit .controllingRemote and restore cursor (A S2-2)")
            coord.updatePeerConnection(activePeerID: "pk-remote01", capability: remoteCap)
            Thread.sleep(forTimeInterval: 0.5)
            try check(coord.toggleRemoteControlNow(), "Re-enter after hot-unplug recovery failed")

            // B S1-1 + A S2-5: Non-finite mouse delta must not trap; stale multitouch callback after exit must emit ZERO messages
            try check(coord.handleCapturedInputEvent(.mouse(buttons: 0, dx: .nan, dy: .infinity, wheelV: 0)), "Non-finite mouse delta must be ignored safely without trapping")
            let preExitRestore = drv.snapshot.restoreCursorCount
            coord.handleIncomingMessage(.sessionEnter(edge: .left, normalizedPos: 5000), fromPeerID: "pk-remote01")
            coord.syncForTesting()
            try check(coord.currentRole == .receivingRemote(peerID: "pk-remote01"), "Incoming .sessionEnter during .controllingRemote must switch cleanly to .receivingRemote (A S0-2)")
            try check(!drv.snapshot.captureActive && drv.snapshot.restoreCursorCount > preExitRestore, "Switching .controllingRemote -> .receivingRemote MUST restore cursor & stop capture (A S0-2)")
            let sentCountAfterSwitch = sent.value.count
            drv.injectMultitouch([f1Active, f2Active])
            try check(sent.value.count == sentCountAfterSwitch, "Stale multitouch callback after leaving .controllingRemote must emit ZERO messages (B S1-1)")

            // Receiver disconnect ("断开远程接收") via toggleRemoteControlNow must notify peer & block sessionless resurrection (A S1-3 / B S1-3)
            let sentBeforeRxStop = sent.value.count
            try check(coord.toggleRemoteControlNow() && coord.currentRole == .idle, "toggleRemoteControlNow in .receivingRemote must return to .idle")
            try check(sent.value.dropFirst(sentBeforeRxStop).contains { if case .sessionExit = $0.0 { return true }; return false }, "Receiver disconnect must notify controller with .sessionExit")
            let mouseCountAfterRxStop = drv.snapshot.mouseCount
            coord.handleIncomingMessage(.mouse(buttons: 0, dx: 5, dy: 5, wheelV: 0), fromPeerID: "pk-remote01")
            coord.syncForTesting()
            try check(coord.currentRole == .idle && drv.snapshot.mouseCount == mouseCountAfterRxStop, "Sessionless .mouse without .sessionEnter must NEVER resurrect .receivingRemote")

            // Initial Caps Lock state alignment (B S2-2): no spurious toggle on first Shift flagsChanged
            Thread.sleep(forTimeInterval: 0.46)
            drv.isCapsLockActive = true
            try check(coord.toggleRemoteControlNow(), "Re-enter with Caps Lock active failed")
            let sentBeforeShift = sent.value.count
            _ = coord.handleCapturedInputEvent(.flagsChanged(flags: [.maskAlphaShift, .maskShift]))
            let capsFrames = sent.value.dropFirst(sentBeforeShift).filter {
                if case .keyboard(_, let kcs) = $0.0 { return kcs.contains(0x39) }
                return false
            }
            try check(capsFrames.isEmpty, "Initial active Caps Lock must NOT synthesize spurious 0x39 toggle on Shift press (B S2-2)")

            // Key press + Esc emergency exit -> MUST restore cursor & emit emergencyReleaseAll + sessionExit!
            _ = coord.handleCapturedInputEvent(.keyDown(cgKeyCode: 0x00, flags: .maskCommand))
            let consumedEsc = coord.handleCapturedInputEvent(.keyDown(cgKeyCode: 0x35, flags: [.maskControl, .maskAlternate, .maskCommand]))
            try check(consumedEsc, "Ctrl+Opt+Cmd+Esc emergency shortcut must be consumed")
            coord.syncForTesting()
            try check(coord.currentRole == .idle && !drv.snapshot.captureActive && drv.snapshot.restoreCursorCount >= 1, "Emergency exit must restore local cursor & stop capture")
            try check(sent.value.contains { if case .emergencyReleaseAll = $0.0 { return true }; return false }, "Emergency exit must transmit .emergencyReleaseAll")

            // Incoming .sessionExit while .controllingRemote must restore cursor cleanly (A S1-3)
            Thread.sleep(forTimeInterval: 0.46)
            try check(coord.toggleRemoteControlNow(), "Re-enter for peer sessionExit test failed")
            coord.handleIncomingMessage(.sessionExit, fromPeerID: "pk-remote01")
            coord.syncForTesting()
            try check(coord.currentRole == .idle && !drv.snapshot.captureActive, "Incoming .sessionExit while .controllingRemote must exit & restore cursor")

            // Re-enter and simulate peer edgeReturn -> exits & warps cursor inward from opposite edge
            Thread.sleep(forTimeInterval: 0.46)
            try check(coord.toggleRemoteControlNow(), "Re-enter remote control failed")
            coord.handleIncomingMessage(.edgeReturn(edge: .left, normalizedPos: 5000), fromPeerID: "pk-remote01")
            coord.syncForTesting()
            try check(coord.currentRole == .idle && !drv.snapshot.warped.isEmpty, "edgeReturn must exit remote control and warp cursor back")

            // Receiver mode: sessionEnter -> mouse/multiTouch/keyboard -> peer disconnect auto-releases all hardware inputs!
            coord.handleIncomingMessage(.sessionEnter(edge: .right, normalizedPos: 4000), fromPeerID: "pk-remote01")
            coord.handleIncomingMessage(.mouse(buttons: 1, dx: 12, dy: -6, wheelV: 0), fromPeerID: "pk-remote01")
            coord.handleIncomingMessage(.multiTouch(buttons: 0, flags: 0, fingers: [BridgeTouchPoint(id: 1, state: 3, x: 100, y: 200)]), fromPeerID: "pk-remote01")
            coord.handleIncomingMessage(.keyboard(modifiers: 0x08, keycodes: [0x04]), fromPeerID: "pk-remote01")
            coord.syncForTesting()
            try check(drv.snapshot.mouseCount >= 1 && drv.snapshot.touchCount >= 1 && drv.snapshot.keyCount >= 1, "Receiver must dispatch mouse/multiTouch/keyboard to hardware driver")
            coord.updatePeerConnection(activePeerID: nil, capability: nil)
            coord.syncForTesting()
            try check(coord.currentRole == .idle && drv.snapshot.releaseAllCount >= 2, "Peer disconnect must auto-release all hardware inputs")

            // Receiver silence guard: restore peer link, trigger single-shot release at 2.5s (NO 16ms spam), then return to .idle at 5s
            coord.updatePeerConnection(activePeerID: "pk-remote01", capability: remoteCap)
            coord.handleIncomingMessage(.sessionEnter(edge: .right, normalizedPos: 5000), fromPeerID: "pk-remote01")
            coord.syncForTesting()
            try check(coord.currentRole == .receivingRemote(peerID: "pk-remote01"), "Receiver must enter .receivingRemote")
            let relBeforeSilence = drv.snapshot.releaseAllCount
            coord.runTickForTesting(simulatedSilenceSeconds: 2.6)
            try check(drv.snapshot.releaseAllCount == relBeforeSilence + 1, "2.6s silence must trigger single-shot releaseAll")
            coord.runTickForTesting(simulatedSilenceSeconds: 3.1)
            try check(drv.snapshot.releaseAllCount == relBeforeSilence + 1, "Subsequent ticks before 5s must NOT spam releaseAll")
            coord.runTickForTesting(simulatedSilenceSeconds: 5.1)
            try check(coord.currentRole == .idle, "5s+ receiver silence must exit back to .idle")

            // Edge-dwell Accessibility notice throttle (B S1-7 + B S2-3)
            Thread.sleep(forTimeInterval: 0.50)
            let noticeCount = LockedBox(0)
            coord.onNotice = { _ in noticeCount.mutate { $0 += 1 } }
            drv.isAccessibilityTrusted = false
            drv.mockLocation = CGPoint(x: drv.mockBounds.maxX - 1.0, y: 400)
            for _ in 0..<20 {
                coord.runTickForTesting()
            }
            try check(noticeCount.value == 1, "Edge-dwell without Accessibility permission must emit exactly 1 throttled toast, got \(noticeCount.value)")

            // Post-stop resurrection prevention (B S1-5 + B S1-7)
            coord.stop()
            coord.updatePeerConnection(activePeerID: "pk-remote01", capability: remoteCap)
            coord.syncForTesting()
            try check(!coord.toggleRemoteControlNow(), "toggleRemoteControlNow after stop() MUST return false (B S1-5)")
            coord.handleIncomingMessage(.sessionEnter(edge: .right, normalizedPos: 5000), fromPeerID: "pk-remote01")
            coord.syncForTesting()
            try check(coord.currentRole == .idle, "Operations after stop() MUST NOT resurrect .controllingRemote or .receivingRemote")

            // Round 16 S1-1 / S1-2: PeerSessionCallbackTracker RTT stability & fast same-peer disconnect/reconnect isolation
            let tracker = PeerSessionCallbackTracker()
            let tConn = tracker.recordConnectedAuthorized(peerID: "pk-p1")
            try check(tConn.sessionChanged, "Initial connected transition must change session epoch")
            let sNew = PeerStatusPayload(
                interfaceName: "bridge0",
                linkTier: .thunderbolt,
                bleKeepaliveActive: true,
                universalClipboardDecoupled: true,
                bridgeCapability: remoteCap
            )
            let tok = tracker.recordPeerStatus(peerID: "pk-p1", status: sNew)
            let tRtt = tracker.recordConnectedAuthorized(peerID: "pk-p1")
            try check(!tRtt.sessionChanged && tRtt.sessionEpoch == tConn.sessionEpoch, "Same-peer RTT refresh must preserve sessionEpoch and sessionChanged=false")
            try check(tracker.isLatestStatus(seq: tok.statusSeq, sessionEpoch: tok.sessionEpoch), "Same-peer RTT refresh must NOT invalidate pending peerStatus token")
            try check(tracker.authoritativePeerStatus(forSessionEpoch: tRtt.sessionEpoch, peerID: "pk-p1")?.bridgeCapability == remoteCap, "Same-peer RTT refresh must retain latest authoritative bridgeCapability")

            let tDisc = tracker.recordDisconnectedOrUnauthorized()
            let tReconn = tracker.recordConnectedAuthorized(peerID: "pk-p1")
            try check(tDisc.sessionChanged && tReconn.sessionChanged && tReconn.sessionEpoch != tConn.sessionEpoch, "Disconnect -> fast same-peer reconnect must bump sessionEpoch")
            try check(!tracker.isLatestStatus(seq: tok.statusSeq, sessionEpoch: tok.sessionEpoch), "Pre-disconnect status token must be invalidated after disconnect/reconnect")
            try check(tracker.authoritativePeerStatus(forSessionEpoch: tReconn.sessionEpoch, peerID: "pk-p1") == nil, "Fast same-peer reconnect must NEVER resurrect pre-disconnect PeerStatusPayload")
            try check(tracker.invalidateSessionIfMatching(epoch: tReconn.sessionEpoch) != nil && tracker.invalidateSessionIfMatching(epoch: tReconn.sessionEpoch) == nil, "invalidateSessionIfMatching must only fire once per matching epoch")
            let tP2 = tracker.recordConnectedAuthorized(peerID: "pk-p2")
            try check(tracker.invalidateSessionIfPeerMatchesOrDisconnected(peerID: "pk-p1") == nil, "invalidateSessionIfPeerMatchesOrDisconnected must ignore superseded peer")
            try check(tracker.invalidateSessionIfPeerMatchesOrDisconnected(peerID: "pk-p2") != nil, "invalidateSessionIfPeerMatchesOrDisconnected must invalidate matching peer")
            let resetEpoch = tracker.resetSession()
            try check(resetEpoch > tP2.sessionEpoch && !tracker.isLatestStateSeq(tReconn.stateSeq), "resetSession must advance epoch and invalidate prior stateSeq")

            // Round 17 B S1-1: ControlBridgeCoordinator monotonic epoch rejection prevents delayed @MainActor clear from clobbering newer peer
            let epochDrv = MockControlBridgeDriver()
            let epochCoord = ControlBridgeCoordinator(driver: epochDrv)
            epochCoord.start()
            defer { epochCoord.stop() }
            epochCoord.updateConfig(ControlBridgeConfig(enabled: true, remoteScreenEdge: .right, edgeResistancePx: 12, enableMultitouchPassThrough: true, mouseSensitivity: 1.0))
            epochCoord.updatePeerConnection(activePeerID: "pk-p2", capability: remoteCap, epoch: 10)
            epochCoord.syncForTesting()
            try check(epochCoord.toggleRemoteControlNow() && epochCoord.currentRole == .controllingRemote(peerID: "pk-p2"), "Monotonic epoch coordinator failed to enter .controllingRemote(pk-p2)")
            epochCoord.updatePeerConnection(activePeerID: nil, capability: nil, epoch: 9)
            epochCoord.syncForTesting()
            try check(epochCoord.currentRole == .controllingRemote(peerID: "pk-p2"), "Stale lower epoch (9 < 10) clear MUST NOT clobber active peer session (pk-p2)")
            let capDown = ControlBridgeCapability(supported: true, hardwareBridgeReady: false, multitouchReady: true, keyboardReady: false, firmwareVersion: "v0.2")
            epochCoord.updatePeerConnection(activePeerID: "pk-p2", capability: capDown, epoch: 10)
            epochCoord.syncForTesting()
            try check(epochCoord.currentRole == .idle, "Same-epoch (10) capability downgrade must exit controlling session cleanly")
            epochCoord.updatePeerConnection(activePeerID: "pk-p2", capability: remoteCap, epoch: 10)
            epochCoord.updatePeerConnection(activePeerID: nil, capability: nil, epoch: 11)
            epochCoord.syncForTesting()
            try check(epochCoord.currentRole == .idle, "Higher-epoch (11) disconnect must clear active peer cleanly")
            epochCoord.stop()
        }

        // 27. S2-1 (FIN callback failure orphan ACK prune) & S2-2 (RawV3TestPeerSession multi-thread serialization)
        run("27. S2-1 Server FIN callback failure ACK prune & S2-2 multi-thread sendEncrypted stress") {
            let code = "S2-HYGIENE-27"
            let (srvID, srvKey) = makeCryptoIdentity(name: "S2Srv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "S2Cli")
            let port: UInt16 = 44022
            let srv = LinkManager(localIdentity: srvID, config: LinkConfig(listenPort: port, pairingCode: code), deviceSigningKey: srvKey, enableBonjour: false)
            let cli = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port), deviceSigningKey: cliKey, enableBonjour: false)
            let sCol = SyncCollector(); let cCol = SyncCollector()
            srv.delegate = sCol; cli.delegate = cCol
            srv.start(); Thread.sleep(forTimeInterval: 0.15); cli.start()
            defer { cli.stop(); srv.stop() }
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "S2-1 connect failed")

            guard let sim = srv.simulateServerUpgradeProbeFailureDuringFINForTesting(clearAwaitingFlagBeforeDrop: true) else {
                throw TestFailure(message: "simulateServerUpgradeProbeFailureDuringFINForTesting(clearAwaitingFlagBeforeDrop: true) failed")
            }
            try check(sim.queuedBefore == 1 && sim.queuedAfter == 0 && sim.activeCleared, "S2-1 callback failure MUST prune orphan ACK even after clearing awaitingServerUpgradeFIN, got \(sim)")

            // S2-2: Concurrent multi-thread RawV3TestPeerSession.sendEncrypted burst must produce ZERO replayDetected!
            let port2: UInt16 = 44024
            let q2 = DispatchQueue(label: "test.s22")
            let listener2 = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: port2)!)
            let sess2 = LockedBox<RawV3TestPeerSession?>(nil)
            let readySem2 = DispatchSemaphore(value: 0)
            listener2.newConnectionHandler = { conn in
                let s = RawV3TestPeerSession(conn: conn, queue: q2, serverIdentity: srvID, serverKey: srvKey, pairingCode: code) { sess, frame in
                    if frame.type == .ping { sess.sendEncrypted(type: .pong, payload: frame.payload); readySem2.signal() }
                }
                sess2.value = s; s.start()
            }
            defer { listener2.cancel(); sess2.value?.close() }
            try startAndWaitListenerReady(listener2, queue: q2)

            let cli2 = LinkManager(localIdentity: cliID, config: LinkConfig(listenPort: 44025, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port2), deviceSigningKey: cliKey, enableBonjour: false)
            let c2Col = SyncCollector()
            cli2.delegate = c2Col
            cli2.start()
            defer { cli2.stop() }
            try check(readySem2.wait(timeout: .now() + 5.0) == .success, "S2-2 test peer connect failed")

            let group = DispatchGroup()
            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    for _ in 0..<50 {
                        sess2.value?.sendEncrypted(type: .controlReserved, payload: ControlBridgeCodec.encode(.keepalive))
                    }
                    group.leave()
                }
            }
            try check(group.wait(timeout: .now() + 5.0) == .success, "S2-2 concurrent burst timed out")
            let recvDeadline = Date().addingTimeInterval(4.0)
            while Date() < recvDeadline && c2Col.bridgePayloads.count < 200 {
                Thread.sleep(forTimeInterval: 0.02)
            }
            try check(c2Col.bridgePayloads.count == 200, "S2-2 expected all 200 concurrent frames without replayDetected drop, got \(c2Col.bridgePayloads.count)")
        }

        print("\n=== MacLinkSelftest Summary: \(passed) PASSED, \(failed) FAILED ===")
        return failed > 0 ? 1 : 0
    }
}
