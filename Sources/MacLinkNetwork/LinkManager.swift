// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Darwin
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
    /// S1-12: Trusted peer allowlist (used when `requireTrustedPeersOnly == true`)
    public var trustedPeerIDs: Set<String>
    /// S1-12: Explicitly revoked/forgotten peer IDs blocked during handshake & promotion
    public var revokedPeerIDs: Set<String>
    /// S1-12: Optional strict allowlist enforcement mode
    public var requireTrustedPeersOnly: Bool
    /// F10: Require Ed25519 cryptographic device identity proof binding `peerID` to public key fingerprint
    public var requireCryptographicPeerIdentity: Bool

    enum CodingKeys: String, CodingKey {
        case listenPort, pairingCode, pinnedInterfaceName, manualPeerHost, manualPeerPort
        case trustedPeerIDs, revokedPeerIDs, requireTrustedPeersOnly, requireCryptographicPeerIdentity
    }

    public init(
        listenPort: UInt16 = MacLinkConstants.defaultPort,
        pairingCode: String = "",
        pinnedInterfaceName: String? = nil,
        manualPeerHost: String = "",
        manualPeerPort: UInt16 = MacLinkConstants.defaultPort,
        trustedPeerIDs: Set<String> = [],
        revokedPeerIDs: Set<String> = [],
        requireTrustedPeersOnly: Bool = false,
        requireCryptographicPeerIdentity: Bool = false
    ) {
        self.listenPort = listenPort
        self.pairingCode = pairingCode
        self.pinnedInterfaceName = pinnedInterfaceName
        self.manualPeerHost = manualPeerHost
        self.manualPeerPort = manualPeerPort
        self.trustedPeerIDs = trustedPeerIDs
        self.revokedPeerIDs = revokedPeerIDs
        self.requireTrustedPeersOnly = requireTrustedPeersOnly
        self.requireCryptographicPeerIdentity = requireCryptographicPeerIdentity
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.listenPort = (try? c.decode(UInt16.self, forKey: .listenPort)) ?? MacLinkConstants.defaultPort
        self.pairingCode = (try? c.decode(String.self, forKey: .pairingCode)) ?? ""
        self.pinnedInterfaceName = try? c.decodeIfPresent(String.self, forKey: .pinnedInterfaceName)
        self.manualPeerHost = (try? c.decode(String.self, forKey: .manualPeerHost)) ?? ""
        self.manualPeerPort = (try? c.decode(UInt16.self, forKey: .manualPeerPort)) ?? MacLinkConstants.defaultPort
        self.trustedPeerIDs = (try? c.decode(Set<String>.self, forKey: .trustedPeerIDs)) ?? []
        self.revokedPeerIDs = (try? c.decode(Set<String>.self, forKey: .revokedPeerIDs)) ?? []
        self.requireTrustedPeersOnly = (try? c.decode(Bool.self, forKey: .requireTrustedPeersOnly)) ?? false
        self.requireCryptographicPeerIdentity = (try? c.decode(Bool.self, forKey: .requireCryptographicPeerIdentity)) ?? true
    }

    /// F14: Distinguish transport-layer restarts from hot-updatable trust/revocation policy edits!
    fileprivate func requiresNetworkRestart(comparedTo other: LinkConfig) -> Bool {
        return listenPort != other.listenPort
            || pairingCode != other.pairingCode
            || pinnedInterfaceName != other.pinnedInterfaceName
            || manualPeerHost != other.manualPeerHost
            || manualPeerPort != other.manualPeerPort
            || requireCryptographicPeerIdentity != other.requireCryptographicPeerIdentity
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

/// F06: RAII inbound memory budget lease held across async MainActor / worker consumption until released or deallocated.
public final class PayloadMemoryLease: @unchecked Sendable {
    public let byteCount: UInt64
    private let lock = NSLock()
    private var released = false
    private var onRelease: (@Sendable (UInt64) -> Void)?

    public init(byteCount: UInt64, onRelease: @escaping @Sendable (UInt64) -> Void) {
        self.byteCount = byteCount
        self.onRelease = onRelease
    }

    public func release() {
        let cb: (@Sendable (UInt64) -> Void)? = lock.withLock {
            guard !released else { return nil }
            released = true
            let fn = onRelease
            onRelease = nil
            return fn
        }
        cb?(byteCount)
    }

    deinit {
        release()
    }
}

public struct ReceivedClipboardTransfer: Sendable {
    public let offer: ClipOfferPayload
    public let hlc: HLCStamp
    public let payload: TransferSource
    public let authenticatedPeerID: String
    /// F06: Memory budget lease held until consumer finishes processing inline payload
    public let memoryLease: PayloadMemoryLease?

    public init(
        offer: ClipOfferPayload,
        hlc: HLCStamp,
        payload: TransferSource,
        authenticatedPeerID: String,
        memoryLease: PayloadMemoryLease? = nil
    ) {
        self.offer = offer
        self.hlc = hlc
        self.payload = payload
        self.authenticatedPeerID = authenticatedPeerID
        self.memoryLease = memoryLease
    }
}

public struct ReceivedFileDrop: Sendable {
    public let offer: FileDropOfferPayload
    public let archiveURL: URL
    /// S0-09: Verified remote peerID from the authenticated X25519/AES-GCM (+ Ed25519) handshake session
    public let authenticatedPeerID: String

    public init(offer: FileDropOfferPayload, archiveURL: URL, authenticatedPeerID: String) {
        self.offer = offer
        self.archiveURL = archiveURL
        self.authenticatedPeerID = authenticatedPeerID
    }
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

// MARK: - Overflow-Safe Arithmetic Helper

private func saturatingAdd(_ a: UInt64, _ b: UInt64) -> UInt64 {
    let (sum, overflow) = a.addingReportingOverflow(b)
    return overflow ? UInt64.max : sum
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
    /// S1-08: HLC stamped at enqueue time so an older queued file NEVER gets a newer HLC than interleaved text
    let offerHLC: HLCStamp

    var offerSent = false
    var nextChunkToSend: UInt32 = 0
    var inFlightChunks: Int = 0
    var commitSent = false
    var fileHandle: FileHandle?
    var lastProgressAt = Date()
    /// F09: Timestamp of the last actual wire chunk sent for this stream (used to guarantee anti-starvation slicing!)
    var lastChunkWireSentAt = Date()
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

    var isClipboard: Bool {
        if case .clipboard = kind { return true }
        return false
    }

    var isConcealed: Bool {
        if case .clipboard(let offer, _) = kind { return offer.isConcealed }
        return false
    }

    init(
        transferID: UUID,
        kind: Kind,
        expectedBytes: UInt64,
        expectedChunks: UInt32,
        expectedSHA256: String,
        useDiskBacking: Bool,
        tempDirectory: URL
    ) throws {
        // S1-03: strictly validate declared chunkCount against expectedBytes (overflow-safe)
        let chunkSize = UInt64(MacLinkConstants.defaultChunkSize)
        let exactChunks: UInt32
        if expectedBytes == 0 {
            exactChunks = 1
        } else {
            let (numerator, overflow) = expectedBytes.addingReportingOverflow(chunkSize - 1)
            guard !overflow else {
                throw MacLinkError.archiveTooLarge(expectedBytes)
            }
            let quotient = numerator / chunkSize
            guard quotient <= UInt64(UInt32.max) else {
                throw MacLinkError.archiveTooLarge(expectedBytes)
            }
            exactChunks = UInt32(quotient)
        }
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
            // S1-18 + F12: PID-isolated directory + unique random suffix + O_CREAT|O_EXCL prevents any .part collision
            let uniq = String(UUID().uuidString.prefix(8)).lowercased()
            let partURL = tempDirectory.appendingPathComponent("rx-\(transferID.uuidString)-\(uniq).part")
            let fd = Darwin.open(partURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
            guard fd >= 0 else {
                throw MacLinkError.ioFailure("Failed to exclusively create incoming staging file (errno \(errno))")
            }
            self.tempFileURL = partURL
            self.fileHandle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        } else {
            self.inMemoryData = Data(capacity: Int(min(expectedBytes, 4 * 1024 * 1024)))
        }
    }

    func appendChunk(index: UInt32, data: Data) throws {
        // S1-03: enforce strict index bounds AND exact per-chunk length
        guard index < expectedChunks, index == nextChunkIndex else {
            throw MacLinkError.invalidPayload("Out-of-order or out-of-range chunk \(index), expected \(nextChunkIndex)/\(expectedChunks)")
        }
        let expectedSliceSize: Int
        if expectedBytes == 0 {
            expectedSliceSize = 0
        } else if index + 1 < expectedChunks {
            expectedSliceSize = MacLinkConstants.defaultChunkSize
        } else {
            let remaining = expectedBytes - receivedBytes
            guard remaining > 0, remaining <= UInt64(MacLinkConstants.defaultChunkSize) else {
                throw MacLinkError.invalidPayload("Invalid final chunk remaining byte count \(remaining)")
            }
            expectedSliceSize = Int(remaining)
        }
        guard data.count == expectedSliceSize else {
            throw MacLinkError.invalidPayload("Unexpected chunk \(index) length \(data.count) (expected \(expectedSliceSize))")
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
    let upgradeExpectedPeerID: String?
    /// F07: Exact old `activePeer.id` captured when the upgrade probe was initiated (prevents stale confirm from tearing down a newer connection!)
    let upgradeReplacedConnectionID: UUID?
    let requestedInterfaceName: String?
    let connection: NWConnection
    let role: SessionRole
    let frameBuffer = StreamFrameBuffer()

    var isClosed: Bool = false
    var session: EncryptedSession?
    var clientPrivateKey: Curve25519.KeyAgreement.PrivateKey?
    var clientNonce: Data?
    var interfaceName: String = "auto"
    var linkTier: LinkTier = .other
    var rttMs: Double?
    /// S1-15: ONLY updated on real inbound traffic from peer, never by outbound sends
    var lastInboundActivity = Date()
    var pendingPings: [UInt64: UInt64] = [:]
    var handshakeCompleted: Bool = false
    var awaitingUpgradeConfirmFromServer: Bool = false
    var handshakeDeadlineTimer: DispatchSourceTimer?

    // High-priority control frames preempt all transfers (bounded by count & byte budget)
    var controlSendQueue: [(type: FrameType, payload: Data)] = []
    var controlSendQueueBytes: Int = 0
    var controlSendInFlight = false
    var controlSendStartedAt: Date?

    // S1-01 + F09: Separate active slots with anti-starvation weighted fair interleaving
    var smallOutboundQueue: [OutboundStreamingTransfer] = []
    var activeSmallOutbound: OutboundStreamingTransfer?
    var largeOutboundQueue: [OutboundStreamingTransfer] = []
    var activeLargeOutbound: OutboundStreamingTransfer?
    var consecutiveSmallItemsSent: Int = 0

    // Bounded inbound streaming transfers
    var incomingTransfers: [UUID: IncomingStreamingTransfer] = [:]

    var hasActiveTransfers: Bool {
        activeSmallOutbound != nil || activeLargeOutbound != nil
            || !smallOutboundQueue.isEmpty || !largeOutboundQueue.isEmpty
            || !incomingTransfers.isEmpty
    }

    init(
        connection: NWConnection,
        role: SessionRole,
        generation: UInt64,
        targetKey: String,
        isUpgradeProbe: Bool = false,
        upgradeExpectedPeerID: String? = nil,
        upgradeReplacedConnectionID: UUID? = nil,
        requestedInterfaceName: String? = nil
    ) {
        self.connection = connection
        self.role = role
        self.generation = generation
        self.targetKey = targetKey
        self.isUpgradeProbe = isUpgradeProbe
        self.upgradeExpectedPeerID = upgradeExpectedPeerID
        self.upgradeReplacedConnectionID = upgradeReplacedConnectionID
        self.requestedInterfaceName = requestedInterfaceName
    }

    func totalOutboundBytes() -> UInt64 {
        var total: UInt64 = 0
        if let s = activeSmallOutbound { total = saturatingAdd(total, s.source.byteCount) }
        if let l = activeLargeOutbound { total = saturatingAdd(total, l.source.byteCount) }
        for item in smallOutboundQueue { total = saturatingAdd(total, item.source.byteCount) }
        for item in largeOutboundQueue { total = saturatingAdd(total, item.source.byteCount) }
        return total
    }

    func totalInboundMemoryBytes() -> UInt64 {
        var total: UInt64 = 0
        for (_, rx) in incomingTransfers where !rx.useDiskBacking {
            total = saturatingAdd(total, rx.expectedBytes)
        }
        return total
    }

    func totalInboundDiskBytes() -> UInt64 {
        var total: UInt64 = 0
        for (_, rx) in incomingTransfers where rx.useDiskBacking {
            total = saturatingAdd(total, rx.expectedBytes)
        }
        return total
    }

    func cleanupAllTransfers() {
        isClosed = true
        handshakeDeadlineTimer?.cancel()
        handshakeDeadlineTimer = nil
        controlSendQueue.removeAll()
        controlSendQueueBytes = 0
        controlSendInFlight = false
        controlSendStartedAt = nil
        activeSmallOutbound?.cleanup(completedNormally: false)
        activeSmallOutbound = nil
        activeLargeOutbound?.cleanup(completedNormally: false)
        activeLargeOutbound = nil
        for item in smallOutboundQueue { item.cleanup(completedNormally: false) }
        smallOutboundQueue.removeAll()
        for item in largeOutboundQueue { item.cleanup(completedNormally: false) }
        largeOutboundQueue.removeAll()
        for (_, rx) in incomingTransfers { rx.abortAndCleanup() }
        incomingTransfers.removeAll()
    }
}

private final class ColdStartOnceGate: @unchecked Sendable {
    private let lock = NSLock()
    private var hasRun = false

    func claimOnce() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if hasRun { return false }
        hasRun = true
        return true
    }
}

// MARK: - LinkManager v0.1.5

public final class LinkManager: @unchecked Sendable {
    public let localIdentity: PeerIdentity
    public let clock = HybridLogicalClock()
    public weak var delegate: LinkManagerDelegate?

    private static let coldStartGate = ColdStartOnceGate()
    private let deviceSigningKey: Curve25519.Signing.PrivateKey?
    private let queue = DispatchQueue(label: "com.maclinkall.network", qos: .userInitiated)
    private let activeSummaryLock = NSLock()
    private var _cachedActiveSummary: (peerID: String, interfaceName: String, tier: LinkTier)?

    /// F06: End-to-end inbound inline memory bytes held by async consumers until their `PayloadMemoryLease` releases
    private let inboundMemoryLock = NSLock()
    private var _deliveredInboundMemoryBytes: UInt64 = 0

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
    /// F07: Transfers queued while an upgrade probe is awaiting server confirmation (drained onto whichever link wins!)
    private var deferredDuringUpgrade: [(transfer: OutboundStreamingTransfer, expectedPeerID: String)] = []
    private var pingTimer: DispatchSourceTimer?
    private var reconnectTimer: DispatchSourceTimer?
    private var pingSequence: UInt64 = 0
    private var isRunning: Bool = false
    private var networkActive: Bool = false
    private var isSleeping: Bool = false
    private var concealedSyncEnabled: Bool = true
    /// S1-21: Per-target explicit auth failure blocklist
    private var authFailedTargetKeys: Set<String> = []
    /// F13: Per-target short cooldown for pre-handshake EOF/reset/timeout so bad candidates NEVER starve healthy peers!
    private var failedTargetCooldownUntil: [String: Date] = [:]
    private var lastInboundAuthFailureAt: Date = .distantPast
    private var lastReadySweepAt: Date = Date()
    private var reconnectBackoffIndex: Int = 0
    private let backoffSteps: [TimeInterval] = [0.5, 1.0, 2.0, 4.0, 6.0]

    private let cacheRootDir: URL
    private let processID: Int32

    private var rxPartBaseDir: URL {
        cacheRootDir.appendingPathComponent("IncomingParts", isDirectory: true)
    }

    private var rxReadyBaseDir: URL {
        cacheRootDir.appendingPathComponent("IncomingReady", isDirectory: true)
    }

    /// F12: Per-PID isolated directories prevent one process's cold start from ever touching another live process's files!
    private var rxPartDir: URL {
        rxPartBaseDir.appendingPathComponent("pid-\(processID)", isDirectory: true)
    }

    private var rxReadyDir: URL {
        rxReadyBaseDir.appendingPathComponent("pid-\(processID)", isDirectory: true)
    }

    private var hasValidPairingCode: Bool {
        PairingCrypto.isValidPairingCode(config.pairingCode)
    }

    public init(
        localIdentity: PeerIdentity,
        config: LinkConfig,
        deviceSigningKey: Curve25519.Signing.PrivateKey? = nil,
        concealedSyncEnabled: Bool = true,
        cacheBaseDirectory: URL? = nil
    ) {
        self.localIdentity = localIdentity
        self.config = config
        self.deviceSigningKey = deviceSigningKey
        self.concealedSyncEnabled = concealedSyncEnabled
        self.processID = ProcessInfo.processInfo.processIdentifier
        self.cacheRootDir = cacheBaseDirectory ?? FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll", isDirectory: true)
    }

    /// S2-B: Non-blocking snapshot of active connection summary (never calls `queue.sync` on MainActor)
    public var activeConnectionSummary: (peerID: String, interfaceName: String, tier: LinkTier)? {
        activeSummaryLock.lock()
        defer { activeSummaryLock.unlock() }
        return _cachedActiveSummary
    }

    /// F06: Current inline memory bytes still held by downstream async consumers
    public var activeDeliveredInboundMemoryBytes: UInt64 {
        inboundMemoryLock.lock()
        defer { inboundMemoryLock.unlock() }
        return _deliveredInboundMemoryBytes
    }

    private func syncActiveSummaryLocked() {
        let next: (peerID: String, interfaceName: String, tier: LinkTier)?
        if let peer = activePeer, peer.handshakeCompleted, let remote = peer.session?.remoteIdentity {
            next = (remote.peerID, peer.interfaceName, peer.linkTier)
        } else {
            next = nil
        }
        activeSummaryLock.lock()
        _cachedActiveSummary = next
        activeSummaryLock.unlock()
    }

    private func acquireInboundMemoryLease(bytes: UInt64) -> PayloadMemoryLease {
        inboundMemoryLock.lock()
        _deliveredInboundMemoryBytes = saturatingAdd(_deliveredInboundMemoryBytes, bytes)
        inboundMemoryLock.unlock()
        return PayloadMemoryLease(byteCount: bytes) { [weak self] released in
            guard let self else { return }
            self.inboundMemoryLock.lock()
            self._deliveredInboundMemoryBytes = self._deliveredInboundMemoryBytes >= released
                ? (self._deliveredInboundMemoryBytes - released)
                : 0
            self.inboundMemoryLock.unlock()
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

    /// S0-03: Keeps network-layer concealed receive policy in sync and atomically cancels in-flight concealed transfers
    public func setConcealedSyncEnabled(_ enabled: Bool) {
        queue.async { [weak self] in
            guard let self else { return }
            self.concealedSyncEnabled = enabled
            if !enabled {
                self.cancelConcealedClipboardTransfersLocked()
            }
        }
    }

    /// S0-03: Two-phase atomic cancel of ALL queued/active outbound & inbound clipboard transfers (zero re-entrant send)
    public func cancelPendingClipboardTransfers() {
        queue.async { [weak self] in
            self?.cancelPendingClipboardTransfersLocked()
        }
    }

    /// S0-03: Two-phase atomic cancel of concealed password transfers across BOTH send slots, queues, deferred holds, AND inbound transfers
    public func cancelConcealedClipboardTransfers() {
        queue.async { [weak self] in
            guard let self else { return }
            self.concealedSyncEnabled = false
            self.cancelConcealedClipboardTransfersLocked()
        }
    }

    private func cancelPendingClipboardTransfersLocked() {
        for item in deferredDuringUpgrade where item.transfer.isClipboard {
            item.transfer.cleanup(completedNormally: false)
        }
        deferredDuringUpgrade.removeAll { $0.transfer.isClipboard }

        guard let peer = activePeer else { return }
        var cancelIDs: [UUID] = []

        for item in peer.smallOutboundQueue where item.isClipboard { item.cleanup(completedNormally: false) }
        peer.smallOutboundQueue.removeAll { $0.isClipboard }
        for item in peer.largeOutboundQueue where item.isClipboard { item.cleanup(completedNormally: false) }
        peer.largeOutboundQueue.removeAll { $0.isClipboard }

        if let active = peer.activeSmallOutbound, active.isClipboard {
            cancelIDs.append(active.transferID)
            peer.activeSmallOutbound = nil
            active.cleanup(completedNormally: false)
        }
        if let active = peer.activeLargeOutbound, active.isClipboard {
            cancelIDs.append(active.transferID)
            peer.activeLargeOutbound = nil
            active.cleanup(completedNormally: false)
        }

        let inboundIDs = peer.incomingTransfers.compactMap { $0.value.isClipboard ? $0.key : nil }
        for id in inboundIDs {
            peer.incomingTransfers.removeValue(forKey: id)?.abortAndCleanup()
            cancelIDs.append(id)
        }

        for id in cancelIDs {
            enqueueCancelControlWithoutPumpLocked(transferID: id, reason: "sync_paused", on: peer)
        }
        if !cancelIDs.isEmpty {
            pumpOutboundLocked(on: peer)
        }
    }

    private func cancelConcealedClipboardTransfersLocked() {
        for item in deferredDuringUpgrade where item.transfer.isConcealed {
            item.transfer.cleanup(completedNormally: false)
        }
        deferredDuringUpgrade.removeAll { $0.transfer.isConcealed }

        guard let peer = activePeer else { return }
        var cancelIDs: [UUID] = []

        for item in peer.smallOutboundQueue where item.isConcealed { item.cleanup(completedNormally: false) }
        peer.smallOutboundQueue.removeAll { $0.isConcealed }
        for item in peer.largeOutboundQueue where item.isConcealed { item.cleanup(completedNormally: false) }
        peer.largeOutboundQueue.removeAll { $0.isConcealed }

        if let active = peer.activeSmallOutbound, active.isConcealed {
            cancelIDs.append(active.transferID)
            peer.activeSmallOutbound = nil
            active.cleanup(completedNormally: false)
        }
        if let active = peer.activeLargeOutbound, active.isConcealed {
            cancelIDs.append(active.transferID)
            peer.activeLargeOutbound = nil
            active.cleanup(completedNormally: false)
        }

        let inboundConcealedIDs = peer.incomingTransfers.compactMap { $0.value.isConcealed ? $0.key : nil }
        for id in inboundConcealedIDs {
            peer.incomingTransfers.removeValue(forKey: id)?.abortAndCleanup()
            cancelIDs.append(id)
        }

        for id in cancelIDs {
            enqueueCancelControlWithoutPumpLocked(transferID: id, reason: "concealed_disabled", on: peer)
        }
        if !cancelIDs.isEmpty {
            pumpOutboundLocked(on: peer)
        }
    }

    public func handleSystemWillSleep() {
        queue.async { [weak self] in
            guard let self, self.isRunning else { return }
            self.isSleeping = true
            self.generation &+= 1
            self.teardownNetworkComponentsLocked()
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
            self.failedTargetCooldownUntil.removeAll()
            self.lastInboundAuthFailureAt = .distantPast
            self.reconnectBackoffIndex = 0
            self.teardownNetworkComponentsLocked()
            // S0-A: NEVER start listening/browsing/connecting on wake when pairingCode is empty
            guard self.ensurePairingCodeValidLocked() else { return }
            self.activateNetworkComponentsLocked(initialConnectDelay: 0.5)
        }
    }

    /// F14 fix: Distinguish hot-updatable trust/revocation policy changes from transport/credential restarts!
    /// Routine policy updates NEVER tear down a healthy allowed peer connection or interrupt in-flight transfers!
    public func updateConfig(_ newConfig: LinkConfig) {
        queue.async { [weak self] in
            guard let self else { return }
            let oldConfig = self.config
            guard oldConfig != newConfig else { return }
            let needsFullRestart = oldConfig.requiresNetworkRestart(comparedTo: newConfig)
            self.config = newConfig

            guard self.isRunning && !self.isSleeping else { return }

            if needsFullRestart {
                self.generation &+= 1
                self.authFailedTargetKeys.removeAll()
                self.failedTargetCooldownUntil.removeAll()
                self.lastInboundAuthFailureAt = .distantPast
                self.reconnectBackoffIndex = 0
                self.teardownNetworkComponentsLocked()
                guard self.ensurePairingCodeValidLocked() else { return }
                self.activateNetworkComponentsLocked(initialConnectDelay: 0.2)
            } else {
                // Policy-only hot update: keep healthy allowed connections untouched; disconnect ONLY if now disallowed!
                if let active = self.activePeer,
                   let remoteID = active.session?.remoteIdentity.peerID,
                   !self.isPeerAllowedLocked(peerID: remoteID) {
                    self.dropConnectionLocked(active, reason: "设备授权已撤销")
                }
                for pending in Array(self.pendingByID.values) {
                    if let remoteID = pending.session?.remoteIdentity.peerID,
                       !self.isPeerAllowedLocked(peerID: remoteID) {
                        self.dropConnectionLocked(pending, reason: "设备授权已撤销")
                    }
                }
                // Clear failure cooldowns for newly re-allowed peers and attempt reconnect if currently idle
                if self.activePeer == nil && self.networkActive {
                    self.authFailedTargetKeys.removeAll()
                    self.failedTargetCooldownUntil.removeAll()
                    self.attemptOutboundConnectLocked()
                }
            }
        }
    }

    public func reconnectNow() {
        queue.async { [weak self] in
            guard let self, self.isRunning, !self.isSleeping else { return }
            // S0-A: manual reconnect MUST reject empty pairingCode
            guard self.ensurePairingCodeValidLocked() else { return }
            self.authFailedTargetKeys.removeAll()
            self.failedTargetCooldownUntil.removeAll()
            self.lastInboundAuthFailureAt = .distantPast
            self.reconnectBackoffIndex = 0
            if !self.networkActive {
                self.activateNetworkComponentsLocked(initialConnectDelay: 0.1)
                return
            }
            self.cancelAllPendingLocked()
            self.teardownActivePeerLocked()
            self.notifyState(.listening)
            self.attemptOutboundConnectLocked()
        }
    }

    /// S0-09: `expectedPeerID` is REQUIRED and non-empty so async/Finder clipboard payloads can NEVER mis-deliver
    public func sendClipboard(offer: ClipOfferPayload, source: TransferSource, expectedPeerID: String) {
        queue.async { [weak self] in
            guard let self,
                  self.hasValidPairingCode,
                  !expectedPeerID.isEmpty,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  let remotePeerID = peer.session?.remoteIdentity.peerID,
                  expectedPeerID == remotePeerID else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                return
            }
            if offer.isConcealed && !self.concealedSyncEnabled {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                return
            }
            let totalAfter = saturatingAdd(self.totalOutboundBytesIncludingDeferredLocked(on: peer), source.byteCount)
            guard source.byteCount <= MacLinkConstants.maxArchiveWireBytes,
                  totalAfter <= MacLinkConstants.maxOutboundTotalBytes else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                return
            }

            let transfer = OutboundStreamingTransfer(kind: .clipboard(offer), source: source, offerHLC: self.clock.tick())
            // F07: Cancel unconfirmed upgrade probes; if a probe already sent confirm and awaits server decision, hold cleanly!
            self.cancelUnconfirmedUpgradeProbesLocked()
            if self.hasUpgradeProbeAwaitingServerConfirmLocked() {
                self.deferredDuringUpgrade.append((transfer, expectedPeerID))
                return
            }
            self.enqueueOutboundTransferLocked(transfer, on: peer)
        }
    }

    public func sendClipboard(offer: ClipOfferPayload, data: Data, expectedPeerID: String) {
        sendClipboard(offer: offer, source: .inline(data), expectedPeerID: expectedPeerID)
    }

    /// S0-06 + S0-09 + S1-11 + F07: requires explicit non-empty `expectedPeerID`, enforces total active+queued+deferred budget
    public func sendFileDrop(
        offer: FileDropOfferPayload,
        source: TransferSource,
        expectedPeerID: String,
        onQueued: @escaping @Sendable (Bool) -> Void,
        onAllChunksSent: (@Sendable () -> Void)? = nil,
        onTransferTerminated: (@Sendable (Bool) -> Void)? = nil
    ) {
        queue.async { [weak self] in
            guard let self,
                  self.hasValidPairingCode,
                  !expectedPeerID.isEmpty,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  let remotePeerID = peer.session?.remoteIdentity.peerID,
                  expectedPeerID == remotePeerID else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onQueued(false)
                return
            }
            let totalAfter = saturatingAdd(self.totalOutboundBytesIncludingDeferredLocked(on: peer), source.byteCount)
            let queuedLargeCount = peer.largeOutboundQueue.count + self.deferredDuringUpgrade.filter { $0.transfer.isLargeStream }.count
            guard source.byteCount <= MacLinkConstants.maxArchiveWireBytes,
                  queuedLargeCount < MacLinkConstants.maxQueuedLargeTransfers,
                  totalAfter <= MacLinkConstants.maxOutboundTotalBytes else {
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
            self.cancelUnconfirmedUpgradeProbesLocked()
            if self.hasUpgradeProbeAwaitingServerConfirmLocked() {
                self.deferredDuringUpgrade.append((transfer, expectedPeerID))
                onQueued(true)
                return
            }
            peer.largeOutboundQueue.append(transfer)
            onQueued(true)
            self.pumpOutboundLocked(on: peer)
        }
    }

    private func totalOutboundBytesIncludingDeferredLocked(on peer: ActivePeerConnection) -> UInt64 {
        var total = peer.totalOutboundBytes()
        for item in deferredDuringUpgrade {
            total = saturatingAdd(total, item.transfer.source.byteCount)
        }
        return total
    }

    private func enqueueOutboundTransferLocked(_ transfer: OutboundStreamingTransfer, on peer: ActivePeerConnection) {
        if transfer.isLargeStream {
            guard peer.largeOutboundQueue.count < MacLinkConstants.maxQueuedLargeTransfers else {
                transfer.cleanup(completedNormally: false)
                return
            }
            peer.largeOutboundQueue.append(transfer)
        } else {
            while peer.smallOutboundQueue.count >= MacLinkConstants.maxQueuedSmallTransfers {
                peer.smallOutboundQueue.removeFirst().cleanup(completedNormally: false)
            }
            peer.smallOutboundQueue.append(transfer)
        }
        pumpOutboundLocked(on: peer)
    }

    private func drainDeferredTransfersLocked(onto peer: ActivePeerConnection?) {
        guard !deferredDuringUpgrade.isEmpty else { return }
        let items = deferredDuringUpgrade
        deferredDuringUpgrade.removeAll()
        guard let peer, peer.handshakeCompleted, let remoteID = peer.session?.remoteIdentity.peerID else {
            for item in items { item.transfer.cleanup(completedNormally: false) }
            return
        }
        for item in items {
            if item.expectedPeerID == remoteID {
                enqueueOutboundTransferLocked(item.transfer, on: peer)
            } else {
                item.transfer.cleanup(completedNormally: false)
            }
        }
    }

    /// S0-09 + F16: `targetPeerID` is REQUIRED and non-empty; payload length is bounded to `maxAckPayloadBytes`
    public func sendFileDropAck(_ ack: FileDropAckPayload, targetPeerID: String) {
        queue.async { [weak self] in
            guard let self,
                  !targetPeerID.isEmpty,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  peer.session?.remoteIdentity.peerID == targetPeerID else { return }
            self.sendFileDropAckLocked(ack, on: peer)
        }
    }

    private func sendFileDropAckLocked(_ ack: FileDropAckPayload, on peerConn: ActivePeerConnection) {
        guard !peerConn.isClosed, peerConn.session != nil else { return }
        // F16: Bound ACK message fields & encoded size so control queue can never be overwhelmed by an oversized ACK
        let boundedError = ack.errorMessage.map { String($0.prefix(512)) }
        let boundedPath = ack.savedPath.map { String($0.prefix(2048)) }
        let safeAck = FileDropAckPayload(
            transferID: ack.transferID,
            succeeded: ack.succeeded,
            savedPath: boundedPath,
            errorMessage: boundedError
        )
        guard let payload = try? JSONEncoder().encode(safeAck),
              payload.count <= MacLinkConstants.maxAckPayloadBytes else { return }
        enqueueControlFrameLocked(type: .fileDropAck, payload: payload, on: peerConn)
    }

    public func sendPeerStatus(_ status: PeerStatusPayload) {
        queue.async { [weak self] in
            guard let self, let peer = self.activePeer, peer.handshakeCompleted,
                  let payload = try? JSONEncoder().encode(status) else { return }
            self.enqueueControlFrameLocked(type: .peerStatus, payload: payload, on: peer)
        }
    }

    // MARK: - Lifecycle (must run on `queue`)

    private func startLocked(isColdStart: Bool) {
        guard !isRunning else { return }
        isRunning = true
        isSleeping = false
        authFailedTargetKeys.removeAll()
        failedTargetCooldownUntil.removeAll()
        lastInboundAuthFailureAt = .distantPast
        generation &+= 1
        reconnectBackoffIndex = 0
        if isColdStart {
            cleanupOrphanedTempFiles(isColdStart: true)
        }

        // S0-A: strictly block ALL network activation if pairingCode is empty/whitespace
        guard ensurePairingCodeValidLocked() else { return }
        activateNetworkComponentsLocked(initialConnectDelay: 0.4)
    }

    private func ensurePairingCodeValidLocked() -> Bool {
        guard hasValidPairingCode else {
            teardownNetworkComponentsLocked()
            notifyState(.error("缺少有效配对码（或钥匙串未解锁），网络同步已锁定"))
            return false
        }
        return true
    }

    private func activateNetworkComponentsLocked(initialConnectDelay: TimeInterval) {
        guard isRunning, !isSleeping, hasValidPairingCode else { return }
        networkActive = true
        startPathMonitorLocked()
        startListenerLocked()
        startBrowserLocked()
        startTimersLocked()
        scheduleReconnectAttemptLocked(delay: initialConnectDelay)
    }

    private func teardownNetworkComponentsLocked() {
        networkActive = false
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
        drainDeferredTransfersLocked(onto: nil)
        cancelAllPendingLocked()
        teardownActivePeerLocked()
    }

    private func stopLocked() {
        isRunning = false
        isSleeping = false
        generation &+= 1
        teardownNetworkComponentsLocked()
        discoveredPeers.removeAll()
        delegate?.linkManager(self, didUpdateDiscoveredPeers: [])
        notifyState(.idle)
    }

    private func isPeerAllowedLocked(peerID: String) -> Bool {
        guard !peerID.isEmpty, peerID != localIdentity.peerID else { return false }
        if config.revokedPeerIDs.contains(peerID) {
            return false
        }
        if config.requireTrustedPeersOnly && !config.trustedPeerIDs.contains(peerID) {
            return false
        }
        return true
    }

    private func startPathMonitorLocked() {
        guard hasValidPairingCode else { return }
        pathMonitor?.cancel()
        let currentGen = generation
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
            var map: [String: NWInterface] = [:]
            for iface in path.availableInterfaces {
                map[iface.name] = iface
            }
            let prevHasPinned = self.config.pinnedInterfaceName.flatMap { name in
                NetworkInterfaceInspector.activeInterfaces(includeIPv6: true).first { $0.name == name }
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
            let liveIfaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true, includeLinkLocalIPv6: false)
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
        guard hasValidPairingCode else { return }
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
            if activePeer == nil, let explicitPin, !shouldPreserveAuthFailedBannerLocked() {
                notifyState(.connecting("等待锁定网卡 \(explicitPin) 就绪…"))
            }
            return
        }

        do {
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
                guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
                switch state {
                case .ready:
                    if self.activePeer == nil && !self.shouldPreserveAuthFailedBannerLocked() {
                        self.notifyState(.listening)
                    }
                case .failed(let err):
                    self.notifyState(.error("监听断开，正在自动恢复: \(err.localizedDescription)"))
                    self.queue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                        guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
                        self.startListenerLocked()
                    }
                default:
                    break
                }
            }

            newListener.newConnectionHandler = { [weak self] nwConn in
                guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.hasValidPairingCode, self.generation == currentGen else {
                    nwConn.cancel()
                    return
                }
                self.handleIncomingConnectionLocked(nwConn)
            }

            newListener.start(queue: queue)
            self.listener = newListener
        } catch {
            notifyState(.error("监听创建失败，3 秒后重试: \(error.localizedDescription)"))
            queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
                self.startListenerLocked()
            }
        }
    }

    private func startBrowserLocked() {
        guard hasValidPairingCode else { return }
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
            guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
            if case .failed = state {
                self.queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                    guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
                    self.startBrowserLocked()
                }
            }
        }
        newBrowser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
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
        guard hasValidPairingCode else { return }
        pingTimer?.cancel()
        let currentGen = generation
        let ping = DispatchSource.makeTimerSource(queue: queue)
        ping.schedule(deadline: .now() + 4.0, repeating: 5.0)
        ping.setEventHandler { [weak self] in
            guard let self, self.networkActive, self.generation == currentGen else { return }
            self.sendPingAndSweepStaleTransfersLocked()
        }
        ping.resume()
        self.pingTimer = ping

        reconnectTimer?.cancel()
        let reconnect = DispatchSource.makeTimerSource(queue: queue)
        reconnect.schedule(deadline: .now() + 3.0, repeating: 4.0)
        reconnect.setEventHandler { [weak self] in
            guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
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
            guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
            if self.activePeer == nil {
                self.attemptOutboundConnectLocked()
            }
        }
    }

    /// F07 fix: Deterministic single-initiator rule (`localIdentity.peerID < activePeerID`) eliminates simultaneous dual-upgrade deadlocks/double-drops!
    private func evaluateMakeBeforeBreakUpgradeLocked() {
        guard hasValidPairingCode else { return }
        let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard pinned.isEmpty else { return }
        guard let active = activePeer, active.handshakeCompleted, active.linkTier > .thunderbolt,
              let activePeerID = active.session?.remoteIdentity.peerID else { return }
        // Deterministic single-side upgrade initiation: ONLY the lexicographically smaller peerID initiates make-before-break probes!
        guard localIdentity.peerID < activePeerID else { return }
        guard !active.hasActiveTransfers, deferredDuringUpgrade.isEmpty else { return }
        guard !pendingByID.values.contains(where: { $0.isUpgradeProbe }) else { return }

        let interfaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)
        guard let best = interfaces.first, best.tier < active.linkTier else { return }

        let manualHost = config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualHost.isEmpty, let port = NWEndpoint.Port(rawValue: config.manualPeerPort) {
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(manualHost), port: port)
            _ = dialOutboundLocked(
                endpoint: endpoint,
                label: "\(manualHost):\(config.manualPeerPort)",
                targetKey: "upgrade-manual:\(manualHost):\(config.manualPeerPort):\(best.name)",
                requiredInterfaceName: best.name,
                isUpgradeProbe: true,
                upgradeExpectedPeerID: activePeerID,
                upgradeReplacedConnectionID: active.id
            )
        } else if let matchingPeer = discoveredPeers[activePeerID] {
            _ = dialOutboundLocked(
                endpoint: matchingPeer.endpoint,
                label: matchingPeer.name,
                targetKey: "upgrade-bonjour:\(activePeerID):\(best.name)",
                requiredInterfaceName: best.name,
                isUpgradeProbe: true,
                upgradeExpectedPeerID: activePeerID,
                upgradeReplacedConnectionID: active.id
            )
        }
    }

    private func cancelUnconfirmedUpgradeProbesLocked() {
        let probes = pendingByID.values.filter { $0.isUpgradeProbe && !$0.awaitingUpgradeConfirmFromServer }
        for probe in probes {
            pendingByID.removeValue(forKey: probe.id)
            pendingTargetKeys.remove(probe.targetKey)
            probe.cleanupAllTransfers()
            probe.connection.stateUpdateHandler = nil
            probe.connection.viabilityUpdateHandler = nil
            probe.connection.cancel()
        }
    }

    private func hasUpgradeProbeAwaitingServerConfirmLocked() -> Bool {
        pendingByID.values.contains { $0.isUpgradeProbe && $0.awaitingUpgradeConfirmFromServer }
    }

    // MARK: - Connection Establishment & Arbitration

    private func pruneExpiredCooldownsLocked(now: Date = Date()) {
        failedTargetCooldownUntil = failedTargetCooldownUntil.filter { $0.value > now }
    }

    private func hasDialableHealthyCandidateLocked() -> Bool {
        let now = Date()
        pruneExpiredCooldownsLocked(now: now)
        for (remotePeerID, _) in discoveredPeers {
            if remotePeerID == localIdentity.peerID { continue }
            if !remotePeerID.contains("bonjour") && !isPeerAllowedLocked(peerID: remotePeerID) { continue }
            guard localIdentity.peerID < remotePeerID || remotePeerID.contains("bonjour") else { continue }
            let targetKey = "bonjour:\(remotePeerID)"
            if authFailedTargetKeys.contains(targetKey) || pendingTargetKeys.contains(targetKey) { continue }
            if let until = failedTargetCooldownUntil[targetKey], until > now { continue }
            return true
        }
        return false
    }

    private func attemptOutboundConnectLocked() {
        guard isRunning, networkActive, !isSleeping, hasValidPairingCode, activePeer == nil else { return }

        let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let explicitPin = (pinned?.isEmpty == false) ? pinned : nil
        if let explicitPin {
            let isUp = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true).contains { $0.name == explicitPin }
            if !isUp {
                if !shouldPreserveAuthFailedBannerLocked() {
                    notifyState(.connecting("等待锁定网卡 \(explicitPin) 就绪…"))
                }
                return
            }
        }

        let manualHost = config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualHost.isEmpty, let port = NWEndpoint.Port(rawValue: config.manualPeerPort) {
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(manualHost), port: port)
            _ = dialOutboundLocked(
                endpoint: endpoint,
                label: "\(manualHost):\(config.manualPeerPort)",
                targetKey: "manual:\(manualHost):\(config.manualPeerPort)",
                requiredInterfaceName: explicitPin,
                isUpgradeProbe: false,
                upgradeExpectedPeerID: nil,
                upgradeReplacedConnectionID: nil
            )
            return
        }

        let now = Date()
        pruneExpiredCooldownsLocked(now: now)

        // F13 fix: try all non-cooled, non-authFailed candidates FIRST so a peer that closes TCP (EOF) NEVER starves healthy peers!
        var cooledFallback: [(remotePeerID: String, info: (name: String, endpoint: NWEndpoint), targetKey: String, until: Date)] = []
        for (remotePeerID, info) in discoveredPeers.sorted(by: { $0.key < $1.key }) {
            if remotePeerID == localIdentity.peerID { continue }
            if !remotePeerID.contains("bonjour") && !isPeerAllowedLocked(peerID: remotePeerID) { continue }
            guard localIdentity.peerID < remotePeerID || remotePeerID.contains("bonjour") else { continue }
            let targetKey = "bonjour:\(remotePeerID)"
            if authFailedTargetKeys.contains(targetKey) || pendingTargetKeys.contains(targetKey) {
                continue
            }
            if let until = failedTargetCooldownUntil[targetKey], until > now {
                cooledFallback.append((remotePeerID, info, targetKey, until))
                continue
            }
            if dialOutboundLocked(
                endpoint: info.endpoint,
                label: info.name,
                targetKey: targetKey,
                requiredInterfaceName: explicitPin,
                isUpgradeProbe: false,
                upgradeExpectedPeerID: nil,
                upgradeReplacedConnectionID: nil
            ) {
                return
            }
        }

        // If every candidate is currently in cooldown, schedule retry when the earliest cooldown expires
        if let earliest = cooledFallback.min(by: { $0.until < $1.until }) {
            let wait = max(0.5, earliest.until.timeIntervalSince(now))
            scheduleReconnectAttemptLocked(delay: min(wait, 15.0))
        }
    }

    @discardableResult
    private func dialOutboundLocked(
        endpoint: NWEndpoint,
        label: String,
        targetKey: String,
        requiredInterfaceName: String?,
        isUpgradeProbe: Bool,
        upgradeExpectedPeerID: String?,
        upgradeReplacedConnectionID: UUID?
    ) -> Bool {
        guard hasValidPairingCode else { return false }
        guard !pendingTargetKeys.contains(targetKey), !authFailedTargetKeys.contains(targetKey) else { return false }
        guard let params = makeParametersLocked(requiredInterfaceName: requiredInterfaceName) else { return false }
        pendingTargetKeys.insert(targetKey)

        let nwConn = NWConnection(to: endpoint, using: params)
        let peerConn = ActivePeerConnection(
            connection: nwConn,
            role: .client,
            generation: generation,
            targetKey: targetKey,
            isUpgradeProbe: isUpgradeProbe,
            upgradeExpectedPeerID: upgradeExpectedPeerID,
            upgradeReplacedConnectionID: upgradeReplacedConnectionID,
            requestedInterfaceName: requiredInterfaceName
        )
        pendingByID[peerConn.id] = peerConn
        // F17 fix: do NOT overwrite an active authFailed banner with `.connecting`!
        if !isUpgradeProbe && !shouldPreserveAuthFailedBannerLocked() {
            notifyState(.connecting(label))
        }

        setupConnectionHandlersLocked(peerConn)
        startHandshakeDeadlineLocked(for: peerConn, timeoutSeconds: 6.0)
        nwConn.start(queue: queue)
        return true
    }

    private func handleIncomingConnectionLocked(_ nwConn: NWConnection) {
        guard hasValidPairingCode else {
            nwConn.cancel()
            return
        }
        let pinned = config.pinnedInterfaceName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let explicitPin = (pinned?.isEmpty == false) ? pinned : nil
        let key = "inbound:\(UUID().uuidString)"
        let peerConn = ActivePeerConnection(
            connection: nwConn,
            role: .server,
            generation: generation,
            targetKey: key,
            requestedInterfaceName: explicitPin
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
            guard let self, let peerConn, (!peerConn.handshakeCompleted || peerConn.awaitingUpgradeConfirmFromServer) else { return }
            self.dropConnectionLocked(peerConn, reason: "连接或握手超时")
        }
        timer.resume()
        peerConn.handshakeDeadlineTimer = timer
    }

    private func setupConnectionHandlersLocked(_ peerConn: ActivePeerConnection) {
        let connGen = peerConn.generation
        peerConn.connection.stateUpdateHandler = { [weak self, weak peerConn] state in
            guard let self, let peerConn, self.generation == connGen, !peerConn.isClosed else { return }
            switch state {
            case .ready:
                self.updateInterfaceMetadataLocked(for: peerConn)
                if peerConn.role == .client {
                    self.sendClientHandshakeInitLocked(peerConn)
                }
                self.receiveLoopLocked(peerConn)
            case .waiting(let err):
                // F17 fix: preserve authFailed banner during transient waiting states
                if !peerConn.isUpgradeProbe && self.activePeer == nil && !self.authFailedTargetKeys.contains(peerConn.targetKey) && !self.shouldPreserveAuthFailedBannerLocked() {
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
            guard let self, let peerConn, self.generation == connGen, !peerConn.isClosed else { return }
            if !isViable && peerConn.handshakeCompleted {
                self.dropConnectionLocked(peerConn, reason: "网络路径失效")
            }
        }
    }

    private func updateInterfaceMetadataLocked(for peerConn: ActivePeerConnection) {
        let inspected = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true, includeLinkLocalIPv6: true)

        if let path = peerConn.connection.currentPath,
           case .hostPort(let localHost, _) = path.localEndpoint {
            let rawHost = "\(localHost)".split(separator: "%").first.map(String.init) ?? ""
            if let matched = inspected.first(where: { $0.address == rawHost }) {
                peerConn.interfaceName = matched.name
                peerConn.linkTier = matched.tier
                if activePeer?.id == peerConn.id { syncActiveSummaryLocked() }
                return
            }
        }
        if let reqIface = peerConn.requestedInterfaceName, !reqIface.isEmpty {
            let matched = inspected.first { $0.name == reqIface }
            peerConn.interfaceName = reqIface
            peerConn.linkTier = matched?.tier ?? .other
            if activePeer?.id == peerConn.id { syncActiveSummaryLocked() }
            return
        }
        if let path = peerConn.connection.currentPath {
            if path.usesInterfaceType(.wifi) {
                peerConn.interfaceName = "wifi"
                peerConn.linkTier = .wifi
            } else if path.usesInterfaceType(.wiredEthernet) {
                peerConn.interfaceName = "ethernet"
                peerConn.linkTier = .wiredEthernet
            } else {
                peerConn.interfaceName = "auto"
                peerConn.linkTier = .other
            }
        } else {
            peerConn.interfaceName = "auto"
            peerConn.linkTier = .other
        }
        if activePeer?.id == peerConn.id { syncActiveSummaryLocked() }
    }

    private func sendClientHandshakeInitLocked(_ peerConn: ActivePeerConnection) {
        guard hasValidPairingCode else {
            dropConnectionLocked(peerConn, reason: "缺少有效配对码")
            return
        }
        do {
            let (initMsg, privKey) = try PairingCrypto.makeClientInit(
                identity: localIdentity,
                pairingCode: config.pairingCode,
                signingKey: deviceSigningKey
            )
            peerConn.clientPrivateKey = privKey
            peerConn.clientNonce = initMsg.clientNonce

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
            guard let self, let peerConn, self.generation == connGen, !peerConn.isClosed else { return }
            if let data = content, !data.isEmpty {
                peerConn.lastInboundActivity = Date()
                self.processIncomingBytesLocked(data, on: peerConn)
                if peerConn.isClosed { return }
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
                guard !peerConn.isClosed else { break }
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
                if peerConn.targetKey.hasPrefix("inbound:") {
                    lastInboundAuthFailureAt = Date()
                } else {
                    authFailedTargetKeys.insert(peerConn.targetKey)
                }
                if activePeer == nil {
                    notifyState(.authFailed("配对校验失败或设备未授权，请核对配对码与信任列表"))
                }
            }
            dropConnectionLocked(peerConn, reason: err.localizedDescription)
        } catch {
            dropConnectionLocked(peerConn, reason: error.localizedDescription)
        }
    }

    private func handleCleartextHandshakeBodyLocked(_ body: Data, on peerConn: ActivePeerConnection) throws {
        guard hasValidPairingCode else {
            throw MacLinkError.authenticationFailed
        }
        let frame = try FrameCodec.decodeEnvelope(body)
        switch (peerConn.role, frame.type) {
        case (.server, .handshakeInit):
            let initMsg = try JSONDecoder().decode(HandshakeInitMessage.self, from: frame.payload)
            guard initMsg.identity.protocolVersion == MacLinkConstants.protocolVersion else {
                throw MacLinkError.unsupportedProtocolVersion(initMsg.identity.protocolVersion)
            }
            guard isPeerAllowedLocked(peerID: initMsg.identity.peerID) else {
                throw MacLinkError.authenticationFailed
            }
            let (acceptMsg, session) = try PairingCrypto.acceptClientInit(
                initMsg,
                serverIdentity: localIdentity,
                pairingCode: config.pairingCode,
                serverSigningKey: deviceSigningKey,
                requireCryptographicIdentity: config.requireCryptographicPeerIdentity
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
            guard isPeerAllowedLocked(peerID: acceptMsg.identity.peerID) else {
                throw MacLinkError.authenticationFailed
            }
            if peerConn.isUpgradeProbe,
               let expected = peerConn.upgradeExpectedPeerID,
               acceptMsg.identity.peerID != expected {
                throw MacLinkError.authenticationFailed
            }

            let session = try PairingCrypto.finalizeClient(
                acceptMsg: acceptMsg,
                clientPrivateKey: privKey,
                clientNonce: clientNonce,
                pairingCode: config.pairingCode,
                requireCryptographicIdentity: config.requireCryptographicPeerIdentity
            )
            peerConn.clientPrivateKey = nil
            peerConn.session = session

            let confirm = HandshakeConfirmPayload(
                peerID: localIdentity.peerID,
                isUpgradeProbe: peerConn.isUpgradeProbe ? true : nil
            )
            let confirmBytes = try JSONEncoder().encode(confirm)
            let encFrame = WireFrame(type: .handshakeConfirm, hlc: clock.tick(), payload: confirmBytes)
            let encBody = try session.encrypt(encFrame)
            let wire = try FrameCodec.encodeWirePacket(body: encBody)
            sendRawLocked(wire, on: peerConn, completion: nil)

            peerConn.handshakeCompleted = true
            if peerConn.isUpgradeProbe {
                // F07 + F08: Keep old activePeer intact until server proves promotion (via reverse handshakeConfirm OR v0.1.3 ping/frame!)
                peerConn.awaitingUpgradeConfirmFromServer = true
            } else {
                peerConn.handshakeDeadlineTimer?.cancel()
                peerConn.handshakeDeadlineTimer = nil
                promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: nil)
            }

        default:
            throw MacLinkError.invalidPayload("Unexpected handshake frame type \(frame.type)")
        }
    }

    @discardableResult
    private func promoteToActivePeerLocked(
        _ peerConn: ActivePeerConnection,
        confirmedUpgradeExistingID: UUID?
    ) -> Bool {
        pendingByID.removeValue(forKey: peerConn.id)
        pendingTargetKeys.remove(peerConn.targetKey)
        updateInterfaceMetadataLocked(for: peerConn)

        guard let newRemote = peerConn.session?.remoteIdentity.peerID,
              isPeerAllowedLocked(peerID: newRemote) else {
            peerConn.cleanupAllTransfers()
            peerConn.connection.stateUpdateHandler = nil
            peerConn.connection.viabilityUpdateHandler = nil
            peerConn.connection.cancel()
            return false
        }

        if let existing = activePeer, existing.id != peerConn.id {
            let existingRemote = existing.session?.remoteIdentity.peerID

            if let expectedExistingID = confirmedUpgradeExistingID {
                // F07 fix: server-authoritative upgrade ONLY swaps the exact original connection for the SAME peerID!
                // Never tears down a different/newer connection if `activePeer` already changed while probe was in flight!
                guard existing.id == expectedExistingID,
                      existingRemote == newRemote else {
                    peerConn.cleanupAllTransfers()
                    peerConn.connection.stateUpdateHandler = nil
                    peerConn.connection.viabilityUpdateHandler = nil
                    peerConn.connection.cancel()
                    return false
                }
                existing.cleanupAllTransfers()
                existing.connection.stateUpdateHandler = nil
                existing.connection.viabilityUpdateHandler = nil
                existing.connection.cancel()
            } else {
                // S1-05: NEVER tear down an active transfer on existing connection (for EITHER same peer OR different peer)
                if existing.hasActiveTransfers {
                    peerConn.cleanupAllTransfers()
                    peerConn.connection.stateUpdateHandler = nil
                    peerConn.connection.viabilityUpdateHandler = nil
                    peerConn.connection.cancel()
                    return false
                }
                if existingRemote == newRemote {
                    if peerConn.linkTier < existing.linkTier {
                        existing.cleanupAllTransfers()
                        existing.connection.stateUpdateHandler = nil
                        existing.connection.viabilityUpdateHandler = nil
                        existing.connection.cancel()
                    } else if peerConn.linkTier > existing.linkTier {
                        peerConn.cleanupAllTransfers()
                        peerConn.connection.stateUpdateHandler = nil
                        peerConn.connection.viabilityUpdateHandler = nil
                        peerConn.connection.cancel()
                        return false
                    } else {
                        let keepNew = (localIdentity.peerID < newRemote) ? (peerConn.role == .client) : (peerConn.role == .server)
                        if keepNew {
                            existing.cleanupAllTransfers()
                            existing.connection.stateUpdateHandler = nil
                            existing.connection.viabilityUpdateHandler = nil
                            existing.connection.cancel()
                        } else {
                            peerConn.cleanupAllTransfers()
                            peerConn.connection.stateUpdateHandler = nil
                            peerConn.connection.viabilityUpdateHandler = nil
                            peerConn.connection.cancel()
                            return false
                        }
                    }
                } else {
                    existing.cleanupAllTransfers()
                    existing.connection.stateUpdateHandler = nil
                    existing.connection.viabilityUpdateHandler = nil
                    existing.connection.cancel()
                }
            }
        }

        authFailedTargetKeys.remove(peerConn.targetKey)
        failedTargetCooldownUntil.removeValue(forKey: peerConn.targetKey)
        lastInboundAuthFailureAt = .distantPast
        activePeer = peerConn
        reconnectBackoffIndex = 0
        syncActiveSummaryLocked()
        notifyActiveStateLocked(peerConn)
        // Drain any transfers held while waiting for upgrade confirmation onto the newly promoted link!
        drainDeferredTransfersLocked(onto: peerConn)
        sendPingAndSweepStaleTransfersLocked()
        return true
    }

    // MARK: - Encrypted Frame Dispatch

    private func handleEncryptedFrameLocked(_ frame: WireFrame, on peerConn: ActivePeerConnection) throws {
        // S1-12: strictly block ANY business frame before handshakeConfirm completes
        if !peerConn.handshakeCompleted {
            guard peerConn.role == .server, frame.type == .handshakeConfirm else {
                throw MacLinkError.authenticationFailed
            }
            let confirm = try JSONDecoder().decode(HandshakeConfirmPayload.self, from: frame.payload)
            guard let session = peerConn.session,
                  confirm.protocolVersion == MacLinkConstants.protocolVersion,
                  confirm.peerID == session.remoteIdentity.peerID,
                  isPeerAllowedLocked(peerID: confirm.peerID) else {
                throw MacLinkError.authenticationFailed
            }
            peerConn.handshakeCompleted = true
            peerConn.handshakeDeadlineTimer?.cancel()
            peerConn.handshakeDeadlineTimer = nil

            if confirm.isUpgradeProbe == true {
                let existing = activePeer
                let canAcceptUpgrade: Bool
                let expectedExistingID: UUID?
                if let existing, existing.id != peerConn.id {
                    updateInterfaceMetadataLocked(for: peerConn)
                    // F07: Only accept upgrade if existing is same peer, completely idle, and new link is strictly better!
                    canAcceptUpgrade = (!existing.hasActiveTransfers)
                        && (existing.session?.remoteIdentity.peerID == confirm.peerID)
                        && (peerConn.linkTier < existing.linkTier)
                    expectedExistingID = existing.id
                } else {
                    canAcceptUpgrade = true
                    expectedExistingID = nil
                }
                guard canAcceptUpgrade else {
                    peerConn.cleanupAllTransfers()
                    peerConn.connection.stateUpdateHandler = nil
                    peerConn.connection.viabilityUpdateHandler = nil
                    peerConn.connection.cancel()
                    pendingByID.removeValue(forKey: peerConn.id)
                    pendingTargetKeys.remove(peerConn.targetKey)
                    return
                }
                let ackConfirm = HandshakeConfirmPayload(peerID: localIdentity.peerID, isUpgradeProbe: true)
                let ackBytes = try JSONEncoder().encode(ackConfirm)
                let ackFrame = WireFrame(type: .handshakeConfirm, hlc: clock.tick(), payload: ackBytes)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(ackFrame))
                sendRawLocked(wire, on: peerConn, completion: nil)
                _ = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: expectedExistingID)
                return
            }

            _ = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: nil)
            return
        }

        // F07 + F08 fix: Client awaiting server upgrade confirmation accepts EITHER:
        // (a) v0.1.4+ reverse `handshakeConfirm`, OR
        // (b) v0.1.3-compatible encrypted frame (such as `.ping`) proving the peer promoted this link!
        if peerConn.role == .client && peerConn.awaitingUpgradeConfirmFromServer {
            if frame.type == .handshakeConfirm {
                let confirm = try JSONDecoder().decode(HandshakeConfirmPayload.self, from: frame.payload)
                guard confirm.protocolVersion == MacLinkConstants.protocolVersion,
                      confirm.peerID == peerConn.session?.remoteIdentity.peerID,
                      isPeerAllowedLocked(peerID: confirm.peerID) else {
                    throw MacLinkError.authenticationFailed
                }
                peerConn.awaitingUpgradeConfirmFromServer = false
                peerConn.handshakeDeadlineTimer?.cancel()
                peerConn.handshakeDeadlineTimer = nil
                _ = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: peerConn.upgradeReplacedConnectionID)
                return
            } else if frame.type != .handshakeInit && frame.type != .handshakeAccept {
                // v0.1.3 server interoperability: receiving a valid encrypted business/ping frame means server promoted `peerConn`!
                guard let remoteID = peerConn.session?.remoteIdentity.peerID,
                      isPeerAllowedLocked(peerID: remoteID) else {
                    throw MacLinkError.authenticationFailed
                }
                peerConn.awaitingUpgradeConfirmFromServer = false
                peerConn.handshakeDeadlineTimer?.cancel()
                peerConn.handshakeDeadlineTimer = nil
                let promoted = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: peerConn.upgradeReplacedConnectionID)
                guard promoted else { return }
                // Fall through to handle this frame (e.g. reply to `.ping`) on the newly promoted active link!
            } else {
                throw MacLinkError.invalidPayload("Unexpected frame \(frame.type) while awaiting upgrade confirm")
            }
        }

        // S1-05: strictly ignore business frames arriving on any non-active connection
        guard activePeer?.id == peerConn.id else {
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
            guard let offer = try? JSONDecoder().decode(ClipOfferPayload.self, from: frame.payload),
                  let authedPeerID = peerConn.session?.remoteIdentity.peerID else { return }
            guard offer.originPeerID == authedPeerID else { return }
            if offer.isConcealed && (offer.kind == .files || !concealedSyncEnabled) {
                sendCancelControlLocked(transferID: offer.transferID, reason: "concealed_rejected", on: peerConn)
                return
            }
            guard peerConn.incomingTransfers[offer.transferID] == nil else { return }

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
            // S1-03 + F06: enforce end-to-end inbound memory budget (active rx + unconsumed delivered leases) & fail-closed disk budget!
            if diskBacked {
                guard let readyBytes = readyDirectoryBytes() else {
                    sendCancelControlLocked(transferID: offer.transferID, reason: "disk_budget_unreadable", on: peerConn)
                    return
                }
                let usedDisk = saturatingAdd(peerConn.totalInboundDiskBytes(), readyBytes)
                guard saturatingAdd(usedDisk, offer.totalBytes) <= MacLinkConstants.maxInboundDiskBytes else {
                    sendCancelControlLocked(transferID: offer.transferID, reason: "disk_budget_exceeded", on: peerConn)
                    return
                }
            } else {
                let usedMem = saturatingAdd(peerConn.totalInboundMemoryBytes(), activeDeliveredInboundMemoryBytes)
                guard saturatingAdd(usedMem, offer.totalBytes) <= MacLinkConstants.maxInboundMemoryBytes else {
                    sendCancelControlLocked(transferID: offer.transferID, reason: "memory_budget_exceeded", on: peerConn)
                    return
                }
            }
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
            guard let offer = try? JSONDecoder().decode(FileDropOfferPayload.self, from: frame.payload),
                  let authedPeerID = peerConn.session?.remoteIdentity.peerID else { return }
            guard offer.originPeerID == authedPeerID else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "发送方身份校验不一致"), on: peerConn)
                return
            }
            guard peerConn.incomingTransfers[offer.transferID] == nil else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "重复的传输 ID"), on: peerConn)
                return
            }
            guard let readyBytes = readyDirectoryBytes() else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "无法核验接收缓存目录磁盘预算"), on: peerConn)
                return
            }
            let usedDisk = saturatingAdd(peerConn.totalInboundDiskBytes(), readyBytes)
            guard offer.totalBytes <= MacLinkConstants.maxArchiveWireBytes,
                  peerConn.incomingTransfers.count < 6,
                  saturatingAdd(usedDisk, offer.totalBytes) <= MacLinkConstants.maxInboundDiskBytes else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "文件超过体积限制或接收磁盘预算已满"), on: peerConn)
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
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: error.localizedDescription), on: peerConn)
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
                    sendFileDropAckLocked(FileDropAckPayload(transferID: dropOffer.transferID, succeeded: false, errorMessage: error.localizedDescription), on: peerConn)
                }
            }

        case .clipCommit:
            guard let commit = try? JSONDecoder().decode(ClipCommitPayload.self, from: frame.payload) else { return }
            finalizeIncomingTransferLocked(transferID: commit.transferID, commitSHA: commit.sha256, on: peerConn)

        case .windowCredit:
            break

        case .transferCancel:
            // F04 fix: cancel BOTH matching inbound AND matching outbound (active slots + queues + deferred)!
            if let cancel = try? JSONDecoder().decode(TransferCancelPayload.self, from: frame.payload) {
                handleRemoteTransferCancelLocked(transferID: cancel.transferID, on: peerConn)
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

    private func handleRemoteTransferCancelLocked(transferID: UUID, on peerConn: ActivePeerConnection) {
        peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()

        for item in deferredDuringUpgrade where item.transfer.transferID == transferID {
            item.transfer.cleanup(completedNormally: false)
        }
        deferredDuringUpgrade.removeAll { $0.transfer.transferID == transferID }

        for item in peerConn.smallOutboundQueue where item.transferID == transferID {
            item.cleanup(completedNormally: false)
        }
        peerConn.smallOutboundQueue.removeAll { $0.transferID == transferID }

        for item in peerConn.largeOutboundQueue where item.transferID == transferID {
            item.cleanup(completedNormally: false)
        }
        peerConn.largeOutboundQueue.removeAll { $0.transferID == transferID }

        var clearedActive = false
        if let activeSmall = peerConn.activeSmallOutbound, activeSmall.transferID == transferID {
            peerConn.activeSmallOutbound = nil
            activeSmall.cleanup(completedNormally: false)
            clearedActive = true
        }
        if let activeLarge = peerConn.activeLargeOutbound, activeLarge.transferID == transferID {
            peerConn.activeLargeOutbound = nil
            activeLarge.cleanup(completedNormally: false)
            clearedActive = true
        }
        if clearedActive {
            pumpOutboundLocked(on: peerConn)
        }
    }

    private func finalizeIncomingTransferLocked(transferID: UUID, commitSHA: String?, on peerConn: ActivePeerConnection) {
        guard let rx = peerConn.incomingTransfers[transferID] else { return }
        guard let authedPeerID = peerConn.session?.remoteIdentity.peerID else {
            peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
            return
        }
        if rx.isConcealed && !concealedSyncEnabled {
            peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
            return
        }
        do {
            let source = try rx.finalize(commitSHA256: commitSHA, readyDirectory: rxReadyDir)
            // F06 fix: acquire memory lease BEFORE removing from `incomingTransfers` so budget NEVER drops to zero during handoff!
            let lease: PayloadMemoryLease?
            if case .inline(let data) = source {
                lease = acquireInboundMemoryLease(bytes: UInt64(data.count))
            } else {
                lease = nil
            }
            peerConn.incomingTransfers.removeValue(forKey: transferID)

            switch rx.kind {
            case .clipboard(let offer, let hlc):
                delegate?.linkManager(
                    self,
                    didReceiveClipboard: ReceivedClipboardTransfer(
                        offer: offer,
                        hlc: hlc,
                        payload: source,
                        authenticatedPeerID: authedPeerID,
                        memoryLease: lease
                    )
                )
            case .fileDrop(let offer):
                lease?.release()
                if case .file(let url, _, _) = source {
                    delegate?.linkManager(
                        self,
                        didReceiveFileDrop: ReceivedFileDrop(
                            offer: offer,
                            archiveURL: url,
                            authenticatedPeerID: authedPeerID
                        )
                    )
                }
            }
        } catch {
            peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
            if case .fileDrop(let dropOffer) = rx.kind {
                sendFileDropAckLocked(FileDropAckPayload(transferID: dropOffer.transferID, succeeded: false, errorMessage: error.localizedDescription), on: peerConn)
            }
        }
    }

    // MARK: - Priority Control + Weighted Fair Interleaved Small/Large Streams

    private func enqueueCancelControlWithoutPumpLocked(transferID: UUID, reason: String, on peerConn: ActivePeerConnection) {
        let cancel = TransferCancelPayload(transferID: transferID, reason: reason)
        if let bytes = try? JSONEncoder().encode(cancel) {
            appendControlFrameLocked(type: .transferCancel, payload: bytes, on: peerConn)
        }
    }

    private func sendCancelControlLocked(transferID: UUID, reason: String, on peerConn: ActivePeerConnection) {
        enqueueCancelControlWithoutPumpLocked(transferID: transferID, reason: reason, on: peerConn)
        pumpOutboundLocked(on: peerConn)
    }

    private func appendControlFrameLocked(
        type: FrameType,
        payload: Data,
        on peerConn: ActivePeerConnection
    ) {
        guard !peerConn.isClosed, peerConn.session != nil else { return }
        guard payload.count <= MacLinkConstants.maxControlQueueBytes else { return }

        // F16 fix: loop-evict droppable `.ping`/`.peerStatus` frames until BOTH count & byte budgets hold!
        if type == .ping || type == .peerStatus {
            if peerConn.controlSendQueue.count >= MacLinkConstants.maxControlQueueCount
                || peerConn.controlSendQueueBytes + payload.count > MacLinkConstants.maxControlQueueBytes {
                return
            }
        } else {
            while peerConn.controlSendQueue.count >= MacLinkConstants.maxControlQueueCount
                    || peerConn.controlSendQueueBytes + payload.count > MacLinkConstants.maxControlQueueBytes {
                guard let droppableIdx = peerConn.controlSendQueue.firstIndex(where: { $0.type == .ping || $0.type == .peerStatus }) else {
                    // Still over budget with only critical control frames queued -> refuse rather than breach budget
                    return
                }
                let removed = peerConn.controlSendQueue.remove(at: droppableIdx)
                peerConn.controlSendQueueBytes = max(0, peerConn.controlSendQueueBytes - removed.payload.count)
            }
        }
        guard peerConn.controlSendQueue.count < MacLinkConstants.maxControlQueueCount,
              peerConn.controlSendQueueBytes + payload.count <= MacLinkConstants.maxControlQueueBytes else {
            return
        }
        peerConn.controlSendQueue.append((type, payload))
        peerConn.controlSendQueueBytes += payload.count
    }

    private func enqueueControlFrameLocked(
        type: FrameType,
        payload: Data,
        on explicitPeer: ActivePeerConnection? = nil
    ) {
        guard let peerConn = explicitPeer ?? activePeer, !peerConn.isClosed, peerConn.session != nil else { return }
        appendControlFrameLocked(type: type, payload: payload, on: peerConn)
        pumpOutboundLocked(on: peerConn)
    }

    private func pumpOutboundLocked(on peerConn: ActivePeerConnection) {
        guard !peerConn.isClosed, let session = peerConn.session else { return }

        // 1. Drain high-priority control frames FIRST (ping/pong/ACK/cancel NEVER wait behind data)
        if !peerConn.controlSendInFlight, !peerConn.controlSendQueue.isEmpty {
            let item = peerConn.controlSendQueue.removeFirst()
            peerConn.controlSendQueueBytes = max(0, peerConn.controlSendQueueBytes - item.payload.count)
            peerConn.controlSendInFlight = true
            peerConn.controlSendStartedAt = Date()
            do {
                let frame = WireFrame(type: item.type, hlc: clock.tick(), payload: item.payload)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(frame))
                sendRawLocked(wire, on: peerConn) { [weak self, weak peerConn] in
                    guard let self, let peerConn else { return }
                    peerConn.controlSendInFlight = false
                    peerConn.controlSendStartedAt = nil
                    self.pumpOutboundLocked(on: peerConn)
                }
            } catch {
                peerConn.controlSendInFlight = false
                peerConn.controlSendStartedAt = nil
                dropConnectionLocked(peerConn, reason: error.localizedDescription)
                return
            }
        }

        // S0-03: NEVER submit new data frames while a control frame is in-flight or queued
        if peerConn.controlSendInFlight || !peerConn.controlSendQueue.isEmpty {
            return
        }

        // Activate next queued transfers in each lane
        if peerConn.activeSmallOutbound == nil, !peerConn.smallOutboundQueue.isEmpty {
            let nextSmall = peerConn.smallOutboundQueue.removeFirst()
            nextSmall.lastProgressAt = Date()
            nextSmall.lastChunkWireSentAt = Date()
            peerConn.activeSmallOutbound = nextSmall
        }
        if peerConn.activeLargeOutbound == nil, !peerConn.largeOutboundQueue.isEmpty {
            let nextLarge = peerConn.largeOutboundQueue.removeFirst()
            nextLarge.lastProgressAt = Date()
            nextLarge.lastChunkWireSentAt = Date()
            peerConn.activeLargeOutbound = nextLarge
        }

        // F09 fix: Weighted fair interleaving guarantees an active large stream gets a real 512 KiB wire slice
        // at least every 3 small items or every 10 seconds, preventing receiver 45s inactivity timeout!
        let now = Date()
        let largeNeedsFairSlice: Bool
        if let large = peerConn.activeLargeOutbound {
            largeNeedsFairSlice = (peerConn.consecutiveSmallItemsSent >= MacLinkConstants.smallFramesPerFairLargeChunk)
                || (now.timeIntervalSince(large.lastChunkWireSentAt) >= MacLinkConstants.largeLaneMaxStarvationSeconds)
        } else {
            largeNeedsFairSlice = false
        }

        if largeNeedsFairSlice, let large = peerConn.activeLargeOutbound {
            let sent = pumpSingleTransferLocked(large, isSmallLane: false, maxChunksThisPass: 1, session: session, on: peerConn)
            if sent > 0 {
                peerConn.consecutiveSmallItemsSent = 0
            }
        }

        // 2. Small clipboard lane (low latency interleaving)
        if let small = peerConn.activeSmallOutbound {
            let sent = pumpSingleTransferLocked(small, isSmallLane: true, maxChunksThisPass: MacLinkConstants.maxInFlightChunks, session: session, on: peerConn)
            if sent > 0 && peerConn.activeLargeOutbound != nil {
                peerConn.consecutiveSmallItemsSent += sent
            }
        }

        // 3. Large streaming lane (sliding 4-chunk backpressure window)
        if let large = peerConn.activeLargeOutbound {
            let sent = pumpSingleTransferLocked(large, isSmallLane: false, maxChunksThisPass: MacLinkConstants.maxInFlightChunks, session: session, on: peerConn)
            if sent > 0 {
                peerConn.consecutiveSmallItemsSent = 0
            }
        }
    }

    @discardableResult
    private func pumpSingleTransferLocked(
        _ transfer: OutboundStreamingTransfer,
        isSmallLane: Bool,
        maxChunksThisPass: Int,
        session: EncryptedSession,
        on peerConn: ActivePeerConnection
    ) -> Int {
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
            let now = Date()
            transfer.lastProgressAt = now
            transfer.lastChunkWireSentAt = now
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
                clearSlot()
                transfer.cleanup(completedNormally: false)
                pumpOutboundLocked(on: peerConn)
                return 0
            }
        }

        var chunksDispatched = 0
        let isFairBoostPass = (!isSmallLane && maxChunksThisPass == 1)

        while transfer.nextChunkToSend < transfer.totalChunks
                && transfer.inFlightChunks < MacLinkConstants.maxInFlightChunks
                && chunksDispatched < maxChunksThisPass {
            if !peerConn.controlSendQueue.isEmpty || peerConn.controlSendInFlight { break }
            if !isSmallLane && !isFairBoostPass && (peerConn.activeSmallOutbound != nil || !peerConn.smallOutboundQueue.isEmpty) {
                break
            }

            let chunkIdx = transfer.nextChunkToSend
            do {
                let slice = try transfer.readNextChunkData()
                let chunkPayload = FrameCodec.encodeChunkPayload(transferID: transfer.transferID, chunkIndex: chunkIdx, data: slice)
                let frame = WireFrame(type: .clipChunk, hlc: clock.tick(), payload: chunkPayload)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(frame))

                transfer.nextChunkToSend &+= 1
                transfer.inFlightChunks += 1
                transfer.lastChunkWireSentAt = Date()
                chunksDispatched += 1
                sendRawLocked(wire, on: peerConn) { [weak self, weak peerConn, weak transfer] in
                    guard let self, let peerConn, let transfer else { return }
                    transfer.inFlightChunks = max(0, transfer.inFlightChunks - 1)
                    transfer.lastProgressAt = Date()
                    self.pumpOutboundLocked(on: peerConn)
                }
            } catch {
                let failedID = transfer.transferID
                clearSlot()
                transfer.cleanup(completedNormally: false)
                sendCancelControlLocked(transferID: failedID, reason: error.localizedDescription, on: peerConn)
                return chunksDispatched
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
                    return chunksDispatched
                }
            case .fileDrop:
                transfer.onAllChunksSent?()
            }
            clearSlot()
            transfer.cleanup(completedNormally: true)
            pumpOutboundLocked(on: peerConn)
        }
        return chunksDispatched
    }

    private func sendRawLocked(_ wireData: Data, on peerConn: ActivePeerConnection, completion: (@Sendable () -> Void)?) {
        let connGen = peerConn.generation
        peerConn.connection.send(content: wireData, completion: .contentProcessed { [weak self, weak peerConn] error in
            guard let self, let peerConn, self.generation == connGen, !peerConn.isClosed else { return }
            if let error {
                self.dropConnectionLocked(peerConn, reason: error.localizedDescription)
                return
            }
            // S1-15: NEVER touch `lastInboundActivity` on outbound sends
            completion?()
        })
    }

    private func sendPingAndSweepStaleTransfersLocked(outboundNowOffset: TimeInterval = 0) {
        let now = Date()
        let outboundCheckNow = outboundNowOffset > 0 ? now.addingTimeInterval(outboundNowOffset) : now
        if now.timeIntervalSince(lastReadySweepAt) > 300.0 {
            lastReadySweepAt = now
            cleanupOrphanedTempFiles(isColdStart: false)
        }

        guard let peerConn = activePeer, peerConn.handshakeCompleted else { return }

        // 1. Sweep stale inbound transfers
        let staleIDs = peerConn.incomingTransfers.compactMap { id, rx in
            now.timeIntervalSince(rx.lastActivityAt) > 45.0 ? id : nil
        }
        for id in staleIDs {
            peerConn.incomingTransfers.removeValue(forKey: id)?.abortAndCleanup()
        }

        // 2. S1-11 + F09: Enforce real outbound stall timeout (no blind `large.lastProgressAt` refresh!)
        let stallTimeout = MacLinkConstants.outboundStallTimeoutSeconds
        if peerConn.controlSendInFlight,
           let startedAt = peerConn.controlSendStartedAt,
           outboundCheckNow.timeIntervalSince(startedAt) > stallTimeout {
            dropConnectionLocked(peerConn, reason: "控制帧发送停滞超时")
            return
        }

        var stalledCancelIDs: [UUID] = []
        if let small = peerConn.activeSmallOutbound,
           outboundCheckNow.timeIntervalSince(small.lastProgressAt) > stallTimeout {
            stalledCancelIDs.append(small.transferID)
            peerConn.activeSmallOutbound = nil
            small.cleanup(completedNormally: false)
        }
        if let large = peerConn.activeLargeOutbound,
           outboundCheckNow.timeIntervalSince(large.lastProgressAt) > stallTimeout {
            stalledCancelIDs.append(large.transferID)
            peerConn.activeLargeOutbound = nil
            large.cleanup(completedNormally: false)
        }
        for id in stalledCancelIDs {
            enqueueCancelControlWithoutPumpLocked(transferID: id, reason: "outbound_stalled", on: peerConn)
        }
        if !stalledCancelIDs.isEmpty {
            pumpOutboundLocked(on: peerConn)
        }

        // 3. Prune aged unanswered pings & verify true inbound liveness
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

    /// Test helper: deterministically runs stall/ping maintenance sweep on the network queue.
    public func runMaintenanceSweepForTesting(simulatedOutboundNowOffset: TimeInterval = 0) {
        queue.sync {
            sendPingAndSweepStaleTransfersLocked(outboundNowOffset: simulatedOutboundNowOffset)
        }
    }

    /// Test helper: registers synthetic discovered endpoints (for testing F13 multi-candidate cooldown & failover deterministically).
    public func registerDiscoveredEndpointForTesting(peerID: String, name: String, host: String, port: UInt16) {
        queue.async { [weak self] in
            guard let self, let nwPort = NWEndpoint.Port(rawValue: port) else { return }
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
            self.discoveredPeers[peerID] = (name, endpoint)
            if self.isRunning && self.networkActive && !self.isSleeping && self.activePeer == nil {
                self.attemptOutboundConnectLocked()
            }
        }
    }

    private func shouldPreserveAuthFailedBannerLocked() -> Bool {
        if Date().timeIntervalSince(lastInboundAuthFailureAt) < 10.0 {
            return true
        }
        let manualHost = config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualHost.isEmpty {
            let key = "manual:\(manualHost):\(config.manualPeerPort)"
            return authFailedTargetKeys.contains(key)
        }
        if !discoveredPeers.isEmpty {
            let dialableKeys = discoveredPeers.keys.compactMap { pid -> String? in
                guard pid != localIdentity.peerID, (localIdentity.peerID < pid || pid.contains("bonjour")) else { return nil }
                return "bonjour:\(pid)"
            }
            if !dialableKeys.isEmpty && dialableKeys.allSatisfy({ authFailedTargetKeys.contains($0) }) {
                return true
            }
        }
        return false
    }

    private func dropConnectionLocked(_ peerConn: ActivePeerConnection, reason: String?) {
        let wasPendingUnfinishedOutbound = (!peerConn.handshakeCompleted && !peerConn.isUpgradeProbe && !peerConn.targetKey.hasPrefix("inbound:"))
        let wasUpgradeProbe = peerConn.isUpgradeProbe
        pendingByID.removeValue(forKey: peerConn.id)
        pendingTargetKeys.remove(peerConn.targetKey)
        peerConn.cleanupAllTransfers()
        peerConn.connection.stateUpdateHandler = nil
        peerConn.connection.viabilityUpdateHandler = nil
        peerConn.connection.cancel()

        // F13 fix: put pre-handshake EOF/reset/timeout outbound candidate into 15s cooldown so healthy peers are dialed immediately!
        if wasPendingUnfinishedOutbound && !authFailedTargetKeys.contains(peerConn.targetKey) {
            failedTargetCooldownUntil[peerConn.targetKey] = Date().addingTimeInterval(15.0)
        }

        // F07 fix: if an upgrade probe failed/was rejected, immediately drain held transfers back onto the existing healthy activePeer!
        if wasUpgradeProbe && !hasUpgradeProbeAwaitingServerConfirmLocked() {
            drainDeferredTransfersLocked(onto: activePeer)
        }

        if activePeer?.id == peerConn.id {
            activePeer = nil
            syncActiveSummaryLocked()
            drainDeferredTransfersLocked(onto: nil)
            if isRunning && networkActive && !isSleeping {
                if shouldPreserveAuthFailedBannerLocked() {
                    notifyState(.authFailed("配对校验失败或设备未授权，请核对配对码与信任列表"))
                } else {
                    notifyState(.listening)
                }
                let delay = backoffSteps[min(reconnectBackoffIndex, backoffSteps.count - 1)]
                reconnectBackoffIndex = min(reconnectBackoffIndex + 1, backoffSteps.count - 1)
                scheduleReconnectAttemptLocked(delay: delay)
            } else if isRunning && !hasValidPairingCode {
                notifyState(.error("缺少有效配对码（或钥匙串未解锁），网络同步已锁定"))
            } else {
                notifyState(.idle)
            }
        } else if isRunning && networkActive && !isSleeping && activePeer == nil && pendingByID.isEmpty {
            if !shouldPreserveAuthFailedBannerLocked() {
                notifyState(.listening)
            }
            // F13 fix: if another healthy candidate is ready right now, dial it immediately instead of waiting for 4s timer!
            if wasPendingUnfinishedOutbound && hasDialableHealthyCandidateLocked() {
                scheduleReconnectAttemptLocked(delay: 0.15)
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
        drainDeferredTransfersLocked(onto: activePeer)
    }

    private func teardownActivePeerLocked() {
        if let active = activePeer {
            active.cleanupAllTransfers()
            active.connection.stateUpdateHandler = nil
            active.connection.viabilityUpdateHandler = nil
            active.connection.cancel()
            activePeer = nil
        }
        syncActiveSummaryLocked()
    }

    /// F06 fix: Fail-closed disk budget inspection — returns `0` ONLY if directory doesn't exist yet; returns `nil` on any read/stat error!
    private func readyDirectoryBytes() -> UInt64? {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: rxReadyDir.path, isDirectory: &isDir) else {
            return 0
        }
        guard isDir.boolValue else { return nil }
        guard let entries = try? fm.contentsOfDirectory(
            at: rxReadyDir,
            includingPropertiesForKeys: [.fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else {
            return nil
        }
        var total: UInt64 = 0
        for url in entries where url.lastPathComponent.hasPrefix("ready-") && url.pathExtension == "mlar" {
            guard let vals = try? url.resourceValues(forKeys: [.fileSizeKey]),
                  let sz = vals.fileSize, sz >= 0 else {
                return nil
            }
            total = saturatingAdd(total, UInt64(sz))
        }
        return total
    }

    /// F12 fix: Cross-process safe PID-based reclamation — NEVER deletes files owned by another live process!
    public static func sweepDeadProcessTempDirectories(in baseDir: URL, currentPID: Int32 = ProcessInfo.processInfo.processIdentifier) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: baseDir,
            includingPropertiesForKeys: [.contentModificationDateKey, .isDirectoryKey],
            options: []
        ) else { return }

        let legacyCutoff = Date().addingTimeInterval(-3600)
        for url in entries {
            let name = url.lastPathComponent
            if name.hasPrefix("pid-"), let pidVal = Int32(name.dropFirst(4)), pidVal > 0 {
                if pidVal == currentPID { continue }
                // Check liveness via POSIX `kill(pid, 0)`: only reclaim when kernel confirms ESRCH (process dead!)
                if Darwin.kill(pidVal, 0) != 0 && errno == ESRCH {
                    try? fm.removeItem(at: url)
                }
            } else if (name.hasPrefix("rx-") && url.pathExtension == "part")
                        || (name.hasPrefix("ready-") && url.pathExtension == "mlar") {
                // Legacy flat-layout files from older versions: only sweep when mtime is reliably >1 hour old
                if let mtime = try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
                   mtime < legacyCutoff {
                    try? fm.removeItem(at: url)
                }
            }
        }
    }

    private func cleanupOrphanedTempFiles(isColdStart: Bool) {
        let fm = FileManager.default
        if isColdStart {
            guard Self.coldStartGate.claimOnce() else { return }
            Self.sweepDeadProcessTempDirectories(in: rxPartBaseDir, currentPID: processID)
            Self.sweepDeadProcessTempDirectories(in: rxReadyBaseDir, currentPID: processID)
        } else {
            // Runtime sweep: strictly reclaim dead-process dirs AND aged `ready-*.mlar` inside OUR own PID dir (>1 hour old)
            Self.sweepDeadProcessTempDirectories(in: rxPartBaseDir, currentPID: processID)
            Self.sweepDeadProcessTempDirectories(in: rxReadyBaseDir, currentPID: processID)
            let cutoff = Date().addingTimeInterval(-3600)
            if let ready = try? fm.contentsOfDirectory(at: rxReadyDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
                for url in ready where url.lastPathComponent.hasPrefix("ready-") && url.pathExtension == "mlar" {
                    guard let mtime = try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate else {
                        continue
                    }
                    if mtime < cutoff {
                        try? fm.removeItem(at: url)
                    }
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
