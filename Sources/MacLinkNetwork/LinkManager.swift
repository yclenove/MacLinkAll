// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Darwin
import Foundation
import MacLinkProtocol
import Network

/// N01: Shared legacy non-fingerprint authorization migration policy.
/// Normal default upgrades (`requireTrustedPeersOnly == false` and NO legacy revoked IDs) unlock silently
/// and prune obsolete non-cryptographic entries so daily dual-Mac usage stays zero-friction.
public enum LegacyMigrationReason: String, Codable, Equatable, Sendable {
    case legacyRevokedPeers
    case legacyStrictAllowlist
}

public enum LegacyMigrationDecision: Equatable, Sendable {
    case unlocked(prunedTrustedPeerIDs: Set<String>)
    case locked(reason: LegacyMigrationReason)
}

public enum LegacyIdentityMigration {
    public static func evaluate(
        trustedPeerIDs: Set<String>,
        revokedPeerIDs: Set<String>,
        requireTrustedPeersOnly: Bool
    ) -> LegacyMigrationDecision {
        let hasLegacyRevoked = revokedPeerIDs.contains { !PairingCrypto.isCryptographicPeerID($0) }
        if hasLegacyRevoked {
            return .locked(reason: .legacyRevokedPeers)
        }
        let hasLegacyTrusted = trustedPeerIDs.contains { !PairingCrypto.isCryptographicPeerID($0) }
        if requireTrustedPeersOnly && hasLegacyTrusted {
            return .locked(reason: .legacyStrictAllowlist)
        }
        return .unlocked(prunedTrustedPeerIDs: trustedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) })
    }
}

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
    /// S1-12: Optional strict allowlist enforcement mode (default false for zero-friction same-pairing-code UX)
    public var requireTrustedPeersOnly: Bool
    /// Retained for Codable compatibility; protocol v3 unconditionally enforces Ed25519 device identity.
    public var requireCryptographicPeerIdentity: Bool
    /// N01: Locks networking only when legacy non-`pk-` revocations or strict allowlist entries await explicit migration resolution.
    public var legacyIdentityMigrationRequired: Bool

    enum CodingKeys: String, CodingKey {
        case listenPort, pairingCode, pinnedInterfaceName, manualPeerHost, manualPeerPort
        case trustedPeerIDs, revokedPeerIDs, requireTrustedPeersOnly, requireCryptographicPeerIdentity
        case legacyIdentityMigrationRequired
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
        requireCryptographicPeerIdentity: Bool = true,
        legacyIdentityMigrationRequired: Bool = false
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
        self.legacyIdentityMigrationRequired = legacyIdentityMigrationRequired
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.listenPort = (try? c.decode(UInt16.self, forKey: .listenPort)) ?? MacLinkConstants.defaultPort
        self.pairingCode = (try? c.decode(String.self, forKey: .pairingCode)) ?? ""
        self.pinnedInterfaceName = try? c.decodeIfPresent(String.self, forKey: .pinnedInterfaceName)
        self.manualPeerHost = (try? c.decode(String.self, forKey: .manualPeerHost)) ?? ""
        self.manualPeerPort = (try? c.decode(UInt16.self, forKey: .manualPeerPort)) ?? MacLinkConstants.defaultPort
        // N01 v0.1.11 fix: Strictly decode authorization-critical fields when present — never swallow corruption into open defaults!
        self.trustedPeerIDs = c.contains(.trustedPeerIDs) ? try c.decode(Set<String>.self, forKey: .trustedPeerIDs) : []
        self.revokedPeerIDs = c.contains(.revokedPeerIDs) ? try c.decode(Set<String>.self, forKey: .revokedPeerIDs) : []
        self.requireTrustedPeersOnly = c.contains(.requireTrustedPeersOnly) ? try c.decode(Bool.self, forKey: .requireTrustedPeersOnly) : false
        self.requireCryptographicPeerIdentity = c.contains(.requireCryptographicPeerIdentity) ? try c.decode(Bool.self, forKey: .requireCryptographicPeerIdentity) : true
        self.legacyIdentityMigrationRequired = c.contains(.legacyIdentityMigrationRequired) ? try c.decode(Bool.self, forKey: .legacyIdentityMigrationRequired) : false
    }

    /// N03 fix: Compare `pairingCode` strictly by UTF-8 bytes rather than Swift Unicode canonical equivalence!
    public static func == (lhs: LinkConfig, rhs: LinkConfig) -> Bool {
        lhs.listenPort == rhs.listenPort
            && lhs.pairingCode.utf8.elementsEqual(rhs.pairingCode.utf8)
            && lhs.pinnedInterfaceName == rhs.pinnedInterfaceName
            && lhs.manualPeerHost == rhs.manualPeerHost
            && lhs.manualPeerPort == rhs.manualPeerPort
            && lhs.trustedPeerIDs == rhs.trustedPeerIDs
            && lhs.revokedPeerIDs == rhs.revokedPeerIDs
            && lhs.requireTrustedPeersOnly == rhs.requireTrustedPeersOnly
            && lhs.requireCryptographicPeerIdentity == rhs.requireCryptographicPeerIdentity
            && lhs.legacyIdentityMigrationRequired == rhs.legacyIdentityMigrationRequired
    }

    /// F14 + N03 fix: Distinguish transport-layer restarts (using exact UTF-8 pairing code bytes!) from hot-updatable policy edits!
    fileprivate func requiresNetworkRestart(comparedTo other: LinkConfig) -> Bool {
        return listenPort != other.listenPort
            || !pairingCode.utf8.elementsEqual(other.pairingCode.utf8)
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
    /// F12: Ownership lease protecting disk-backed `ready-*.mlar` until consumer finishes unpacking
    public let readyFileLease: PayloadMemoryLease?
    /// N06: Concealed policy epoch captured when the network layer accepted this inbound offer
    public let capturedConcealedEpoch: UInt64?

    public init(
        offer: ClipOfferPayload,
        hlc: HLCStamp,
        payload: TransferSource,
        authenticatedPeerID: String,
        memoryLease: PayloadMemoryLease? = nil,
        readyFileLease: PayloadMemoryLease? = nil,
        capturedConcealedEpoch: UInt64? = nil
    ) {
        self.offer = offer
        self.hlc = hlc
        self.payload = payload
        self.authenticatedPeerID = authenticatedPeerID
        self.memoryLease = memoryLease
        self.readyFileLease = readyFileLease
        self.capturedConcealedEpoch = capturedConcealedEpoch
    }
}

public struct ReceivedFileDrop: Sendable {
    public let offer: FileDropOfferPayload
    public let archiveURL: URL
    /// S0-09: Verified remote peerID from the authenticated X25519/AES-GCM + Ed25519 handshake session
    public let authenticatedPeerID: String
    /// F12: Ownership lease protecting disk-backed `ready-*.mlar` until consumer finishes unpacking
    public let readyFileLease: PayloadMemoryLease?

    public init(
        offer: FileDropOfferPayload,
        archiveURL: URL,
        authenticatedPeerID: String,
        readyFileLease: PayloadMemoryLease? = nil
    ) {
        self.offer = offer
        self.archiveURL = archiveURL
        self.authenticatedPeerID = authenticatedPeerID
        self.readyFileLease = readyFileLease
    }
}

public protocol LinkManagerDelegate: AnyObject, Sendable {
    func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState)
    func linkManager(_ manager: LinkManager, didUpdateDiscoveredPeers peers: [DiscoveredPeerInfo])
    func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer)
    func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop)
    func linkManager(_ manager: LinkManager, didReceiveFileDropAck ack: FileDropAckPayload)
    func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload, fromPeerID peerID: String)
    func linkManager(_ manager: LinkManager, didReceiveControlBridgePayload payload: Data, fromPeerID peerID: String)
}

public extension LinkManagerDelegate {
    func linkManager(_ manager: LinkManager, didUpdateDiscoveredPeers peers: [DiscoveredPeerInfo]) {}
    func linkManager(_ manager: LinkManager, didReceiveControlBridgePayload payload: Data, fromPeerID peerID: String) {}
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
    /// H02: Concealed policy epoch captured at pasteboard observation / replay time
    let capturedConcealedEpoch: UInt64?
    /// S1-08: HLC stamped at enqueue time so an older queued file NEVER gets a newer HLC than interleaved text
    let offerHLC: HLCStamp
    /// Q03: Enqueue timestamp so queued large transfers waiting behind continuous droppable control frames cannot starve!
    let enqueuedAt = Date()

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
    var onSendResult: (@Sendable (ClipboardSendResult) -> Void)?
    private var acceptedNotified = false
    private var terminatedNotified = false
    private var terminalResultNotified = false

    init(
        kind: Kind,
        source: TransferSource,
        offerHLC: HLCStamp,
        capturedConcealedEpoch: UInt64? = nil,
        onAllChunksSent: (@Sendable () -> Void)? = nil,
        onTransferTerminated: (@Sendable (Bool) -> Void)? = nil,
        onSendResult: (@Sendable (ClipboardSendResult) -> Void)? = nil
    ) {
        self.kind = kind
        self.source = source
        self.offerHLC = offerHLC
        self.capturedConcealedEpoch = capturedConcealedEpoch
        self.onAllChunksSent = onAllChunksSent
        self.onTransferTerminated = onTransferTerminated
        self.onSendResult = onSendResult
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

    /// F21 fix: Guarantees `.acceptedForSend` is emitted strictly BEFORE any terminal `.sentToWire` / `.rejected` callback!
    func notifyAcceptedIfPending() {
        guard !acceptedNotified, !terminalResultNotified else { return }
        acceptedNotified = true
        onSendResult?(.acceptedForSend)
    }

    func cleanup(completedNormally: Bool = false, suppressCallbacks: Bool = false, failureReason: String? = nil) {
        try? fileHandle?.close()
        fileHandle = nil
        if case .file(let url, _, let shouldDelete) = source, shouldDelete {
            try? FileManager.default.removeItem(at: url)
        }
        if !terminalResultNotified {
            terminalResultNotified = true
            if !suppressCallbacks {
                if completedNormally {
                    onSendResult?(.sentToWire)
                } else {
                    onSendResult?(.rejected(failureReason ?? "连接断开或传输已取消"))
                }
            }
        }
        if !terminatedNotified {
            terminatedNotified = true
            if !suppressCallbacks {
                onTransferTerminated?(completedNormally)
            }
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
    /// N06: Concealed policy epoch captured when inbound offer was accepted
    let capturedConcealedEpoch: UInt64?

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
        tempDirectory: URL,
        capturedConcealedEpoch: UInt64? = nil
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
        self.capturedConcealedEpoch = capturedConcealedEpoch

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
    /// F07: Exact old `activePeer.id` & unique transaction ID captured when the upgrade probe was initiated
    let upgradeReplacedConnectionID: UUID?
    let upgradeTransactionID: UUID?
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
    var controlSendQueue: [(type: FrameType, payload: Data, droppable: Bool)] = []
    var controlSendQueueBytes: Int = 0
    var controlSendInFlight = false
    var controlSendStartedAt: Date?

    // S1-01 + F09: Separate active slots with strict quota-bounded fair interleaving
    var smallOutboundQueue: [OutboundStreamingTransfer] = []
    var activeSmallOutbound: OutboundStreamingTransfer?
    var largeOutboundQueue: [OutboundStreamingTransfer] = []
    var activeLargeOutbound: OutboundStreamingTransfer?
    var consecutiveSmallChunksSent: Int = 0

    // Bounded inbound streaming transfers
    var incomingTransfers: [UUID: IncomingStreamingTransfer] = [:]
    /// E01: Marks a replaced connection kept open briefly on server side to finish draining pre-cutoff frames
    var isServerDraining: Bool = false
    /// E01: Write-side TCP half-close (FIN) sent; forbids any further outbound writes on this connection
    var localSendEnded: Bool = false
    /// E01-A v0.1.12: True once the write-side TCP FIN `.contentProcessed` callback finishes (or errored)
    var localFINCompleted: Bool = false
    /// E01: Peer sent TCP half-close (FIN); guarantees all pre-cutoff inbound bytes have been delivered
    var remoteSendEnded: Bool = false
    /// E01: Bounded grace deadline for accepting pre-switch offers arriving on a draining connection before FIN
    var drainOfferCutoffAt: Date = .distantPast
    /// J01: Prevents pre-switch queued clipboard / concealed offers on draining connections from resurrecting after pause/disable
    var rejectClipboardDuringDrain: Bool = false
    var rejectConcealedDuringDrain: Bool = false
    /// J01 v0.1.11: Captured pause/concealed-disable generations while active so retiring to drain inherits prior pauses!
    var acceptedPauseGen: UInt64 = 0
    var acceptedConcealedDisableGen: UInt64 = 0
    /// E01 v0.1.11: Server-side upgrade probe holding transaction lock while old link TCP FIN flushes
    var awaitingServerUpgradeFIN: Bool = false
    /// E01-B v0.1.12: ID of the half-closed `activePeer` being replaced while `awaitingServerUpgradeFIN` is true
    var awaitingFINReplacedConnectionID: UUID? = nil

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
        upgradeTransactionID: UUID? = nil,
        requestedInterfaceName: String? = nil
    ) {
        self.connection = connection
        self.role = role
        self.generation = generation
        self.targetKey = targetKey
        self.isUpgradeProbe = isUpgradeProbe
        self.upgradeExpectedPeerID = upgradeExpectedPeerID
        self.upgradeReplacedConnectionID = upgradeReplacedConnectionID
        self.upgradeTransactionID = upgradeTransactionID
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

    func cleanupOutboundTransfersOnly() {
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
    }

    func cleanupAllTransfers() {
        isClosed = true
        cleanupOutboundTransfersOnly()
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

private final class ProcessReadyFileRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var paths: Set<String> = []

    func insert(_ path: String) {
        lock.withLock {
            _ = paths.insert(path)
        }
    }

    func remove(_ path: String) {
        lock.withLock {
            _ = paths.remove(path)
        }
    }

    func snapshot() -> Set<String> {
        lock.withLock { paths }
    }
}

// MARK: - LinkManager v0.1.7 (Protocol v3)

public final class LinkManager: @unchecked Sendable {
    /// R02 fix: Lock-protected `localIdentity` so `@unchecked Sendable` concurrent readers never race identity recovery!
    private let identityLock = NSLock()
    private var _localIdentity: PeerIdentity
    public var localIdentity: PeerIdentity {
        identityLock.withLock { _localIdentity }
    }
    public let clock = HybridLogicalClock()
    public let concealedPolicy: ConcealedPolicyState
    public weak var delegate: LinkManagerDelegate?

    private static let coldStartGate = ColdStartOnceGate()
    /// F12 fix: Process-wide ready-file ownership registry so multiple `LinkManager` instances sharing the same PID dir protect each other!
    private static let processReadyRegistry = ProcessReadyFileRegistry()
    private var deviceSigningKey: Curve25519.Signing.PrivateKey?
    private var identityLockReason: String?
    private let queue = DispatchQueue(label: "com.maclinkall.network", qos: .userInitiated)
    private let queueKey = DispatchSpecificKey<UInt8>()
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
    /// E01 fix: Replaced connections held read-only during upgrade drain so in-flight inbound chunks finish without split-brain!
    private var drainingReplacedConnections: [UUID: ActivePeerConnection] = [:]
    /// S2-5: Explicit FIFO order for bounded draining pool eviction (`Dictionary.keys.first` is hash-randomized)
    private var drainingOrder: [UUID] = []
    private var drainingCleanupTimers: [UUID: DispatchSourceTimer] = [:]
    private var rejectedOrdinaryDuringUpgradeCount: Int = 0
    /// F07: Transfers held during a specific upgrade transaction (explicitly owned by `upgradeTransactionID`!)
    private var deferredDuringUpgrade: [(transfer: OutboundStreamingTransfer, expectedPeerID: String, upgradeTransactionID: UUID)] = []
    /// J01 v0.1.11: Monotonic generations incremented on pause / concealed disable so active connections promoted to drain inherit them!
    private var clipboardPauseGeneration: UInt64 = 0
    private var concealedDisableGeneration: UInt64 = 0
    /// J03 v0.1.11: Bounded queue for ACKs produced during the microsecond FIN/promotion gap targeting the upgrading peer.
    private var pendingFileDropAcksDuringUpgrade: [(ack: FileDropAckPayload, peerID: String)] = []
    private var pingTimer: DispatchSourceTimer?
    private var reconnectTimer: DispatchSourceTimer?
    private var pingSequence: UInt64 = 0
    private var isRunning: Bool = false
    private var networkActive: Bool = false
    private var isSleeping: Bool = false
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
    private let enableBonjour: Bool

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
        identityLockReason: String? = nil,
        concealedSyncEnabled: Bool = true,
        concealedPolicy: ConcealedPolicyState? = nil,
        cacheBaseDirectory: URL? = nil,
        enableBonjour: Bool = true
    ) {
        self._localIdentity = localIdentity
        self.config = config
        self.deviceSigningKey = deviceSigningKey
        self.enableBonjour = enableBonjour
        if let identityLockReason {
            self.identityLockReason = identityLockReason
        } else if deviceSigningKey == nil {
            self.identityLockReason = "缺少已持久化的设备加密身份密钥，网络同步已锁定（请解锁本机钥匙串）"
        } else {
            self.identityLockReason = nil
        }
        let sharedConcealed = concealedPolicy ?? ConcealedPolicyState(enabled: concealedSyncEnabled)
        sharedConcealed.setEnabled(concealedSyncEnabled)
        self.concealedPolicy = sharedConcealed
        self.processID = ProcessInfo.processInfo.processIdentifier
        self.cacheRootDir = cacheBaseDirectory ?? FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll", isDirectory: true)
        self.queue.setSpecific(key: self.queueKey, value: 1)
    }

    /// F10 + R02: Unlocks networking once a persistent Keychain-backed Ed25519 device signing key is successfully loaded.
    public func unlockWithDeviceIdentity(identity: PeerIdentity, signingKey: Curve25519.Signing.PrivateKey) {
        queue.async { [weak self] in
            guard let self else { return }
            self.identityLock.withLock { self._localIdentity = identity }
            self.deviceSigningKey = signingKey
            self.identityLockReason = nil
            guard self.isRunning, !self.isSleeping else { return }
            self.generation &+= 1
            self.teardownNetworkComponentsLocked()
            guard self.ensureLinkReadyLocked() else { return }
            self.activateNetworkComponentsLocked(initialConnectDelay: 0.2)
        }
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

    /// Test helper: read-only snapshot of sender/receiver slot & pending inbound counts.
    public var transferCountersSnapshot: (activeOutbound: Int, queuedOutbound: Int, deferredOutbound: Int, activeInbound: Int) {
        queue.sync {
            let activeOut = (activePeer?.activeSmallOutbound != nil ? 1 : 0) + (activePeer?.activeLargeOutbound != nil ? 1 : 0)
            let queuedOut = (activePeer?.smallOutboundQueue.count ?? 0) + (activePeer?.largeOutboundQueue.count ?? 0)
            let deferredOut = deferredDuringUpgrade.count
            let activeIn = activePeer?.incomingTransfers.count ?? 0
            return (activeOut, queuedOut, deferredOut, activeIn)
        }
    }

    public var pendingInboundCountForTesting: Int {
        queue.sync {
            pendingByID.values.filter { $0.targetKey.hasPrefix("inbound:") }.count
        }
    }

    /// N05/#20: Read-only counter of ordinary connections rejected because an upgrade probe awaited confirmation.
    public var rejectedOrdinaryDuringUpgradeCountForTesting: Int {
        queue.sync { rejectedOrdinaryDuringUpgradeCount }
    }

    /// N05/#17: Read-only snapshot of active inbound streaming progress executed strictly on the network serial queue.
    public var inboundProgressSnapshot: [(id: UUID, receivedChunks: Int, totalChunks: UInt32)] {
        queue.sync {
            guard let peer = activePeer else { return [] }
            return peer.incomingTransfers.map { ($0.key, Int($0.value.nextChunkIndex), $0.value.expectedChunks) }
        }
    }

    /// E01: Read-only count of replaced connections currently finishing graceful inbound drain.
    public var drainingConnectionCountForTesting: Int {
        queue.sync { drainingReplacedConnections.count }
    }

    /// N05/#10: Read-only per-lane outbound/inbound slot counters.
    public var laneCountersSnapshotForTesting: (activeSmall: Int, activeLarge: Int, queuedSmall: Int, queuedLarge: Int, deferred: Int, activeInbound: Int) {
        queue.sync {
            let activeSmall = activePeer?.activeSmallOutbound != nil ? 1 : 0
            let activeLarge = activePeer?.activeLargeOutbound != nil ? 1 : 0
            let queuedSmall = activePeer?.smallOutboundQueue.count ?? 0
            let queuedLarge = activePeer?.largeOutboundQueue.count ?? 0
            let activeIn = activePeer?.incomingTransfers.count ?? 0
            return (activeSmall, activeLarge, queuedSmall, queuedLarge, deferredDuringUpgrade.count, activeIn)
        }
    }

    /// J02: Read-only global inbound budget snapshot spanning active, draining, and delivered leases.
    public var inboundBudgetSnapshotForTesting: (memoryBytes: UInt64, diskBytes: UInt64, totalTransferCount: Int, drainingCount: Int) {
        queue.sync {
            let ready = readyDirectoryBytes() ?? 0
            return (
                totalGlobalInboundMemoryBytesLocked(),
                totalGlobalInboundDiskBytesLocked(readyBytes: ready),
                totalGlobalInboundTransferCountLocked(),
                drainingReplacedConnections.count
            )
        }
    }

    private func totalGlobalInboundMemoryBytesLocked() -> UInt64 {
        var total = activeDeliveredInboundMemoryBytes
        if let active = activePeer {
            total = saturatingAdd(total, active.totalInboundMemoryBytes())
        }
        for conn in drainingReplacedConnections.values {
            total = saturatingAdd(total, conn.totalInboundMemoryBytes())
        }
        return total
    }

    private func totalGlobalInboundDiskBytesLocked(readyBytes: UInt64) -> UInt64 {
        var total = readyBytes
        if let active = activePeer {
            total = saturatingAdd(total, active.totalInboundDiskBytes())
        }
        for conn in drainingReplacedConnections.values {
            total = saturatingAdd(total, conn.totalInboundDiskBytes())
        }
        return total
    }

    private func totalGlobalInboundTransferCountLocked() -> Int {
        var count = activePeer?.incomingTransfers.count ?? 0
        for conn in drainingReplacedConnections.values {
            count += conn.incomingTransfers.count
        }
        return count
    }

    private func registerReadyFileLease(for url: URL) -> PayloadMemoryLease {
        let stdPath = url.standardizedFileURL.path
        Self.processReadyRegistry.insert(stdPath)
        return PayloadMemoryLease(byteCount: 0) { _ in
            Self.processReadyRegistry.remove(stdPath)
        }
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

    public func stop(gracefulFlushMs: Int = 0) {
        let ms = min(max(gracefulFlushMs, 0), 100)
        if ms == 0 || DispatchQueue.getSpecific(key: queueKey) != nil {
            if DispatchQueue.getSpecific(key: queueKey) != nil {
                stopLocked()
            } else {
                queue.async { [weak self] in
                    self?.stopLocked()
                }
            }
            return
        }
        queue.async { [weak self] in
            guard let self, let peer = self.activePeer else { return }
            self.pumpOutboundLocked(on: peer)
        }
        let deadline = ProcessInfo.processInfo.systemUptime + (TimeInterval(ms) / 1000.0)
        while ProcessInfo.processInfo.systemUptime < deadline {
            let drained = queue.sync { () -> Bool in
                guard let peer = self.activePeer, !peer.isClosed else { return true }
                return peer.controlSendQueue.isEmpty && !peer.controlSendInFlight
            }
            if drained { break }
            Thread.sleep(forTimeInterval: 0.005)
        }
        queue.sync {
            self.stopLocked()
        }
    }

    /// S0-03 + N06: Keeps shared concealed policy epoch in sync and atomically cancels in-flight concealed transfers
    public func setConcealedSyncEnabled(_ enabled: Bool) {
        concealedPolicy.setEnabled(enabled)
        queue.async { [weak self] in
            guard let self else { return }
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

    /// S0-03 + N06: Two-phase atomic cancel of concealed password transfers across BOTH send slots, queues, deferred holds, AND inbound transfers
    public func cancelConcealedClipboardTransfers() {
        concealedPolicy.setEnabled(false)
        queue.async { [weak self] in
            guard let self else { return }
            self.cancelConcealedClipboardTransfersLocked()
        }
    }

    private func cancelPendingClipboardTransfersLocked() {
        clipboardPauseGeneration &+= 1
        for item in deferredDuringUpgrade where item.transfer.isClipboard {
            item.transfer.cleanup(completedNormally: false, failureReason: "剪贴板同步已暂停")
        }
        deferredDuringUpgrade.removeAll { $0.transfer.isClipboard }

        // J01 fix: Also abort all in-flight clipboard transfers on draining connections and block pre-switch offers from resurrecting after resume!
        for draining in Array(drainingReplacedConnections.values) {
            draining.rejectClipboardDuringDrain = true
            let drainingClipIDs = draining.incomingTransfers.compactMap { $0.value.isClipboard ? $0.key : nil }
            for id in drainingClipIDs {
                draining.incomingTransfers.removeValue(forKey: id)?.abortAndCleanup()
            }
            // E01 v0.1.11/v0.1.12 fix: Honor Server's bounded 3s drain window AND wait for local FIN completion before closing!
            if !draining.isServerDraining && draining.remoteSendEnded && draining.localFINCompleted && draining.incomingTransfers.isEmpty {
                closeDrainingConnectionLocked(id: draining.id)
            }
        }

        guard let peer = activePeer else { return }
        var cancelIDs: [UUID] = []

        for item in peer.smallOutboundQueue where item.isClipboard {
            item.cleanup(completedNormally: false, failureReason: "剪贴板同步已暂停")
        }
        peer.smallOutboundQueue.removeAll { $0.isClipboard }
        for item in peer.largeOutboundQueue where item.isClipboard {
            item.cleanup(completedNormally: false, failureReason: "剪贴板同步已暂停")
        }
        peer.largeOutboundQueue.removeAll { $0.isClipboard }

        if let active = peer.activeSmallOutbound, active.isClipboard {
            cancelIDs.append(active.transferID)
            peer.activeSmallOutbound = nil
            active.cleanup(completedNormally: false, failureReason: "剪贴板同步已暂停")
        }
        if let active = peer.activeLargeOutbound, active.isClipboard {
            cancelIDs.append(active.transferID)
            peer.activeLargeOutbound = nil
            active.cleanup(completedNormally: false, failureReason: "剪贴板同步已暂停")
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
        concealedDisableGeneration &+= 1
        for item in deferredDuringUpgrade where item.transfer.isConcealed {
            item.transfer.cleanup(completedNormally: false, failureReason: "已关闭密码跨机同步")
        }
        deferredDuringUpgrade.removeAll { $0.transfer.isConcealed }

        // J01 fix: Also abort concealed inbound transfers on draining connections and block delayed pre-switch concealed offers!
        for draining in Array(drainingReplacedConnections.values) {
            draining.rejectConcealedDuringDrain = true
            let drainingSecIDs = draining.incomingTransfers.compactMap { $0.value.isConcealed ? $0.key : nil }
            for id in drainingSecIDs {
                draining.incomingTransfers.removeValue(forKey: id)?.abortAndCleanup()
            }
            // E01 v0.1.11/v0.1.12 fix: Honor Server's bounded 3s drain window AND wait for local FIN completion!
            if !draining.isServerDraining && draining.remoteSendEnded && draining.localFINCompleted && draining.incomingTransfers.isEmpty {
                closeDrainingConnectionLocked(id: draining.id)
            }
        }

        guard let peer = activePeer else { return }
        var cancelIDs: [UUID] = []

        for item in peer.smallOutboundQueue where item.isConcealed {
            item.cleanup(completedNormally: false, failureReason: "已关闭密码跨机同步")
        }
        peer.smallOutboundQueue.removeAll { $0.isConcealed }
        for item in peer.largeOutboundQueue where item.isConcealed {
            item.cleanup(completedNormally: false, failureReason: "已关闭密码跨机同步")
        }
        peer.largeOutboundQueue.removeAll { $0.isConcealed }

        if let active = peer.activeSmallOutbound, active.isConcealed {
            cancelIDs.append(active.transferID)
            peer.activeSmallOutbound = nil
            active.cleanup(completedNormally: false, failureReason: "已关闭密码跨机同步")
        }
        if let active = peer.activeLargeOutbound, active.isConcealed {
            cancelIDs.append(active.transferID)
            peer.activeLargeOutbound = nil
            active.cleanup(completedNormally: false, failureReason: "已关闭密码跨机同步")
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
            // S0-A + F10 + N01: NEVER start listening/browsing/connecting on wake when pairingCode/identity/migration is locked
            guard self.ensureLinkReadyLocked() else { return }
            self.activateNetworkComponentsLocked(initialConnectDelay: 0.5)
        }
    }

    /// F14 + N03 + N01 fix: Distinguish hot-updatable trust/revocation policy changes from transport/credential restarts
    /// using EXACT UTF-8 pairing code byte comparison!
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
                guard self.ensureLinkReadyLocked() else { return }
                self.activateNetworkComponentsLocked(initialConnectDelay: 0.2)
            } else {
                // N01: If migration lock transitioned ON, tear down network components until resolved!
                if !self.ensureLinkReadyLocked() {
                    return
                }
                if !self.networkActive {
                    self.activateNetworkComponentsLocked(initialConnectDelay: 0.2)
                    return
                }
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
                // J01 fix: Revocation or strict-allowlist hot update MUST immediately close disallowed draining connections!
                for draining in Array(self.drainingReplacedConnections.values) {
                    if let remoteID = draining.session?.remoteIdentity.peerID,
                       !self.isPeerAllowedLocked(peerID: remoteID) {
                        self.closeDrainingConnectionLocked(id: draining.id)
                    }
                }
                self.pendingFileDropAcksDuringUpgrade.removeAll { !self.isPeerAllowedLocked(peerID: $0.peerID) }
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
            // S0-A + F10 + N01: manual reconnect MUST obey pairingCode, identity persistence, and migration gates
            guard self.ensureLinkReadyLocked() else { return }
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

    /// S0-09 + F21 + H02: `expectedPeerID` is REQUIRED and non-empty; propagates `capturedConcealedEpoch` into network queue
    /// and guarantees strict `.acceptedForSend` -> `.sentToWire` / `.rejected` callback ordering!
    public func sendClipboard(
        offer: ClipOfferPayload,
        source: TransferSource,
        expectedPeerID: String,
        capturedConcealedEpoch: UInt64? = nil,
        onResult: (@Sendable (ClipboardSendResult) -> Void)? = nil
    ) {
        // H02 fix: Freeze default concealed epoch SYNCHRONOUSLY at call time BEFORE async queue hop!
        let frozenConcealedEpoch: UInt64? = offer.isConcealed
            ? (capturedConcealedEpoch ?? concealedPolicy.captureIfAllowed())
            : nil

        queue.async { [weak self] in
            guard let self else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onResult?(.rejected("网络模块已释放"))
                return
            }
            guard self.hasValidPairingCode, self.effectiveLegacyMigrationLockLocked() == nil, self.deviceSigningKey != nil else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onResult?(.rejected("安全配置未就绪"))
                return
            }
            guard !expectedPeerID.isEmpty,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  !peer.localSendEnded,
                  let remotePeerID = peer.session?.remoteIdentity.peerID,
                  expectedPeerID == remotePeerID else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onResult?(.rejected("对端未连接、链路正在切换或设备已切换"))
                return
            }
            let effectiveEpoch: UInt64?
            if offer.isConcealed {
                guard let epoch = frozenConcealedEpoch,
                      self.concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                    if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                    onResult?(.rejected("已关闭密码跨机同步或策略已变更"))
                    return
                }
                effectiveEpoch = epoch
            } else {
                effectiveEpoch = nil
            }
            let totalAfter = saturatingAdd(self.totalOutboundBytesIncludingDeferredLocked(on: peer), source.byteCount)
            guard source.byteCount <= MacLinkConstants.maxArchiveWireBytes,
                  totalAfter <= MacLinkConstants.maxOutboundTotalBytes else {
                if case .file(let url, _, true) = source { try? FileManager.default.removeItem(at: url) }
                onResult?(.rejected("超出发送队列内存/体积预算"))
                return
            }

            let transfer = OutboundStreamingTransfer(
                kind: .clipboard(offer),
                source: source,
                offerHLC: self.clock.tick(),
                capturedConcealedEpoch: effectiveEpoch,
                onSendResult: onResult
            )
            // F07: Cancel unconfirmed upgrade probes; only attach to an awaiting probe whose replaced connection matches `activePeer`!
            self.cancelUnconfirmedUpgradeProbesLocked()
            if let probe = self.activeUpgradeProbeAwaitingConfirmLocked(),
               probe.upgradeReplacedConnectionID == peer.id,
               let txID = probe.upgradeTransactionID {
                self.deferredDuringUpgrade.append((transfer, expectedPeerID, txID))
                transfer.notifyAcceptedIfPending()
                return
            }
            self.enqueueOutboundTransferLocked(transfer, on: peer)
        }
    }

    public func sendClipboard(offer: ClipOfferPayload, data: Data, expectedPeerID: String, capturedConcealedEpoch: UInt64? = nil, onResult: (@Sendable (ClipboardSendResult) -> Void)? = nil) {
        sendClipboard(offer: offer, source: .inline(data), expectedPeerID: expectedPeerID, capturedConcealedEpoch: capturedConcealedEpoch, onResult: onResult)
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
                  self.effectiveLegacyMigrationLockLocked() == nil,
                  self.deviceSigningKey != nil,
                  !expectedPeerID.isEmpty,
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  !peer.localSendEnded,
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
            if let probe = self.activeUpgradeProbeAwaitingConfirmLocked(),
               probe.upgradeReplacedConnectionID == peer.id,
               let txID = probe.upgradeTransactionID {
                self.deferredDuringUpgrade.append((transfer, expectedPeerID, txID))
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

    @discardableResult
    private func enqueueOutboundTransferLocked(_ transfer: OutboundStreamingTransfer, on peer: ActivePeerConnection) -> Bool {
        if transfer.isLargeStream {
            guard peer.largeOutboundQueue.count < MacLinkConstants.maxQueuedLargeTransfers else {
                transfer.cleanup(completedNormally: false, failureReason: "大文件发送队列已满")
                return false
            }
            peer.largeOutboundQueue.append(transfer)
        } else {
            while peer.smallOutboundQueue.count >= MacLinkConstants.maxQueuedSmallTransfers {
                peer.smallOutboundQueue.removeFirst().cleanup(completedNormally: false, failureReason: "小消息队列已满被新任务挤出")
            }
            peer.smallOutboundQueue.append(transfer)
        }
        // F21 fix: Emit `.acceptedForSend` strictly BEFORE pumping so synchronous failure emits `.acceptedForSend` -> `.rejected` cleanly!
        transfer.notifyAcceptedIfPending()
        pumpOutboundLocked(on: peer)
        return true
    }

    /// F07 fix: Drains deferred transfers strictly for a specific upgrade transaction (or all on teardown).
    private func drainDeferredTransfersLocked(forTransactionID txID: UUID, onto peer: ActivePeerConnection?) {
        let matching = deferredDuringUpgrade.filter { $0.upgradeTransactionID == txID }
        guard !matching.isEmpty else { return }
        deferredDuringUpgrade.removeAll { $0.upgradeTransactionID == txID }
        deliverDeferredItemsLocked(matching, onto: peer)
    }

    private func drainAllDeferredTransfersLocked(onto peer: ActivePeerConnection?) {
        guard !deferredDuringUpgrade.isEmpty else { return }
        let items = deferredDuringUpgrade
        deferredDuringUpgrade.removeAll()
        deliverDeferredItemsLocked(items, onto: peer)
    }

    private func deliverDeferredItemsLocked(
        _ items: [(transfer: OutboundStreamingTransfer, expectedPeerID: String, upgradeTransactionID: UUID)],
        onto peer: ActivePeerConnection?
    ) {
        guard let peer, peer.handshakeCompleted, let remoteID = peer.session?.remoteIdentity.peerID else {
            for item in items {
                item.transfer.cleanup(completedNormally: false, failureReason: "链路升级期间连接断开")
            }
            return
        }
        for item in items {
            if item.expectedPeerID == remoteID {
                _ = enqueueOutboundTransferLocked(item.transfer, on: peer)
            } else {
                item.transfer.cleanup(completedNormally: false, failureReason: "链路切换后对端设备已变更")
            }
        }
    }

    /// S0-09 + F16 + J03: `targetPeerID` is REQUIRED and non-empty; payload length is bounded to `maxAckPayloadBytes`,
    /// and routing strictly verifies the authenticated peer identity & active authorization!
    public func sendFileDropAck(_ ack: FileDropAckPayload, targetPeerID: String) {
        queue.async { [weak self] in
            self?.sendFileDropAckLocked(ack, toPeerID: targetPeerID)
        }
    }

    /// J03 fix: Never blindly send an ACK to `activePeer ?? peerConn` across peers or onto a half-closed draining socket!
    /// Prefers writable `activePeer` authenticated as `expectedPeerID`, falling back to `preferredConnection` ONLY if it is
    /// still open, writable (`!localSendEnded`), and authenticated as the exact same `expectedPeerID`.
    private func sendFileDropAckLocked(
        _ ack: FileDropAckPayload,
        toPeerID expectedPeerID: String,
        preferredConnection: ActivePeerConnection? = nil
    ) {
        guard !expectedPeerID.isEmpty, isPeerAllowedLocked(peerID: expectedPeerID) else { return }
        let targetConn: ActivePeerConnection
        if let active = activePeer,
           active.handshakeCompleted,
           !active.isClosed,
           !active.localSendEnded,
           active.session?.remoteIdentity.peerID == expectedPeerID {
            targetConn = active
        } else if let preferred = preferredConnection,
                  preferred.handshakeCompleted,
                  !preferred.isClosed,
                  !preferred.localSendEnded,
                  preferred.session?.remoteIdentity.peerID == expectedPeerID {
            targetConn = preferred
        } else {
            // J03 v0.1.11 fix: Preserve ACKs produced during the microsecond FIN/promotion gap for the upgrading peer!
            let upgradingSamePeer = pendingByID.values.contains {
                ($0.awaitingUpgradeConfirmFromServer || $0.awaitingServerUpgradeFIN)
                    && !$0.isClosed
                    && $0.session?.remoteIdentity.peerID == expectedPeerID
            }
            if upgradingSamePeer && pendingFileDropAcksDuringUpgrade.count < 32 {
                pendingFileDropAcksDuringUpgrade.append((ack, expectedPeerID))
            }
            return
        }
        guard targetConn.session != nil else { return }
        // F16: Bound ACK message fields & encoded size so control queue can never be overwhelmed by an oversized ACK
        let boundedError = ack.errorMessage.map { String($0.prefix(MacLinkConstants.maxAckErrorLength)) }
        let boundedPath = ack.savedPath.map { String($0.prefix(MacLinkConstants.maxAckSavedPathLength)) }
        let safeAck = FileDropAckPayload(
            transferID: ack.transferID,
            succeeded: ack.succeeded,
            savedPath: boundedPath,
            errorMessage: boundedError
        )
        guard let payload = try? JSONEncoder().encode(safeAck),
              payload.count <= MacLinkConstants.maxAckPayloadBytes else { return }
        enqueueControlFrameLocked(type: .fileDropAck, payload: payload, on: targetConn)
    }

    private func sendCancelForPeerLocked(transferID: UUID, reason: String, targetPeerID: String, preferredConnection: ActivePeerConnection) {
        guard !targetPeerID.isEmpty, isPeerAllowedLocked(peerID: targetPeerID) else { return }
        if let active = activePeer,
           active.handshakeCompleted,
           !active.isClosed,
           !active.localSendEnded,
           active.session?.remoteIdentity.peerID == targetPeerID {
            sendCancelControlLocked(transferID: transferID, reason: reason, on: active)
        } else if !preferredConnection.isClosed && !preferredConnection.localSendEnded,
                  preferredConnection.session?.remoteIdentity.peerID == targetPeerID {
            sendCancelControlLocked(transferID: transferID, reason: reason, on: preferredConnection)
        }
    }

    public func sendPeerStatus(_ status: PeerStatusPayload) {
        queue.async { [weak self] in
            guard let self, let peer = self.activePeer, peer.handshakeCompleted,
                  let payload = try? JSONEncoder().encode(status) else { return }
            self.enqueueControlFrameLocked(type: .peerStatus, payload: payload, droppable: true, on: peer)
        }
    }

    /// Phase 2 (`0x80` controlReserved): Transmits an encrypted HID bridge payload over the active authenticated link.
    /// High-rate droppable events (mouse/touch/keepalive) are capped independently so critical ACK/cancel/exit frames never starve.
    public func sendControlBridgePayload(_ payload: Data, droppable: Bool, expectedPeerID: String) {
        guard !payload.isEmpty, payload.count <= MacLinkConstants.maxControlBridgePayloadBytes else { return }
        guard !expectedPeerID.isEmpty else { return }
        queue.async { [weak self] in
            guard let self,
                  self.isPeerAllowedLocked(peerID: expectedPeerID),
                  let peer = self.activePeer,
                  peer.handshakeCompleted,
                  !peer.isClosed,
                  !peer.localSendEnded,
                  peer.session?.remoteIdentity.peerID == expectedPeerID else { return }
            self.enqueueControlFrameLocked(type: .controlReserved, payload: payload, droppable: droppable, on: peer)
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

        // S0-A + F10 + N01: strictly block ALL network activation if pairingCode, identity key, or legacy migration is locked
        guard ensureLinkReadyLocked() else { return }
        activateNetworkComponentsLocked(initialConnectDelay: 0.4)
    }

    private func effectiveLegacyMigrationLockLocked() -> LegacyMigrationReason? {
        switch LegacyIdentityMigration.evaluate(
            trustedPeerIDs: config.trustedPeerIDs,
            revokedPeerIDs: config.revokedPeerIDs,
            requireTrustedPeersOnly: config.requireTrustedPeersOnly
        ) {
        case .locked(let reason):
            return reason
        case .unlocked:
            return config.legacyIdentityMigrationRequired ? .legacyRevokedPeers : nil
        }
    }

    private func ensureLinkReadyLocked() -> Bool {
        if let idErr = identityLockReason ?? (deviceSigningKey == nil ? "缺少已持久化的设备加密身份密钥，网络同步已锁定" : nil) {
            teardownNetworkComponentsLocked()
            notifyState(.error(idErr))
            return false
        }
        guard hasValidPairingCode else {
            teardownNetworkComponentsLocked()
            notifyState(.error("缺少有效配对码（或钥匙串未解锁），网络同步已锁定"))
            return false
        }
        if let migReason = effectiveLegacyMigrationLockLocked() {
            teardownNetworkComponentsLocked()
            switch migReason {
            case .legacyRevokedPeers:
                notifyState(.authFailed("检测到旧版设备吊销记录，请在「链路与设置」轮换配对码或显式解除锁定"))
            case .legacyStrictAllowlist:
                notifyState(.authFailed("严格白名单含旧版设备 ID，请在「链路与设置」完成迁移"))
            }
            return false
        }
        return true
    }

    private func activateNetworkComponentsLocked(initialConnectDelay: TimeInterval) {
        guard isRunning, !isSleeping, hasValidPairingCode, deviceSigningKey != nil, effectiveLegacyMigrationLockLocked() == nil else { return }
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
        drainAllDeferredTransfersLocked(onto: nil)
        pendingFileDropAcksDuringUpgrade.removeAll()
        cancelAllPendingLocked()
        closeAllDrainingConnectionsLocked()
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
        guard effectiveLegacyMigrationLockLocked() == nil else { return false }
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
            if activePeer == nil {
                notifyState(.error("无效监听端口 \(config.listenPort)"))
            }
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

            if enableBonjour {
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
            }

            newListener.stateUpdateHandler = { [weak self] state in
                guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
                switch state {
                case .ready:
                    if self.activePeer == nil && !self.shouldPreserveAuthFailedBannerLocked() {
                        self.notifyState(.listening)
                    }
                case .failed(let err):
                    if self.activePeer == nil {
                        self.notifyState(.error("监听断开，正在自动恢复: \(err.localizedDescription)"))
                    }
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
            if activePeer == nil {
                notifyState(.error("监听创建失败，3 秒后重试: \(error.localizedDescription)"))
            }
            queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                guard let self, self.isRunning, self.networkActive, !self.isSleeping, self.generation == currentGen else { return }
                self.startListenerLocked()
            }
        }
    }

    private func startBrowserLocked() {
        guard hasValidPairingCode, enableBonjour else { return }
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
            if self.activePeer == nil && !self.hasPendingOutboundDialLocked() {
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
            // F13 fix: unrelated pending inbound handshakes MUST NOT block outbound reconnect!
            if self.activePeer == nil && !self.hasPendingOutboundDialLocked() {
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
            if self.activePeer == nil && !self.hasPendingOutboundDialLocked() && self.activeUpgradeProbeAwaitingConfirmLocked() == nil {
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
                upgradeReplacedConnectionID: active.id,
                upgradeTransactionID: UUID()
            )
        } else if let matchingPeer = discoveredPeers[activePeerID] {
            _ = dialOutboundLocked(
                endpoint: matchingPeer.endpoint,
                label: matchingPeer.name,
                targetKey: "upgrade-bonjour:\(activePeerID):\(best.name)",
                requiredInterfaceName: best.name,
                isUpgradeProbe: true,
                upgradeExpectedPeerID: activePeerID,
                upgradeReplacedConnectionID: active.id,
                upgradeTransactionID: UUID()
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
            if let txID = probe.upgradeTransactionID {
                drainDeferredTransfersLocked(forTransactionID: txID, onto: activePeer)
            }
        }
    }

    private func activeUpgradeProbeAwaitingConfirmLocked(excluding excludedID: UUID? = nil) -> ActivePeerConnection? {
        let currentActiveID = activePeer?.id
        return pendingByID.values.first { probe in
            probe.id != excludedID
                && probe.isUpgradeProbe
                && probe.awaitingUpgradeConfirmFromServer
                && !probe.isClosed
                && (currentActiveID == nil || probe.upgradeReplacedConnectionID == currentActiveID)
        }
    }

    private func activeUpgradeAwaitingAnySideLocked(excluding excludedID: UUID? = nil) -> ActivePeerConnection? {
        if let clientProbe = activeUpgradeProbeAwaitingConfirmLocked(excluding: excludedID) {
            return clientProbe
        }
        return pendingByID.values.first {
            $0.id != excludedID && $0.awaitingServerUpgradeFIN && !$0.isClosed
        }
    }

    /// S2-3 v0.1.12: Remove queued fileDrop ACKs whose peer no longer has any live upgrade transaction awaiting completion.
    private func pruneOrphanedPendingFileDropAcksLocked() {
        guard !pendingFileDropAcksDuringUpgrade.isEmpty else { return }
        pendingFileDropAcksDuringUpgrade.removeAll { item in
            !pendingByID.values.contains {
                ($0.awaitingUpgradeConfirmFromServer || $0.awaitingServerUpgradeFIN)
                    && !$0.isClosed
                    && $0.session?.remoteIdentity.peerID == item.peerID
            }
        }
    }

    /// S2-2 v0.1.12: Shared arbitration predicate verified strictly BEFORE transmitting reverse `handshakeConfirm`.
    private func canPromoteConfirmedUpgradeLocked(
        peerConn: ActivePeerConnection,
        peerID: String,
        expectedExistingID: UUID?
    ) -> Bool {
        guard isPeerAllowedLocked(peerID: peerID) else { return false }
        guard activeUpgradeAwaitingAnySideLocked(excluding: peerConn.id) == nil else { return false }
        let hasOtherPeerDrainingInbound = drainingReplacedConnections.values.contains {
            $0.session?.remoteIdentity.peerID != peerID && !$0.incomingTransfers.isEmpty
        }
        guard !hasOtherPeerDrainingInbound else { return false }
        if let active = activePeer {
            guard let expectedExistingID,
                  active.id == expectedExistingID,
                  active.session?.remoteIdentity.peerID == peerID else {
                return false
            }
        }
        return true
    }

    /// E01-B v0.1.12: When a server-side upgrade probe fails/expires while `activePeer` already sent TCP write-side FIN,
    /// immediately retire/drop the half-closed `activePeer` so it cannot linger as a green-light zombie connection.
    @discardableResult
    private func retireOrDropHalfClosedReplacedActivePeerLocked(
        replacedID: UUID,
        reason: String,
        forceDrop: Bool
    ) -> Bool {
        guard let active = activePeer, active.id == replacedID, active.localSendEnded else {
            return false
        }
        let remoteAllowed = active.session.map { isPeerAllowedLocked(peerID: $0.remoteIdentity.peerID) } ?? false
        if forceDrop || !isRunning || !networkActive || isSleeping || !remoteAllowed {
            dropConnectionLocked(active, reason: reason)
            return true
        }
        activePeer = nil
        syncActiveSummaryLocked()
        retireReplacedConnectionForDrainLocked(active, isServerSide: true)
        drainAllDeferredTransfersLocked(onto: nil)
        if shouldPreserveAuthFailedBannerLocked() {
            notifyState(.authFailed("配对校验失败或设备未授权，请核对配对码与信任列表"))
        } else {
            notifyState(.listening)
        }
        let delay = backoffSteps[min(reconnectBackoffIndex, backoffSteps.count - 1)]
        reconnectBackoffIndex = min(reconnectBackoffIndex + 1, backoffSteps.count - 1)
        scheduleReconnectAttemptLocked(delay: delay)
        return true
    }

    private func hasPendingOutboundDialLocked() -> Bool {
        pendingByID.values.contains { !$0.targetKey.hasPrefix("inbound:") }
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
        guard isRunning, networkActive, !isSleeping, hasValidPairingCode, deviceSigningKey != nil, effectiveLegacyMigrationLockLocked() == nil, activePeer == nil, !hasPendingOutboundDialLocked(), activeUpgradeProbeAwaitingConfirmLocked() == nil else { return }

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

        let now = Date()
        pruneExpiredCooldownsLocked(now: now)

        let manualHost = config.manualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !manualHost.isEmpty, let port = NWEndpoint.Port(rawValue: config.manualPeerPort) {
            let targetKey = "manual:\(manualHost):\(config.manualPeerPort)"
            // F13 fix: Respect target cooldown on manual direct target too (manual reconnectNow() clears cooldowns first!)
            if let until = failedTargetCooldownUntil[targetKey], until > now {
                let wait = max(0.5, until.timeIntervalSince(now))
                scheduleReconnectAttemptLocked(delay: min(wait, 15.0))
                return
            }
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(manualHost), port: port)
            _ = dialOutboundLocked(
                endpoint: endpoint,
                label: "\(manualHost):\(config.manualPeerPort)",
                targetKey: targetKey,
                requiredInterfaceName: explicitPin,
                isUpgradeProbe: false,
                upgradeExpectedPeerID: nil,
                upgradeReplacedConnectionID: nil,
                upgradeTransactionID: nil
            )
            return
        }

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
                upgradeReplacedConnectionID: nil,
                upgradeTransactionID: nil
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
        upgradeReplacedConnectionID: UUID?,
        upgradeTransactionID: UUID?
    ) -> Bool {
        guard hasValidPairingCode, deviceSigningKey != nil, effectiveLegacyMigrationLockLocked() == nil else { return false }
        guard !pendingTargetKeys.contains(targetKey), !authFailedTargetKeys.contains(targetKey) else { return false }
        if !isUpgradeProbe, let until = failedTargetCooldownUntil[targetKey], until > Date() {
            return false
        }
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
            upgradeTransactionID: upgradeTransactionID,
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
                // macOS NWConnection can emit `.failed(ENETDOWN)` via stateUpdateHandler on duplex close
                // before `receive()` drains trailing pre-FIN frames; let `receiveLoopLocked` + bounded drain timers finish cleanly.
                if self.drainingReplacedConnections[peerConn.id] != nil {
                    break
                }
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
        guard hasValidPairingCode, let signingKey = deviceSigningKey else {
            dropConnectionLocked(peerConn, reason: "缺少有效配对码或设备身份密钥")
            return
        }
        do {
            let (initMsg, privKey) = try PairingCrypto.makeClientInit(
                identity: localIdentity,
                pairingCode: config.pairingCode,
                signingKey: signingKey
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
                peerConn.remoteSendEnded = true
                if let draining = drainingReplacedConnections[peerConn.id] {
                    // E01 / E01-A fix: Abort incomplete inbound transfers immediately when remote FIN arrives;
                    // keep server-side draining connections open until bounded timer, and keep client-side draining
                    // connections open until our own write-side FIN `.contentProcessed` finishes (no premature TCP RST)!
                    for (_, rx) in peerConn.incomingTransfers { rx.abortAndCleanup() }
                    peerConn.incomingTransfers.removeAll()
                    if !draining.isServerDraining && draining.localFINCompleted {
                        closeDrainingConnectionLocked(id: draining.id)
                    }
                    return
                }
                // E01-A v0.1.12 fix: If old link FIN arrives on Client before P's reverse confirm, abort
                // incomplete inbound transfers and retire into `drainingReplacedConnections` (strong ref + 3s timer)
                // so our write-side FIN flushes and `connection.cancel()` is guaranteed to execute.
                if activePeer?.id == peerConn.id,
                   let liveProbe = activeUpgradeProbeAwaitingConfirmLocked(),
                   liveProbe.upgradeReplacedConnectionID == peerConn.id {
                    for (_, rx) in peerConn.incomingTransfers { rx.abortAndCleanup() }
                    peerConn.incomingTransfers.removeAll()
                    activePeer = nil
                    syncActiveSummaryLocked()
                    retireReplacedConnectionForDrainLocked(peerConn, isServerSide: false)
                    return
                }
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
        guard hasValidPairingCode, let signingKey = deviceSigningKey, effectiveLegacyMigrationLockLocked() == nil else {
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
                serverSigningKey: signingKey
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
                pairingCode: config.pairingCode
            )
            peerConn.clientPrivateKey = nil
            peerConn.session = session

            let confirm = HandshakeConfirmPayload(
                peerID: localIdentity.peerID,
                isUpgradeProbe: peerConn.isUpgradeProbe ? true : nil,
                upgradeID: peerConn.upgradeTransactionID
            )
            let confirmBytes = try JSONEncoder().encode(confirm)
            let encFrame = WireFrame(type: .handshakeConfirm, hlc: clock.tick(), payload: confirmBytes)
            let encBody = try session.encrypt(encFrame)
            let wire = try FrameCodec.encodeWirePacket(body: encBody)
            sendRawLocked(wire, on: peerConn, completion: nil)

            peerConn.handshakeCompleted = true
            if peerConn.isUpgradeProbe {
                // F07 + F08: Keep old activePeer intact until server sends matching encrypted reverse handshakeConfirm!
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
        let wasUpgradeWaiter = peerConn.isUpgradeProbe || peerConn.awaitingUpgradeConfirmFromServer || peerConn.awaitingServerUpgradeFIN
        pendingByID.removeValue(forKey: peerConn.id)
        pendingTargetKeys.remove(peerConn.targetKey)
        updateInterfaceMetadataLocked(for: peerConn)

        guard let newRemote = peerConn.session?.remoteIdentity.peerID,
              isPeerAllowedLocked(peerID: newRemote) else {
            peerConn.cleanupAllTransfers()
            peerConn.connection.stateUpdateHandler = nil
            peerConn.connection.viabilityUpdateHandler = nil
            peerConn.connection.cancel()
            if wasUpgradeWaiter { pruneOrphanedPendingFileDropAcksLocked() }
            if let txID = peerConn.upgradeTransactionID {
                drainDeferredTransfersLocked(forTransactionID: txID, onto: activePeer)
            }
            return false
        }

        // F07 + E01 fix: Check BOTH client-side upgrade-probe lock AND server-side FIN-wait transaction lock
        // BEFORE `if let existing = activePeer`!
        if confirmedUpgradeExistingID == nil,
           let awaitingProbe = activeUpgradeAwaitingAnySideLocked(),
           awaitingProbe.id != peerConn.id {
            rejectedOrdinaryDuringUpgradeCount += 1
            peerConn.cleanupAllTransfers()
            peerConn.connection.stateUpdateHandler = nil
            peerConn.connection.viabilityUpdateHandler = nil
            peerConn.connection.cancel()
            if wasUpgradeWaiter { pruneOrphanedPendingFileDropAcksLocked() }
            return false
        }

        // J03 v0.1.11 fix: Check draining inbound transfers from OTHER peers even when `activePeer == nil`!
        if confirmedUpgradeExistingID == nil,
           drainingReplacedConnections.values.contains(where: {
               $0.session?.remoteIdentity.peerID != newRemote && !$0.incomingTransfers.isEmpty
           }) {
            peerConn.cleanupAllTransfers()
            peerConn.connection.stateUpdateHandler = nil
            peerConn.connection.viabilityUpdateHandler = nil
            peerConn.connection.cancel()
            if wasUpgradeWaiter { pruneOrphanedPendingFileDropAcksLocked() }
            return false
        }

        if let existing = activePeer, existing.id != peerConn.id {
            let existingRemote = existing.session?.remoteIdentity.peerID

            if let expectedExistingID = confirmedUpgradeExistingID {
                // F07 + E01 fix: Server-authoritative upgrade ONLY swaps the exact original connection for the SAME peerID!
                // Never creates split-brain: BOTH sides promote `peerConn` while gracefully draining any remaining
                // in-flight inbound bytes on `existing` in read-only `drainingReplacedConnections`!
                guard existing.id == expectedExistingID,
                      existingRemote == newRemote else {
                    peerConn.cleanupAllTransfers()
                    peerConn.connection.stateUpdateHandler = nil
                    peerConn.connection.viabilityUpdateHandler = nil
                    peerConn.connection.cancel()
                    if wasUpgradeWaiter { pruneOrphanedPendingFileDropAcksLocked() }
                    if let txID = peerConn.upgradeTransactionID {
                        drainDeferredTransfersLocked(forTransactionID: txID, onto: activePeer)
                    }
                    return false
                }
                retireReplacedConnectionForDrainLocked(existing, isServerSide: (peerConn.role == .server))
            } else {
                // S1-05 + J03: NEVER tear down an active transfer on existing connection OR switch peers while another peer still drains inbound transfers!
                let hasDrainingFromOtherPeer = drainingReplacedConnections.values.contains {
                    $0.session?.remoteIdentity.peerID != newRemote && !$0.incomingTransfers.isEmpty
                }
                if existing.hasActiveTransfers || hasDrainingFromOtherPeer {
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
        peerConn.acceptedPauseGen = clipboardPauseGeneration
        peerConn.acceptedConcealedDisableGen = concealedDisableGeneration
        reconnectBackoffIndex = 0
        syncActiveSummaryLocked()
        notifyActiveStateLocked(peerConn)
        // J03 v0.1.11/v0.1.12 fix: Flush any ACKs queued during the microsecond FIN/promotion gap strictly to the matching authenticated peer,
        // then prune any orphaned ACKs that no longer have a live upgrading connection!
        if !pendingFileDropAcksDuringUpgrade.isEmpty {
            let matching = pendingFileDropAcksDuringUpgrade.filter { $0.peerID == newRemote }
            pendingFileDropAcksDuringUpgrade.removeAll { $0.peerID == newRemote }
            for item in matching {
                sendFileDropAckLocked(item.ack, toPeerID: item.peerID)
            }
            pruneOrphanedPendingFileDropAcksLocked()
        }
        // F07 fix: Drain deferred transfers owned by this promoted upgrade transaction (Gap A & normal upgrade)!
        if let txID = peerConn.upgradeTransactionID {
            drainDeferredTransfersLocked(forTransactionID: txID, onto: peerConn)
        }
        sendPingAndSweepStaleTransfersLocked()
        return true
    }

    // MARK: - Encrypted Frame Dispatch

    private func handleEncryptedFrameLocked(_ frame: WireFrame, on peerConn: ActivePeerConnection) throws {
        // S1-12: strictly block ANY business frame before handshakeConfirm completes
        if peerConn.awaitingServerUpgradeFIN {
            return
        }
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

            if confirm.isUpgradeProbe == true {
                guard let upgradeID = confirm.upgradeID else {
                    throw MacLinkError.authenticationFailed
                }
                let existing = activePeer
                let canAcceptUpgrade: Bool
                let expectedExistingID: UUID?
                let noOtherUpgradeAwaiting = (activeUpgradeAwaitingAnySideLocked(excluding: peerConn.id) == nil)
                let noOtherPeerDrainingInbound = !drainingReplacedConnections.values.contains {
                    $0.session?.remoteIdentity.peerID != confirm.peerID && !$0.incomingTransfers.isEmpty
                }
                if let existing, existing.id != peerConn.id {
                    updateInterfaceMetadataLocked(for: peerConn)
                    // F07 + E01 + S2-2: Only accept upgrade if existing is same peer, completely idle (including queued control frames),
                    // no other upgrade transaction is awaiting confirm/FIN, no other peer drains inbound transfers, and new link is strictly better!
                    canAcceptUpgrade = (!existing.hasActiveTransfers)
                        && !existing.controlSendInFlight
                        && existing.controlSendQueue.isEmpty
                        && !existing.localSendEnded
                        && noOtherUpgradeAwaiting
                        && noOtherPeerDrainingInbound
                        && (existing.session?.remoteIdentity.peerID == confirm.peerID)
                        && (peerConn.linkTier < existing.linkTier)
                    expectedExistingID = existing.id
                } else {
                    // S2-2 v0.1.12 fix: Verify arbitration invariants BEFORE sending reverse confirm even when `activePeer == nil`!
                    canAcceptUpgrade = noOtherUpgradeAwaiting && noOtherPeerDrainingInbound
                    expectedExistingID = nil
                }
                guard canAcceptUpgrade else {
                    peerConn.cleanupAllTransfers()
                    peerConn.connection.stateUpdateHandler = nil
                    peerConn.connection.viabilityUpdateHandler = nil
                    peerConn.connection.cancel()
                    pendingByID.removeValue(forKey: peerConn.id)
                    pendingTargetKeys.remove(peerConn.targetKey)
                    pruneOrphanedPendingFileDropAcksLocked()
                    return
                }
                let ackConfirm = HandshakeConfirmPayload(
                    peerID: localIdentity.peerID,
                    isUpgradeProbe: true,
                    upgradeID: upgradeID
                )
                let ackBytes = try JSONEncoder().encode(ackConfirm)
                let ackFrame = WireFrame(type: .handshakeConfirm, hlc: clock.tick(), payload: ackBytes)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(ackFrame))
                if let existing, let expectedExistingID, existing.id == expectedExistingID {
                    // E01-B + S2-2 v0.1.12 fix: Hold explicit transaction lock (`awaitingServerUpgradeFIN = true`),
                    // record `awaitingFINReplacedConnectionID` so probe failure/timeout never leaves a zombie half-closed `activePeer`,
                    // and re-verify arbitration invariants strictly BEFORE transmitting reverse `handshakeConfirm`.
                    let origExistingID = existing.id
                    peerConn.awaitingServerUpgradeFIN = true
                    peerConn.awaitingFINReplacedConnectionID = origExistingID
                    sendHalfCloseFINLocked(on: existing) { [weak self, weak peerConn, weak existing] finError in
                        guard let self, let peerConn else { return }
                        self.completeServerUpgradeFINLocked(
                            peerConn: peerConn,
                            origExistingID: origExistingID,
                            expectedExistingID: expectedExistingID,
                            confirmPeerID: confirm.peerID,
                            wire: wire,
                            existing: existing,
                            finError: finError
                        )
                    }
                } else {
                    guard canPromoteConfirmedUpgradeLocked(peerConn: peerConn, peerID: confirm.peerID, expectedExistingID: expectedExistingID) else {
                        dropConnectionLocked(peerConn, reason: "升级事务冲突")
                        return
                    }
                    peerConn.handshakeCompleted = true
                    peerConn.handshakeDeadlineTimer?.cancel()
                    peerConn.handshakeDeadlineTimer = nil
                    sendRawLocked(wire, on: peerConn, completion: nil)
                    _ = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: expectedExistingID)
                }
                return
            }

            peerConn.handshakeCompleted = true
            peerConn.handshakeDeadlineTimer?.cancel()
            peerConn.handshakeDeadlineTimer = nil
            _ = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: nil)
            return
        }

        // F07 + F08 fix: Protocol v3 strictly requires matching encrypted reverse `handshakeConfirm` with exact `upgradeID`!
        // Legacy v0.1.3 business-frame fallback has been removed.
        if peerConn.role == .client && peerConn.awaitingUpgradeConfirmFromServer {
            guard frame.type == .handshakeConfirm else {
                throw MacLinkError.invalidPayload("Expected encrypted upgrade handshakeConfirm, got \(frame.type)")
            }
            let confirm = try JSONDecoder().decode(HandshakeConfirmPayload.self, from: frame.payload)
            guard confirm.protocolVersion == MacLinkConstants.protocolVersion,
                  confirm.isUpgradeProbe == true,
                  confirm.upgradeID != nil,
                  confirm.upgradeID == peerConn.upgradeTransactionID,
                  confirm.peerID == peerConn.session?.remoteIdentity.peerID,
                  isPeerAllowedLocked(peerID: confirm.peerID) else {
                throw MacLinkError.authenticationFailed
            }
            peerConn.awaitingUpgradeConfirmFromServer = false
            peerConn.handshakeDeadlineTimer?.cancel()
            peerConn.handshakeDeadlineTimer = nil
            _ = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: peerConn.upgradeReplacedConnectionID)
            return
        }

        // S1-05 + E01: Ignore business frames on non-active connections EXCEPT pre-FIN drain frames
        // (and pre-cutoff offers submitted before the peer's write-side FIN!) on a gracefully draining replaced connection.
        let isDraining = (drainingReplacedConnections[peerConn.id] != nil)
        guard activePeer?.id == peerConn.id || isDraining else {
            return
        }
        if isDraining {
            guard !peerConn.remoteSendEnded else { return }
            switch frame.type {
            case .clipChunk, .clipCommit, .transferCancel, .fileDropAck:
                break
            case .clipOffer, .fileDropOffer:
                guard Date() < peerConn.drainOfferCutoffAt else { return }
            default:
                return
            }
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
            guard isPeerAllowedLocked(peerID: authedPeerID) else {
                if isDraining { closeDrainingConnectionLocked(id: peerConn.id) }
                return
            }
            guard offer.originPeerID == authedPeerID else { return }
            if isDraining {
                guard !peerConn.rejectClipboardDuringDrain else { return }
                if offer.isConcealed && peerConn.rejectConcealedDuringDrain { return }
            }
            let capturedEpoch: UInt64?
            if offer.isConcealed {
                guard offer.kind != .files, let epoch = concealedPolicy.captureIfAllowed() else {
                    sendCancelForPeerLocked(transferID: offer.transferID, reason: "concealed_rejected", targetPeerID: authedPeerID, preferredConnection: peerConn)
                    return
                }
                capturedEpoch = epoch
            } else {
                capturedEpoch = nil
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
            // J02 fix: Enforce global inbound transfer count & resource budgets across active + draining + delivered leases!
            guard offer.totalBytes <= limit, totalGlobalInboundTransferCountLocked() < 6 else { return }
            if diskBacked {
                guard let readyBytes = readyDirectoryBytes() else {
                    sendCancelForPeerLocked(transferID: offer.transferID, reason: "disk_budget_unreadable", targetPeerID: authedPeerID, preferredConnection: peerConn)
                    return
                }
                let usedDisk = totalGlobalInboundDiskBytesLocked(readyBytes: readyBytes)
                guard saturatingAdd(usedDisk, offer.totalBytes) <= MacLinkConstants.maxInboundDiskBytes else {
                    sendCancelForPeerLocked(transferID: offer.transferID, reason: "disk_budget_exceeded", targetPeerID: authedPeerID, preferredConnection: peerConn)
                    return
                }
            } else {
                let usedMem = totalGlobalInboundMemoryBytesLocked()
                guard saturatingAdd(usedMem, offer.totalBytes) <= MacLinkConstants.maxInboundMemoryBytes else {
                    sendCancelForPeerLocked(transferID: offer.transferID, reason: "memory_budget_exceeded", targetPeerID: authedPeerID, preferredConnection: peerConn)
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
                tempDirectory: rxPartDir,
                capturedConcealedEpoch: capturedEpoch
            ) {
                peerConn.incomingTransfers[offer.transferID] = rx
            }

        case .fileDropOffer:
            guard let offer = try? JSONDecoder().decode(FileDropOfferPayload.self, from: frame.payload),
                  let authedPeerID = peerConn.session?.remoteIdentity.peerID else { return }
            guard isPeerAllowedLocked(peerID: authedPeerID) else {
                if isDraining { closeDrainingConnectionLocked(id: peerConn.id) }
                return
            }
            guard offer.originPeerID == authedPeerID else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "发送方身份校验不一致"), toPeerID: authedPeerID, preferredConnection: peerConn)
                return
            }
            guard peerConn.incomingTransfers[offer.transferID] == nil else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "重复的传输 ID"), toPeerID: authedPeerID, preferredConnection: peerConn)
                return
            }
            guard let readyBytes = readyDirectoryBytes() else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "无法核验接收缓存目录磁盘预算"), toPeerID: authedPeerID, preferredConnection: peerConn)
                return
            }
            let usedDisk = totalGlobalInboundDiskBytesLocked(readyBytes: readyBytes)
            guard offer.totalBytes <= MacLinkConstants.maxArchiveWireBytes,
                  totalGlobalInboundTransferCountLocked() < 6,
                  saturatingAdd(usedDisk, offer.totalBytes) <= MacLinkConstants.maxInboundDiskBytes else {
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: "文件超过体积限制或接收磁盘预算已满"), toPeerID: authedPeerID, preferredConnection: peerConn)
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
                sendFileDropAckLocked(FileDropAckPayload(transferID: offer.transferID, succeeded: false, errorMessage: error.localizedDescription), toPeerID: authedPeerID, preferredConnection: peerConn)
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
                if case .fileDrop(let dropOffer) = rx.kind,
                   let authedPeerID = peerConn.session?.remoteIdentity.peerID {
                    sendFileDropAckLocked(FileDropAckPayload(transferID: dropOffer.transferID, succeeded: false, errorMessage: error.localizedDescription), toPeerID: authedPeerID, preferredConnection: peerConn)
                }
            }
            if isDraining && !peerConn.isServerDraining && peerConn.remoteSendEnded && peerConn.incomingTransfers.isEmpty {
                closeDrainingConnectionLocked(id: peerConn.id)
            }

        case .clipCommit:
            guard let commit = try? JSONDecoder().decode(ClipCommitPayload.self, from: frame.payload) else { return }
            finalizeIncomingTransferLocked(transferID: commit.transferID, commitSHA: commit.sha256, on: peerConn)
            if isDraining && !peerConn.isServerDraining && peerConn.remoteSendEnded && peerConn.incomingTransfers.isEmpty {
                closeDrainingConnectionLocked(id: peerConn.id)
            }

        case .windowCredit:
            break

        case .transferCancel:
            // F04 fix: cancel BOTH matching inbound AND matching outbound (active slots + queues + deferred)!
            if let cancel = try? JSONDecoder().decode(TransferCancelPayload.self, from: frame.payload) {
                if isDraining {
                    peerConn.incomingTransfers.removeValue(forKey: cancel.transferID)?.abortAndCleanup()
                    if !peerConn.isServerDraining && peerConn.remoteSendEnded && peerConn.incomingTransfers.isEmpty {
                        closeDrainingConnectionLocked(id: peerConn.id)
                    }
                } else {
                    handleRemoteTransferCancelLocked(transferID: cancel.transferID, on: peerConn)
                }
            }

        case .fileDropAck:
            // F16 fix: Enforce strict inbound ACK payload byte size & decoded field lengths!
            guard frame.payload.count <= MacLinkConstants.maxAckPayloadBytes,
                  let ack = try? JSONDecoder().decode(FileDropAckPayload.self, from: frame.payload),
                  (ack.errorMessage?.count ?? 0) <= MacLinkConstants.maxAckErrorLength,
                  (ack.savedPath?.count ?? 0) <= MacLinkConstants.maxAckSavedPathLength else {
                return
            }
            delegate?.linkManager(self, didReceiveFileDropAck: ack)
            // N07 fix: Negative ACK immediately aborts matching outbound fileDrop so sender stops wasting bandwidth/large slot!
            if !ack.succeeded {
                abortOutboundFileDropOnNegativeAckLocked(transferID: ack.transferID, on: peerConn)
            }

        case .peerStatus:
            guard !isDraining,
                  frame.payload.count <= MacLinkConstants.maxPeerStatusPayloadBytes,
                  let authedPeerID = peerConn.session?.remoteIdentity.peerID,
                  isPeerAllowedLocked(peerID: authedPeerID),
                  let status = try? JSONDecoder().decode(PeerStatusPayload.self, from: frame.payload),
                  status.interfaceName.count <= MacLinkConstants.maxPeerStatusStringLength,
                  (status.wifiBandWarning?.count ?? 0) <= MacLinkConstants.maxPeerStatusStringLength,
                  (status.bridgeCapability?.firmwareVersion.count ?? 0) <= MacLinkConstants.maxBridgeFirmwareVersionLength else {
                return
            }
            delegate?.linkManager(self, didReceivePeerStatus: status, fromPeerID: authedPeerID)

        case .controlReserved:
            guard !isDraining,
                  let authedPeerID = peerConn.session?.remoteIdentity.peerID,
                  isPeerAllowedLocked(peerID: authedPeerID),
                  frame.payload.count <= MacLinkConstants.maxControlBridgePayloadBytes else {
                return
            }
            delegate?.linkManager(self, didReceiveControlBridgePayload: frame.payload, fromPeerID: authedPeerID)

        case .handshakeInit, .handshakeAccept:
            break
        }
    }

    private func abortOutboundFileDropOnNegativeAckLocked(transferID: UUID, on peerConn: ActivePeerConnection) {
        func matchesFileDrop(_ transfer: OutboundStreamingTransfer) -> Bool {
            if case .fileDrop = transfer.kind, transfer.transferID == transferID {
                return true
            }
            return false
        }
        for item in deferredDuringUpgrade where matchesFileDrop(item.transfer) {
            item.transfer.cleanup(completedNormally: false, suppressCallbacks: true)
        }
        deferredDuringUpgrade.removeAll { matchesFileDrop($0.transfer) }

        for item in peerConn.largeOutboundQueue where matchesFileDrop(item) {
            item.cleanup(completedNormally: false, suppressCallbacks: true)
        }
        peerConn.largeOutboundQueue.removeAll { matchesFileDrop($0) }

        if let activeLarge = peerConn.activeLargeOutbound, matchesFileDrop(activeLarge) {
            peerConn.activeLargeOutbound = nil
            activeLarge.cleanup(completedNormally: false, suppressCallbacks: true)
            pumpOutboundLocked(on: peerConn)
        }
    }

    private func handleRemoteTransferCancelLocked(transferID: UUID, on peerConn: ActivePeerConnection) {
        peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()

        for item in deferredDuringUpgrade where item.transfer.transferID == transferID {
            item.transfer.cleanup(completedNormally: false, failureReason: "对端已取消接收")
        }
        deferredDuringUpgrade.removeAll { $0.transfer.transferID == transferID }

        for item in peerConn.smallOutboundQueue where item.transferID == transferID {
            item.cleanup(completedNormally: false, failureReason: "对端已取消接收")
        }
        peerConn.smallOutboundQueue.removeAll { $0.transferID == transferID }

        for item in peerConn.largeOutboundQueue where item.transferID == transferID {
            item.cleanup(completedNormally: false, failureReason: "对端已取消接收")
        }
        peerConn.largeOutboundQueue.removeAll { $0.transferID == transferID }

        var clearedActive = false
        if let activeSmall = peerConn.activeSmallOutbound, activeSmall.transferID == transferID {
            peerConn.activeSmallOutbound = nil
            activeSmall.cleanup(completedNormally: false, failureReason: "对端已取消接收")
            clearedActive = true
        }
        if let activeLarge = peerConn.activeLargeOutbound, activeLarge.transferID == transferID {
            peerConn.activeLargeOutbound = nil
            activeLarge.cleanup(completedNormally: false, failureReason: "对端已取消接收")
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
        // J01 fix: Re-verify live peer authorization & drain pause flags immediately before delivering ANY finalized payload!
        guard isPeerAllowedLocked(peerID: authedPeerID) else {
            peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
            if drainingReplacedConnections[peerConn.id] != nil {
                closeDrainingConnectionLocked(id: peerConn.id)
            }
            return
        }
        if drainingReplacedConnections[peerConn.id] != nil && rx.isClipboard && peerConn.rejectClipboardDuringDrain {
            peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
            return
        }
        // N06 fix: Re-verify the exact concealed policy epoch captured when the offer arrived!
        if rx.isConcealed {
            guard let epoch = rx.capturedConcealedEpoch, concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
                return
            }
        }
        do {
            let source = try rx.finalize(commitSHA256: commitSHA, readyDirectory: rxReadyDir)
            // F06 + F12 fix: Acquire memory/ready-file lease BEFORE removing from `incomingTransfers`!
            let memLease: PayloadMemoryLease?
            let fileLease: PayloadMemoryLease?
            switch source {
            case .inline(let data):
                memLease = acquireInboundMemoryLease(bytes: UInt64(data.count))
                fileLease = nil
            case .file(let url, _, _):
                memLease = nil
                fileLease = registerReadyFileLease(for: url)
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
                        memoryLease: memLease,
                        readyFileLease: fileLease,
                        capturedConcealedEpoch: rx.capturedConcealedEpoch
                    )
                )
            case .fileDrop(let offer):
                memLease?.release()
                if case .file(let url, _, _) = source {
                    delegate?.linkManager(
                        self,
                        didReceiveFileDrop: ReceivedFileDrop(
                            offer: offer,
                            archiveURL: url,
                            authenticatedPeerID: authedPeerID,
                            readyFileLease: fileLease
                        )
                    )
                } else {
                    fileLease?.release()
                }
            }
        } catch {
            peerConn.incomingTransfers.removeValue(forKey: transferID)?.abortAndCleanup()
            if case .fileDrop(let dropOffer) = rx.kind {
                sendFileDropAckLocked(FileDropAckPayload(transferID: dropOffer.transferID, succeeded: false, errorMessage: error.localizedDescription), toPeerID: authedPeerID, preferredConnection: peerConn)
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

    private static func isUrgentBridgeLifecyclePayload(_ payload: Data) -> Bool {
        guard payload.count >= 2 else { return false }
        let base = payload.startIndex
        let op = payload[base + 1]
        if op == 0x01 || op == 0x02 || op == 0x03 || op == 0x20 {
            return true
        }
        // Non-droppable multiTouch lift/release frames (flags & 0x01 != 0, count == 0, or any finger state == 7)
        // must match `ControlBridgeMessage.isDroppable` so keyboard bursts never evict partial or final lifts.
        if op == 0x11 && payload.count >= 5 {
            if (payload[base + 3] & 0x01) != 0 || payload[base + 4] == 0 {
                return true
            }
            let count = Int(payload[base + 4])
            if count <= 5 && payload.count == 5 + count * 10 {
                for i in 0..<count {
                    if payload[base + 5 + i * 10 + 5] == 7 {
                        return true
                    }
                }
            }
        }
        return false
    }

    private func appendControlFrameLocked(
        type: FrameType,
        payload: Data,
        droppable: Bool? = nil,
        on peerConn: ActivePeerConnection
    ) {
        guard !peerConn.isClosed, !peerConn.localSendEnded, peerConn.session != nil else { return }
        guard payload.count <= MacLinkConstants.maxControlQueueBytes else { return }
        let isDroppable = droppable ?? (type == .ping || type == .peerStatus)

        // F16 + Phase 2 fix: loop-evict droppable frames (`.ping`/`.peerStatus`/droppable `.controlReserved`),
        // cap droppable `.controlReserved` queue depth to 32, and cap non-urgent reliable `.controlReserved` to 64
        // so `.fileDropAck`/`.transferCancel`/`.emergencyReleaseAll`/`.sessionExit` NEVER starve.
        if isDroppable {
            if type == .controlReserved {
                var droppableBridgeCount = peerConn.controlSendQueue.reduce(into: 0) { count, item in
                    if item.type == .controlReserved && item.droppable { count += 1 }
                }
                while droppableBridgeCount >= MacLinkConstants.maxQueuedDroppableBridgeFrames,
                      let oldBridgeIdx = peerConn.controlSendQueue.firstIndex(where: { $0.type == .controlReserved && $0.droppable }) {
                    let removed = peerConn.controlSendQueue.remove(at: oldBridgeIdx)
                    peerConn.controlSendQueueBytes = max(0, peerConn.controlSendQueueBytes - removed.payload.count)
                    droppableBridgeCount -= 1
                }
            }
            if peerConn.controlSendQueue.count >= MacLinkConstants.maxControlQueueCount
                || peerConn.controlSendQueueBytes + payload.count > MacLinkConstants.maxControlQueueBytes {
                return
            }
        } else {
            let incomingUrgentBridge = (type == .controlReserved) && Self.isUrgentBridgeLifecyclePayload(payload)
            let incomingEmergencyRelease = (type == .controlReserved) && payload.count >= 2 && payload[payload.startIndex + 1] == 0x03
            if type == .controlReserved {
                var reliableBridgeCount = peerConn.controlSendQueue.reduce(into: 0) { count, item in
                    if item.type == .controlReserved && !item.droppable { count += 1 }
                }
                while reliableBridgeCount >= MacLinkConstants.maxQueuedReliableBridgeFrames {
                    if let nonUrgentIdx = peerConn.controlSendQueue.firstIndex(where: {
                        $0.type == .controlReserved && !$0.droppable && !Self.isUrgentBridgeLifecyclePayload($0.payload)
                    }) {
                        let removed = peerConn.controlSendQueue.remove(at: nonUrgentIdx)
                        peerConn.controlSendQueueBytes = max(0, peerConn.controlSendQueueBytes - removed.payload.count)
                        reliableBridgeCount -= 1
                    } else if incomingUrgentBridge,
                              let nonEmergIdx = peerConn.controlSendQueue.firstIndex(where: {
                                  $0.type == .controlReserved && !$0.droppable && !($0.payload.count >= 2 && $0.payload[$0.payload.startIndex + 1] == 0x03)
                              }) {
                        let removed = peerConn.controlSendQueue.remove(at: nonEmergIdx)
                        peerConn.controlSendQueueBytes = max(0, peerConn.controlSendQueueBytes - removed.payload.count)
                        reliableBridgeCount -= 1
                    } else {
                        break
                    }
                }
                if !incomingEmergencyRelease && reliableBridgeCount >= MacLinkConstants.maxQueuedReliableBridgeFrames {
                    return
                }
            }
            while peerConn.controlSendQueue.count >= MacLinkConstants.maxControlQueueCount
                    || peerConn.controlSendQueueBytes + payload.count > MacLinkConstants.maxControlQueueBytes {
                if let droppableIdx = peerConn.controlSendQueue.firstIndex(where: { $0.droppable }) {
                    let removed = peerConn.controlSendQueue.remove(at: droppableIdx)
                    peerConn.controlSendQueueBytes = max(0, peerConn.controlSendQueueBytes - removed.payload.count)
                } else if (type != .controlReserved || incomingUrgentBridge),
                          let nonUrgentIdx = peerConn.controlSendQueue.firstIndex(where: {
                              $0.type == .controlReserved && !$0.droppable && !Self.isUrgentBridgeLifecyclePayload($0.payload)
                          }) {
                    let removed = peerConn.controlSendQueue.remove(at: nonUrgentIdx)
                    peerConn.controlSendQueueBytes = max(0, peerConn.controlSendQueueBytes - removed.payload.count)
                } else {
                    // Still over budget with higher-priority control frames queued -> refuse rather than breach budget
                    return
                }
            }
        }
        guard peerConn.controlSendQueue.count < MacLinkConstants.maxControlQueueCount,
              peerConn.controlSendQueueBytes + payload.count <= MacLinkConstants.maxControlQueueBytes else {
            return
        }
        peerConn.controlSendQueue.append((type, payload, isDroppable))
        peerConn.controlSendQueueBytes += payload.count
    }

    private func enqueueControlFrameLocked(
        type: FrameType,
        payload: Data,
        droppable: Bool? = nil,
        on explicitPeer: ActivePeerConnection? = nil
    ) {
        guard let peerConn = explicitPeer ?? activePeer, !peerConn.isClosed, peerConn.session != nil else { return }
        appendControlFrameLocked(type: type, payload: payload, droppable: droppable, on: peerConn)
        pumpOutboundLocked(on: peerConn)
    }

    private func pumpOutboundLocked(on peerConn: ActivePeerConnection) {
        guard !peerConn.isClosed, let session = peerConn.session else { return }

        // F09 + Q03 fix: When an active OR queued large stream is genuinely time-starved (>= 10s without wire progress)
        // and only droppable control frames (`.ping`/`.peerStatus`/droppable `.controlReserved`) are queued with nothing in flight,
        // promote/force 1 fair chunk FIRST while keeping critical control frames strictly preemptive!
        let now = Date()
        let hasCriticalControlQueued = peerConn.controlSendQueue.contains {
            !$0.droppable && ($0.type == .transferCancel || $0.type == .fileDropAck || $0.type == .pong || $0.type == .controlReserved)
        }
        if !peerConn.controlSendInFlight, !hasCriticalControlQueued {
            if peerConn.activeLargeOutbound == nil,
               let queuedLarge = peerConn.largeOutboundQueue.first,
               now.timeIntervalSince(queuedLarge.enqueuedAt) >= MacLinkConstants.largeLaneMaxStarvationSeconds {
                let promoted = peerConn.largeOutboundQueue.removeFirst()
                promoted.lastProgressAt = now
                promoted.lastChunkWireSentAt = promoted.enqueuedAt
                peerConn.activeLargeOutbound = promoted
            }
            if let large = peerConn.activeLargeOutbound,
               now.timeIntervalSince(large.lastChunkWireSentAt) >= MacLinkConstants.largeLaneMaxStarvationSeconds {
                let sent = pumpSingleTransferLocked(large, isSmallLane: false, maxChunksThisPass: 1, session: session, on: peerConn, bypassNonCriticalControlCheck: true)
                if sent > 0 {
                    peerConn.consecutiveSmallChunksSent = 0
                    return
                }
            }
        }

        // 1. Drain high-priority control frames FIRST (ping/pong/ACK/cancel NEVER wait behind normal data)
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

        // F09 fix: Strict per-chunk quota guarantees an active large stream NEVER waits behind more than
        // `smallFramesPerFairLargeChunk` (3) small chunks OR `largeLaneMaxStarvationSeconds` (10s)!
        var remainingSmallQuota = MacLinkConstants.smallFramesPerFairLargeChunk
        if let large = peerConn.activeLargeOutbound {
            remainingSmallQuota = max(0, MacLinkConstants.smallFramesPerFairLargeChunk - peerConn.consecutiveSmallChunksSent)
            let timeStarved = now.timeIntervalSince(large.lastChunkWireSentAt) >= MacLinkConstants.largeLaneMaxStarvationSeconds
            if remainingSmallQuota == 0 || timeStarved {
                let sent = pumpSingleTransferLocked(large, isSmallLane: false, maxChunksThisPass: 1, session: session, on: peerConn)
                if sent > 0 {
                    peerConn.consecutiveSmallChunksSent = 0
                    remainingSmallQuota = MacLinkConstants.smallFramesPerFairLargeChunk
                }
            }
        }

        // 2. Small clipboard lane (strictly capped to `remainingSmallQuota` when a large stream is active!)
        if let small = peerConn.activeSmallOutbound {
            let cap = (peerConn.activeLargeOutbound != nil)
                ? min(MacLinkConstants.maxInFlightChunks, remainingSmallQuota)
                : MacLinkConstants.maxInFlightChunks
            if cap > 0 {
                let sent = pumpSingleTransferLocked(small, isSmallLane: true, maxChunksThisPass: cap, session: session, on: peerConn)
                if sent > 0 && peerConn.activeLargeOutbound != nil {
                    peerConn.consecutiveSmallChunksSent += sent
                }
            }
        }

        // 3. Large streaming lane (sliding 4-chunk backpressure window when small lane is idle)
        if let large = peerConn.activeLargeOutbound {
            let sent = pumpSingleTransferLocked(large, isSmallLane: false, maxChunksThisPass: MacLinkConstants.maxInFlightChunks, session: session, on: peerConn)
            if sent > 0 {
                peerConn.consecutiveSmallChunksSent = 0
            }
        }
    }

    @discardableResult
    private func pumpSingleTransferLocked(
        _ transfer: OutboundStreamingTransfer,
        isSmallLane: Bool,
        maxChunksThisPass: Int,
        session: EncryptedSession,
        on peerConn: ActivePeerConnection,
        bypassNonCriticalControlCheck: Bool = false
    ) -> Int {
        let clearSlot: () -> Void = {
            if isSmallLane {
                if peerConn.activeSmallOutbound === transfer { peerConn.activeSmallOutbound = nil }
            } else {
                if peerConn.activeLargeOutbound === transfer { peerConn.activeLargeOutbound = nil }
            }
        }

        // H02 fix: Re-verify captured concealed policy epoch immediately before sending offer/chunks/commit!
        if transfer.isConcealed {
            guard let epoch = transfer.capturedConcealedEpoch, concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                let abortedID = transfer.transferID
                let alreadyOffered = transfer.offerSent
                clearSlot()
                transfer.cleanup(completedNormally: false, failureReason: "密码同步策略已变更")
                if alreadyOffered {
                    sendCancelControlLocked(transferID: abortedID, reason: "concealed_policy_changed", on: peerConn)
                }
                return 0
            }
        }

        // Offer frame (H02: encrypt first, then serialize epoch verification + NWConnection.send inside `concealedPolicy.withAllowedLock`!)
        if !transfer.offerSent {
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
                let submitted = sendConcealedGuardedWireLocked(wire, transfer: transfer, on: peerConn) { [weak self, weak peerConn, weak transfer] in
                    guard let self, let peerConn, let transfer else { return }
                    transfer.inFlightChunks = max(0, transfer.inFlightChunks - 1)
                    transfer.lastProgressAt = Date()
                    self.pumpOutboundLocked(on: peerConn)
                }
                guard submitted else {
                    clearSlot()
                    transfer.cleanup(completedNormally: false, failureReason: "密码同步策略已变更")
                    return 0
                }
                let now = Date()
                transfer.offerSent = true
                transfer.lastProgressAt = now
                transfer.lastChunkWireSentAt = now
                transfer.inFlightChunks += 1
            } catch {
                clearSlot()
                transfer.cleanup(completedNormally: false, failureReason: error.localizedDescription)
                pumpOutboundLocked(on: peerConn)
                return 0
            }
        }

        var chunksDispatched = 0
        let isFairBoostPass = (!isSmallLane && maxChunksThisPass == 1)

        while transfer.nextChunkToSend < transfer.totalChunks
                && transfer.inFlightChunks < MacLinkConstants.maxInFlightChunks
                && chunksDispatched < maxChunksThisPass {
            if !bypassNonCriticalControlCheck && (!peerConn.controlSendQueue.isEmpty || peerConn.controlSendInFlight) { break }
            if !isSmallLane && !isFairBoostPass && (peerConn.activeSmallOutbound != nil || !peerConn.smallOutboundQueue.isEmpty) {
                break
            }
            if transfer.isConcealed {
                guard let epoch = transfer.capturedConcealedEpoch, concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                    let abortedID = transfer.transferID
                    clearSlot()
                    transfer.cleanup(completedNormally: false, failureReason: "密码同步策略已变更")
                    sendCancelControlLocked(transferID: abortedID, reason: "concealed_policy_changed", on: peerConn)
                    return chunksDispatched
                }
            }

            let chunkIdx = transfer.nextChunkToSend
            do {
                let slice = try transfer.readNextChunkData()
                let chunkPayload = FrameCodec.encodeChunkPayload(transferID: transfer.transferID, chunkIndex: chunkIdx, data: slice)
                let frame = WireFrame(type: .clipChunk, hlc: clock.tick(), payload: chunkPayload)
                let wire = try FrameCodec.encodeWirePacket(body: try session.encrypt(frame))

                // H02 fix: Final epoch check + NWConnection.send execute atomically under `concealedPolicy.withAllowedLock`!
                let submitted = sendConcealedGuardedWireLocked(wire, transfer: transfer, on: peerConn) { [weak self, weak peerConn, weak transfer] in
                    guard let self, let peerConn, let transfer else { return }
                    transfer.inFlightChunks = max(0, transfer.inFlightChunks - 1)
                    transfer.lastProgressAt = Date()
                    self.pumpOutboundLocked(on: peerConn)
                }
                guard submitted else {
                    let abortedID = transfer.transferID
                    clearSlot()
                    transfer.cleanup(completedNormally: false, failureReason: "密码同步策略已变更")
                    sendCancelControlLocked(transferID: abortedID, reason: "concealed_policy_changed", on: peerConn)
                    return chunksDispatched
                }
                transfer.nextChunkToSend &+= 1
                transfer.inFlightChunks += 1
                transfer.lastChunkWireSentAt = Date()
                chunksDispatched += 1
            } catch {
                let failedID = transfer.transferID
                clearSlot()
                transfer.cleanup(completedNormally: false, failureReason: error.localizedDescription)
                sendCancelControlLocked(transferID: failedID, reason: error.localizedDescription, on: peerConn)
                return chunksDispatched
            }
        }

        // Commit / finalize
        if transfer.nextChunkToSend >= transfer.totalChunks && transfer.inFlightChunks == 0 && !transfer.commitSent {
            switch transfer.kind {
            case .clipboard(let offer):
                let commit = ClipCommitPayload(transferID: offer.transferID, sha256: offer.sha256)
                // F21 + H02 fix: Encrypt first, then submit commit strictly inside `concealedPolicy.withAllowedLock`!
                do {
                    let commitBytes = try JSONEncoder().encode(commit)
                    let encBody = try session.encrypt(WireFrame(type: .clipCommit, hlc: transfer.offerHLC, payload: commitBytes))
                    let wire = try FrameCodec.encodeWirePacket(body: encBody)
                    let submitted = sendConcealedGuardedWireLocked(wire, transfer: transfer, on: peerConn) { [weak self, weak peerConn, weak transfer] in
                        if let transfer {
                            if isSmallLane, peerConn?.activeSmallOutbound === transfer { peerConn?.activeSmallOutbound = nil }
                            if !isSmallLane, peerConn?.activeLargeOutbound === transfer { peerConn?.activeLargeOutbound = nil }
                            transfer.cleanup(completedNormally: true)
                        }
                        if let self, let peerConn { self.pumpOutboundLocked(on: peerConn) }
                    }
                    guard submitted else {
                        clearSlot()
                        transfer.cleanup(completedNormally: false, failureReason: "密码同步策略已变更")
                        sendCancelControlLocked(transferID: offer.transferID, reason: "concealed_policy_changed", on: peerConn)
                        return chunksDispatched
                    }
                    transfer.commitSent = true
                    return chunksDispatched
                } catch {
                    clearSlot()
                    transfer.cleanup(completedNormally: false, failureReason: "提交帧编码或加密失败：\(error.localizedDescription)")
                    sendCancelControlLocked(transferID: offer.transferID, reason: error.localizedDescription, on: peerConn)
                    return chunksDispatched
                }
            case .fileDrop:
                transfer.commitSent = true
                transfer.onAllChunksSent?()
                clearSlot()
                transfer.cleanup(completedNormally: true)
                pumpOutboundLocked(on: peerConn)
            }
        }
        return chunksDispatched
    }

    /// H02 fix: For concealed transfers, serializes final epoch validation and non-blocking `NWConnection.send`
    /// submission inside `concealedPolicy.withAllowedLock` so `setEnabled(false)` strictly prevents any subsequent wire send.
    private func sendConcealedGuardedWireLocked(
        _ wireData: Data,
        transfer: OutboundStreamingTransfer,
        on peerConn: ActivePeerConnection,
        completion: (@Sendable () -> Void)?
    ) -> Bool {
        guard transfer.isConcealed else {
            sendRawLocked(wireData, on: peerConn, completion: completion)
            return true
        }
        guard let epoch = transfer.capturedConcealedEpoch else { return false }
        let submitted: Bool? = concealedPolicy.withAllowedLock(capturedEpoch: epoch) {
            self.sendRawLocked(wireData, on: peerConn, completion: completion)
            return true
        }
        return submitted == true
    }

    private func sendHalfCloseFINLocked(on peerConn: ActivePeerConnection, completion: (@Sendable (NWError?) -> Void)? = nil) {
        guard !peerConn.isClosed, !peerConn.localSendEnded else {
            if peerConn.isClosed {
                peerConn.localFINCompleted = true
                completion?(.posix(.ECONNRESET))
            } else {
                completion?(nil)
            }
            return
        }
        peerConn.localSendEnded = true
        let connGen = peerConn.generation
        peerConn.connection.send(
            content: nil,
            contentContext: .finalMessage,
            isComplete: true,
            completion: .contentProcessed { [weak self, weak peerConn] error in
                guard let self, self.generation == connGen else { return }
                peerConn?.localFINCompleted = true
                completion?(error)
            }
        )
    }

    private func sendRawLocked(_ wireData: Data, on peerConn: ActivePeerConnection, completion: (@Sendable () -> Void)?) {
        guard !peerConn.isClosed, !peerConn.localSendEnded else { return }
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

        // F09 + Q03 fix: Ensure pending fair slice runs for BOTH active AND >=10s-starved queued large transfers!
        let activeLargeStarved = peerConn.activeLargeOutbound.map {
            now.timeIntervalSince($0.lastChunkWireSentAt) >= MacLinkConstants.largeLaneMaxStarvationSeconds
        } ?? false
        let queuedLargeStarved = (peerConn.activeLargeOutbound == nil) && (peerConn.largeOutboundQueue.first.map {
            now.timeIntervalSince($0.enqueuedAt) >= MacLinkConstants.largeLaneMaxStarvationSeconds
        } ?? false)
        if activeLargeStarved || queuedLargeStarved {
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

    /// Test helper: registers multiple synthetic discovered endpoints atomically before dialing ONCE
    /// (N05/F13 fix: prevents accidental parallel dialing during failover testing!).
    public func registerDiscoveredEndpointsForTesting(_ endpoints: [(peerID: String, name: String, host: String, port: UInt16)]) {
        queue.async { [weak self] in
            guard let self else { return }
            for entry in endpoints {
                guard let nwPort = NWEndpoint.Port(rawValue: entry.port) else { continue }
                let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(entry.host), port: nwPort)
                self.discoveredPeers[entry.peerID] = (entry.name, endpoint)
            }
            if self.isRunning && self.networkActive && !self.isSleeping && self.activePeer == nil && !self.hasPendingOutboundDialLocked() {
                self.attemptOutboundConnectLocked()
            }
        }
    }

    /// Test helper: registers a single synthetic discovered endpoint (kept for callers registering one endpoint).
    public func registerDiscoveredEndpointForTesting(peerID: String, name: String, host: String, port: UInt16) {
        registerDiscoveredEndpointsForTesting([(peerID, name, host, port)])
    }

    /// Test helper (F07): initiates a deterministic make-before-break upgrade probe against a loopback/explicit target
    /// reusing the real `dialOutboundLocked(..., isUpgradeProbe: true, ...)` path.
    @discardableResult
    public func startUpgradeProbeForTesting(targetPeerID: String, host: String, port: UInt16, interfaceName: String? = nil) -> UUID? {
        queue.sync {
            guard let active = activePeer,
                  active.handshakeCompleted,
                  let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
            let txID = UUID()
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
            let ok = dialOutboundLocked(
                endpoint: endpoint,
                label: "\(host):\(port)",
                targetKey: "test-upgrade:\(txID.uuidString)",
                requiredInterfaceName: interfaceName,
                isUpgradeProbe: true,
                upgradeExpectedPeerID: targetPeerID,
                upgradeReplacedConnectionID: active.id,
                upgradeTransactionID: txID
            )
            return ok ? txID : nil
        }
    }

    /// Test helper (F07): simulates old-link EOF while an upgrade probe is awaiting reverse `handshakeConfirm`.
    public func simulateActiveConnectionEOFForTesting() {
        queue.sync {
            guard let active = activePeer else { return }
            dropConnectionLocked(active, reason: "simulated_old_link_eof")
        }
    }

    /// Test helper (E01-B + S2-3): simulates a server-side upgrade probe failing while `activePeer` is already half-closed
    /// (`localSendEnded == true`), and verifies a queued `fileDropAck` during `awaitingServerUpgradeFIN` is pruned on failure.
    public func simulateServerUpgradeProbeFailureDuringFINForTesting(clearAwaitingFlagBeforeDrop: Bool = false) -> (queuedBefore: Int, queuedAfter: Int, activeCleared: Bool)? {
        queue.sync {
            guard let existing = activePeer, existing.handshakeCompleted, !existing.isClosed,
                  let peerID = existing.session?.remoteIdentity.peerID else { return nil }
            let fakeConn = NWConnection(to: .hostPort(host: "127.0.0.1", port: 1), using: .tcp)
            let probe = ActivePeerConnection(
                connection: fakeConn,
                role: .server,
                generation: generation,
                targetKey: "test-server-fin-probe:\(UUID().uuidString)"
            )
            probe.session = existing.session
            probe.awaitingServerUpgradeFIN = true
            probe.awaitingFINReplacedConnectionID = existing.id
            pendingByID[probe.id] = probe
            existing.localSendEnded = true
            sendFileDropAckLocked(FileDropAckPayload(transferID: UUID(), succeeded: true, savedPath: "/tmp/orphan-ack"), toPeerID: peerID)
            let queuedBefore = pendingFileDropAcksDuringUpgrade.count
            if clearAwaitingFlagBeforeDrop {
                // Exercises S2-1 exact FIN callback failure path via shared production completion handler.
                completeServerUpgradeFINLocked(
                    peerConn: probe,
                    origExistingID: existing.id,
                    expectedExistingID: existing.id,
                    confirmPeerID: peerID,
                    wire: Data(),
                    existing: existing,
                    finError: .posix(.ECONNRESET)
                )
            } else {
                dropConnectionLocked(probe, reason: "simulated_server_probe_timeout")
            }
            return (queuedBefore, pendingFileDropAcksDuringUpgrade.count, activePeer == nil)
        }
    }

    /// Test helper (Phase 2): returns current queued droppable `.controlReserved` count on `activePeer`.
    public var droppableBridgeQueueCountForTesting: Int {
        queue.sync {
            guard let peer = activePeer else { return 0 }
            return peer.controlSendQueue.reduce(into: 0) { count, item in
                if item.type == .controlReserved && item.droppable { count += 1 }
            }
        }
    }

    /// Test helper (Phase 2): returns current queued non-droppable `.controlReserved` count on `activePeer`.
    public var reliableBridgeQueueCountForTesting: Int {
        queue.sync {
            guard let peer = activePeer else { return 0 }
            return peer.controlSendQueue.reduce(into: 0) { count, item in
                if item.type == .controlReserved && !item.droppable { count += 1 }
            }
        }
    }

    /// Test helper (F06): exposes `readyDirectoryBytes()` for deterministic fail-closed unit testing.
    public func readyDirectoryBytesForTesting() -> UInt64? {
        readyDirectoryBytes()
    }

    private func completeServerUpgradeFINLocked(
        peerConn: ActivePeerConnection,
        origExistingID: UUID,
        expectedExistingID: UUID,
        confirmPeerID: String,
        wire: Data,
        existing: ActivePeerConnection?,
        finError: NWError?
    ) {
        let replacedID = peerConn.awaitingFINReplacedConnectionID ?? origExistingID
        peerConn.awaitingServerUpgradeFIN = false
        peerConn.awaitingFINReplacedConnectionID = nil
        if let finError {
            if let existing {
                dropConnectionLocked(existing, reason: "旧链路半关闭失败: \(finError.localizedDescription)")
            } else {
                retireOrDropHalfClosedReplacedActivePeerLocked(
                    replacedID: replacedID,
                    reason: "旧链路半关闭失败: \(finError.localizedDescription)",
                    forceDrop: true
                )
            }
            dropConnectionLocked(peerConn, reason: "旧链路半关闭失败: \(finError.localizedDescription)")
            pruneOrphanedPendingFileDropAcksLocked()
            return
        }
        guard isRunning, networkActive, !isSleeping,
              !peerConn.isClosed, pendingByID[peerConn.id] != nil,
              canPromoteConfirmedUpgradeLocked(peerConn: peerConn, peerID: confirmPeerID, expectedExistingID: expectedExistingID) else {
            retireOrDropHalfClosedReplacedActivePeerLocked(
                replacedID: replacedID,
                reason: "升级事务已过期或被替代",
                forceDrop: !isPeerAllowedLocked(peerID: confirmPeerID)
            )
            dropConnectionLocked(peerConn, reason: "升级事务已过期或被替代")
            pruneOrphanedPendingFileDropAcksLocked()
            return
        }
        peerConn.handshakeCompleted = true
        peerConn.handshakeDeadlineTimer?.cancel()
        peerConn.handshakeDeadlineTimer = nil
        sendRawLocked(wire, on: peerConn, completion: nil)
        let currentExistingID = (activePeer?.id == expectedExistingID) ? expectedExistingID : nil
        _ = promoteToActivePeerLocked(peerConn, confirmedUpgradeExistingID: currentExistingID)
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

    private func retireReplacedConnectionForDrainLocked(_ oldConn: ActivePeerConnection, isServerSide: Bool) {
        oldConn.cleanupOutboundTransfersOnly()
        // If remote already sent FIN before retiring, no further inbound bytes can arrive — abort stale inbound transfers immediately.
        if oldConn.remoteSendEnded && !oldConn.incomingTransfers.isEmpty {
            for (_, rx) in oldConn.incomingTransfers { rx.abortAndCleanup() }
            oldConn.incomingTransfers.removeAll()
        }
        // Bound draining pool (max 4 entries) in strict FIFO insertion order
        while drainingReplacedConnections.count >= 4, let oldestID = drainingOrder.first {
            closeDrainingConnectionLocked(id: oldestID)
        }
        let connID = oldConn.id
        oldConn.isServerDraining = isServerSide
        // J01 v0.1.11 fix: Inherit pause / concealed-disable events that happened while `oldConn` was still active!
        if oldConn.acceptedPauseGen != clipboardPauseGeneration {
            oldConn.rejectClipboardDuringDrain = true
        }
        if oldConn.acceptedConcealedDisableGen != concealedDisableGeneration {
            oldConn.rejectConcealedDuringDrain = true
        }
        oldConn.drainOfferCutoffAt = Date().addingTimeInterval(3.0)
        // E01-A v0.1.12 fix: ALWAYS register `oldConn` strongly inside `drainingReplacedConnections` with a bounded timer
        // so `teardownNetworkComponentsLocked()` tracks it and `.contentProcessed` closes it deterministically (no orphan `[weak oldConn]`).
        drainingReplacedConnections[connID] = oldConn
        drainingOrder.removeAll { $0 == connID }
        drainingOrder.append(connID)
        let isFastClientDrain = (!isServerSide && oldConn.remoteSendEnded && oldConn.incomingTransfers.isEmpty)
        let drainTimeout: TimeInterval = (isServerSide || isFastClientDrain) ? 3.0 : 10.0
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + drainTimeout)
        timer.setEventHandler { [weak self] in
            self?.closeDrainingConnectionLocked(id: connID)
        }
        drainingCleanupTimers[connID] = timer
        timer.resume()

        // Enforce TCP write-side cutoff (FIN) in BOTH directions once retired; on client side, close immediately once
        // FIN completes if remote FIN has already arrived and no inbound transfers remain (or on any FIN send error).
        sendHalfCloseFINLocked(on: oldConn) { [weak self] error in
            guard let self else { return }
            if error != nil {
                self.closeDrainingConnectionLocked(id: connID)
                return
            }
            if !isServerSide,
               let draining = self.drainingReplacedConnections[connID],
               draining.remoteSendEnded && draining.incomingTransfers.isEmpty {
                self.closeDrainingConnectionLocked(id: connID)
            }
        }
    }

    private func closeDrainingConnectionLocked(id: UUID) {
        drainingCleanupTimers.removeValue(forKey: id)?.cancel()
        drainingOrder.removeAll { $0 == id }
        guard let conn = drainingReplacedConnections.removeValue(forKey: id) else { return }
        conn.cleanupAllTransfers()
        conn.connection.stateUpdateHandler = nil
        conn.connection.viabilityUpdateHandler = nil
        conn.connection.cancel()
    }

    private func closeAllDrainingConnectionsLocked() {
        for id in Array(drainingReplacedConnections.keys) {
            closeDrainingConnectionLocked(id: id)
        }
    }

    private func dropConnectionLocked(_ peerConn: ActivePeerConnection, reason: String?) {
        // E01 fix: EOF/reset on a draining replaced connection simply finishes its cleanup without touching activePeer!
        if drainingReplacedConnections[peerConn.id] != nil {
            closeDrainingConnectionLocked(id: peerConn.id)
            return
        }
        let wasPendingUnfinishedOutbound = (!peerConn.handshakeCompleted && !peerConn.isUpgradeProbe && !peerConn.targetKey.hasPrefix("inbound:"))
        let wasUpgradeProbe = peerConn.isUpgradeProbe
        let wasUpgradeWaiter = peerConn.isUpgradeProbe || peerConn.awaitingServerUpgradeFIN || peerConn.awaitingUpgradeConfirmFromServer
        let replacedHalfClosedID = peerConn.awaitingFINReplacedConnectionID
        peerConn.awaitingServerUpgradeFIN = false
        peerConn.awaitingFINReplacedConnectionID = nil
        pendingByID.removeValue(forKey: peerConn.id)
        pendingTargetKeys.remove(peerConn.targetKey)
        peerConn.cleanupAllTransfers()
        peerConn.connection.stateUpdateHandler = nil
        peerConn.connection.viabilityUpdateHandler = nil
        peerConn.connection.cancel()

        // S2-3 v0.1.12 fix: Clean up orphaned `pendingFileDropAcksDuringUpgrade` when an upgrading connection fails or is dropped!
        if wasUpgradeWaiter {
            pruneOrphanedPendingFileDropAcksLocked()
        }

        // F13 fix: put pre-handshake EOF/reset/timeout outbound candidate into cooldown so healthy peers are dialed immediately
        // (15s for multi-candidate Bonjour failover; 3s for manual direct target so a booting peer still reconnects promptly!).
        if wasPendingUnfinishedOutbound && !authFailedTargetKeys.contains(peerConn.targetKey) {
            let cooldown: TimeInterval = peerConn.targetKey.hasPrefix("manual:") ? 3.0 : 15.0
            failedTargetCooldownUntil[peerConn.targetKey] = Date().addingTimeInterval(cooldown)
        }

        // F07 fix: if an upgrade probe failed/was rejected, immediately drain ONLY its own deferred transfers onto activePeer!
        if wasUpgradeProbe, let txID = peerConn.upgradeTransactionID {
            drainDeferredTransfersLocked(forTransactionID: txID, onto: activePeer)
        }

        if activePeer?.id == peerConn.id {
            activePeer = nil
            syncActiveSummaryLocked()
            // F07 Gap A fix: If an upgrade probe replacing THIS connection is actively awaiting server confirmation,
            // preserve that probe's deferred transfers instead of prematurely failing them on old-link EOF!
            if let liveProbe = activeUpgradeProbeAwaitingConfirmLocked(),
               liveProbe.upgradeReplacedConnectionID == peerConn.id,
               let liveTxID = liveProbe.upgradeTransactionID {
                let stale = deferredDuringUpgrade.filter { $0.upgradeTransactionID != liveTxID }
                if !stale.isEmpty {
                    deferredDuringUpgrade.removeAll { $0.upgradeTransactionID != liveTxID }
                    deliverDeferredItemsLocked(stale, onto: nil)
                }
                return
            }
            drainAllDeferredTransfersLocked(onto: nil)
            if isRunning && networkActive && !isSleeping {
                if shouldPreserveAuthFailedBannerLocked() {
                    notifyState(.authFailed("配对校验失败或设备未授权，请核对配对码与信任列表"))
                } else {
                    notifyState(.listening)
                }
                let delay = backoffSteps[min(reconnectBackoffIndex, backoffSteps.count - 1)]
                reconnectBackoffIndex = min(reconnectBackoffIndex + 1, backoffSteps.count - 1)
                scheduleReconnectAttemptLocked(delay: delay)
            } else if isRunning && (!hasValidPairingCode || deviceSigningKey == nil) {
                notifyState(.error(identityLockReason ?? "缺少有效配对码（或钥匙串未解锁），网络同步已锁定"))
            } else {
                notifyState(.idle)
            }
        } else if let replacedHalfClosedID,
                  retireOrDropHalfClosedReplacedActivePeerLocked(
                      replacedID: replacedHalfClosedID,
                      reason: reason ?? "升级事务失败且旧链路已半关闭",
                      forceDrop: false
                  ) {
            return
        } else if isRunning && networkActive && !isSleeping && activePeer == nil && !hasPendingOutboundDialLocked() {
            if !shouldPreserveAuthFailedBannerLocked() {
                notifyState(.listening)
            }
            // F13 + F07 fix: unrelated pending inbound handshakes never block rapid failover to another healthy candidate;
            // if an upgrade probe fails while activePeer is nil, also schedule reconnect for manual hosts!
            if (wasPendingUnfinishedOutbound || wasUpgradeProbe) && hasDialableHealthyCandidateLocked() {
                scheduleReconnectAttemptLocked(delay: 0.15)
            } else if wasUpgradeProbe {
                scheduleReconnectAttemptLocked(delay: 0.15)
            }
        }
    }

    private func cancelAllPendingLocked() {
        let pendingList = Array(pendingByID.values)
        pendingByID.removeAll()
        pendingTargetKeys.removeAll()
        for conn in pendingList {
            conn.cleanupAllTransfers()
            conn.connection.stateUpdateHandler = nil
            conn.connection.viabilityUpdateHandler = nil
            conn.connection.cancel()
        }
        drainAllDeferredTransfersLocked(onto: activePeer)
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

    /// F06 fix: Strict POSIX `lstat` fail-closed disk budget inspection!
    /// Returns `0` ONLY when `ENOENT` confirms the directory has not been created yet (and parent is absent or a valid dir);
    /// returns `nil` on permission error, I/O error, symlink, non-directory, or stat failure!
    private func readyDirectoryBytes() -> UInt64? {
        var baseStat = Darwin.stat()
        if Darwin.lstat(rxReadyBaseDir.path, &baseStat) != 0 {
            return errno == ENOENT ? 0 : nil
        }
        guard (baseStat.st_mode & S_IFMT) == S_IFDIR else { return nil }

        var dirStat = Darwin.stat()
        if Darwin.lstat(rxReadyDir.path, &dirStat) != 0 {
            return errno == ENOENT ? 0 : nil
        }
        guard (dirStat.st_mode & S_IFMT) == S_IFDIR else { return nil }

        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: rxReadyDir,
            includingPropertiesForKeys: nil,
            options: []
        ) else {
            return nil
        }
        var total: UInt64 = 0
        for url in entries where url.lastPathComponent.hasPrefix("ready-") && url.pathExtension == "mlar" {
            var fileStat = Darwin.stat()
            guard Darwin.lstat(url.path, &fileStat) == 0,
                  (fileStat.st_mode & S_IFMT) == S_IFREG,
                  fileStat.st_size >= 0 else {
                return nil
            }
            total = saturatingAdd(total, UInt64(fileStat.st_size))
        }
        return total
    }

    /// F12 fix: Cross-process safe PID-based reclamation — ONLY reclaims `pid-<N>` **directories** confirmed dead by kernel `ESRCH`!
    /// Never deletes regular files, symlinks, or legacy flat files whose owning process cannot be verified!
    public static func sweepDeadProcessTempDirectories(in baseDir: URL, currentPID: Int32 = ProcessInfo.processInfo.processIdentifier) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: baseDir,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: []
        ) else { return }

        for url in entries {
            let name = url.lastPathComponent
            if name.hasPrefix("pid-"), let pidVal = Int32(name.dropFirst(4)), pidVal > 0 {
                if pidVal == currentPID { continue }
                guard let vals = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
                      vals.isDirectory == true,
                      vals.isSymbolicLink != true else {
                    continue
                }
                // Check liveness via POSIX `kill(pid, 0)`: only reclaim when kernel confirms ESRCH (process dead!)
                if Darwin.kill(pidVal, 0) != 0 && errno == ESRCH {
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
            // Runtime sweep: reclaim dead-process dirs AND unowned aged `ready-*.mlar` inside OUR own PID dir ONLY!
            Self.sweepDeadProcessTempDirectories(in: rxPartBaseDir, currentPID: processID)
            Self.sweepDeadProcessTempDirectories(in: rxReadyBaseDir, currentPID: processID)
            let cutoff = Date().addingTimeInterval(-3600)
            let ownedSnapshot = Self.processReadyRegistry.snapshot()
            if let ready = try? fm.contentsOfDirectory(at: rxReadyDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
                for url in ready where url.lastPathComponent.hasPrefix("ready-") && url.pathExtension == "mlar" {
                    if ownedSnapshot.contains(url.standardizedFileURL.path) { continue }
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
