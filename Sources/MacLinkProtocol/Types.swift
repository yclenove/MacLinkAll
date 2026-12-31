// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation

public enum MacLinkConstants {
    public static let protocolVersion: UInt16 = 3
    public static let frameMagic: [UInt8] = [0x4D, 0x4C, 0x41, 0x31] // "MLA1"
    public static let archiveMagic: [UInt8] = [0x4D, 0x4C, 0x41, 0x52, 0x31] // "MLAR1"
    public static let richTextMagic: [UInt8] = [0x4D, 0x4C, 0x52, 0x54, 0x31] // "MLRT1"
    public static let bonjourServiceType = "_maclinkall._tcp"
    public static let defaultPort: UInt16 = 52891
    public static let maxFrameBodySize: Int = 16 * 1024 * 1024 // 16 MiB
    public static let defaultChunkSize: Int = 512 * 1024 // 512 KiB
    public static let streamingBufferSize: Int = 256 * 1024 // 256 KiB disk I/O slice
    public static let maxTextBytes: UInt64 = 16 * 1024 * 1024 // 16 MiB
    public static let defaultMaxImageBytes: Int = 64 * 1024 * 1024 // 64 MiB
    public static let defaultMaxArchivePayloadBytes: UInt64 = 2 * 1024 * 1024 * 1024 // 2 GiB file payload
    public static let archiveHeaderOverheadAllowance: UInt64 = 64 * 1024 * 1024 // 64 MiB metadata overhead
    public static let maxArchiveWireBytes: UInt64 = defaultMaxArchivePayloadBytes + archiveHeaderOverheadAllowance
    public static let maxArchiveEntries: Int = 50_000
    public static let maxArchivePathLength: Int = 1024
    public static let maxArchiveDirectoryDepth: Int = 64
    public static let maxInFlightChunks: Int = 4 // 2 MiB send window
    public static let maxQueuedSmallTransfers: Int = 32
    public static let maxQueuedLargeTransfers: Int = 4
    public static let maxOutboundTotalBytes: UInt64 = 4 * 1024 * 1024 * 1024 // 4 GiB total active+queued outbound
    public static let maxInboundMemoryBytes: UInt64 = 128 * 1024 * 1024 // 128 MiB total in-memory inbound
    public static let maxInboundDiskBytes: UInt64 = 4 * 1024 * 1024 * 1024 + 128 * 1024 * 1024 // 4 GiB + 128 MiB disk inbound
    public static let maxControlQueueCount: Int = 256
    public static let maxControlQueueBytes: Int = 4 * 1024 * 1024 // 4 MiB
    public static let maxAckPayloadBytes: Int = 16 * 1024 // 16 KiB cap for FileDropAck control frames (F16)
    public static let maxAckErrorLength: Int = 512
    public static let maxAckSavedPathLength: Int = 2048
    public static let maxControlBridgePayloadBytes: Int = 256
    public static let maxQueuedDroppableBridgeFrames: Int = 32
    public static let maxQueuedReliableBridgeFrames: Int = 64
    public static let maxPeerStatusPayloadBytes: Int = 4 * 1024
    public static let maxPeerStatusStringLength: Int = 128
    public static let maxBridgeFirmwareVersionLength: Int = 64
    public static let outboundStallTimeoutSeconds: TimeInterval = 30.0
    public static let largeLaneMaxStarvationSeconds: TimeInterval = 10.0 // F09: prevent receiver 45s timeout during heavy small-clip traffic
    public static let smallFramesPerFairLargeChunk: Int = 3
}

public enum MacLinkError: Error, LocalizedError, Sendable {
    case invalidMagic
    case frameTooLarge(Int)
    case truncatedFrame
    case unknownFrameType(UInt8)
    case unsupportedProtocolVersion(UInt16)
    case invalidPayload(String)
    case authenticationFailed
    case replayDetected(received: UInt64, expectedGreaterThan: UInt64)
    case cryptoFailure(String)
    case unsafeArchivePath(String)
    case archiveTooLarge(UInt64)
    case insufficientDiskSpace(required: UInt64, available: UInt64)
    case sourceFileChanged(String)
    case checksumMismatch(expected: String, actual: String)
    case ioFailure(String)
    case notConnected
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .invalidMagic:
            return "Invalid MacLinkAll frame magic header"
        case .frameTooLarge(let size):
            return "Frame body size \(size) exceeds limit \(MacLinkConstants.maxFrameBodySize)"
        case .truncatedFrame:
            return "Frame payload is truncated"
        case .unknownFrameType(let raw):
            return "Unknown frame type: 0x\(String(raw, radix: 16))"
        case .unsupportedProtocolVersion(let v):
            return "Unsupported protocol version: \(v) (expected \(MacLinkConstants.protocolVersion))"
        case .invalidPayload(let detail):
            return "Invalid payload: \(detail)"
        case .authenticationFailed:
            return "Pairing authentication failed (check pairing code on both Macs)"
        case .replayDetected(let received, let expected):
            return "Replay or out-of-order frame detected (counter \(received) <= \(expected))"
        case .cryptoFailure(let detail):
            return "Cryptography error: \(detail)"
        case .unsafeArchivePath(let path):
            return "Rejected unsafe archive path: \(path)"
        case .archiveTooLarge(let bytes):
            return "Archive exceeds maximum allowed size (\(bytes) bytes)"
        case .insufficientDiskSpace(let req, let avail):
            return "Insufficient disk space (need \(req) bytes, available \(avail) bytes)"
        case .sourceFileChanged(let name):
            return "Source file changed while reading: \(name)"
        case .checksumMismatch(let expected, let actual):
            return "SHA-256 mismatch (expected \(expected.prefix(12)), got \(actual.prefix(12)))"
        case .ioFailure(let detail):
            return "I/O error: \(detail)"
        case .notConnected:
            return "No active peer connection"
        case .cancelled:
            return "Transfer cancelled"
        }
    }
}

public enum FrameType: UInt8, Codable, Sendable {
    case handshakeInit = 0x01
    case handshakeAccept = 0x02
    case handshakeConfirm = 0x03
    case ping = 0x10
    case pong = 0x11
    case clipOffer = 0x20
    case clipChunk = 0x21
    case clipCommit = 0x22
    case windowCredit = 0x23
    case transferCancel = 0x24
    case fileDropOffer = 0x30
    case fileDropAck = 0x31
    case peerStatus = 0x40
    /// Reserved for Phase 2 ESP32-S3 native USB Magic Trackpad 2 (05AC:0265) bridge
    case controlReserved = 0x80
}

public struct HLCStamp: Codable, Hashable, Comparable, Sendable {
    public let timestampMs: UInt64
    public let counter: UInt32

    public init(timestampMs: UInt64, counter: UInt32) {
        self.timestampMs = timestampMs
        self.counter = counter
    }

    public static func < (lhs: HLCStamp, rhs: HLCStamp) -> Bool {
        if lhs.timestampMs != rhs.timestampMs {
            return lhs.timestampMs < rhs.timestampMs
        }
        return lhs.counter < rhs.counter
    }
}

public final class HybridLogicalClock: @unchecked Sendable {
    private let lock = NSLock()
    private var lastMs: UInt64 = 0
    private var counter: UInt32 = 0

    public init() {}

    private static func nowMs() -> UInt64 {
        UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
    }

    public func tick() -> HLCStamp {
        lock.lock()
        defer { lock.unlock() }
        let physical = Self.nowMs()
        if physical > lastMs {
            lastMs = physical
            counter = 0
        } else {
            counter &+= 1
        }
        return HLCStamp(timestampMs: lastMs, counter: counter)
    }

    public func merge(remote: HLCStamp) -> HLCStamp {
        lock.lock()
        defer { lock.unlock() }
        let physical = Self.nowMs()
        let maxTs = max(physical, max(lastMs, remote.timestampMs))
        if maxTs == lastMs && maxTs == remote.timestampMs {
            counter = max(counter, remote.counter) &+ 1
        } else if maxTs == lastMs {
            counter &+= 1
        } else if maxTs == remote.timestampMs {
            lastMs = maxTs
            counter = remote.counter &+ 1
        } else {
            lastMs = maxTs
            counter = 0
        }
        return HLCStamp(timestampMs: lastMs, counter: counter)
    }
}

public struct PeerIdentity: Codable, Hashable, Sendable {
    public let peerID: String
    public let deviceName: String
    public let osVersion: String
    public let protocolVersion: UInt16
    /// F10: Optional 32-byte Ed25519 device identity public key binding `peerID` cryptographically to hardware Keychain identity
    public let identityPublicKey: Data?

    public init(
        peerID: String,
        deviceName: String,
        osVersion: String,
        protocolVersion: UInt16 = MacLinkConstants.protocolVersion,
        identityPublicKey: Data? = nil
    ) {
        self.peerID = peerID
        self.deviceName = deviceName
        self.osVersion = osVersion
        self.protocolVersion = protocolVersion
        self.identityPublicKey = identityPublicKey
    }
}

public enum LinkTier: Int, Codable, Comparable, Sendable, CaseIterable {
    case thunderbolt = 0
    case wiredEthernet = 1
    case wifi = 2
    case virtualVPN = 3
    case other = 4

    public static func < (lhs: LinkTier, rhs: LinkTier) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var displayName: String {
        switch self {
        case .thunderbolt: return "Thunderbolt / USB4"
        case .wiredEthernet: return "Wired Ethernet"
        case .wifi: return "Wi-Fi"
        case .virtualVPN: return "Virtual LAN"
        case .other: return "Network"
        }
    }

    public var chineseLabel: String {
        switch self {
        case .thunderbolt: return "雷雳直连"
        case .wiredEthernet: return "有线网"
        case .wifi: return "Wi-Fi"
        case .virtualVPN: return "虚拟组网"
        case .other: return "局域网"
        }
    }
}

public enum ClipboardKind: String, Codable, Sendable {
    case text
    case richText
    case image
    case files
}

/// F21: Honest outbound delivery stage reported by the network transport layer.
public enum ClipboardSendResult: Equatable, Sendable {
    case acceptedForSend
    case sentToWire
    case rejected(String)
}

/// Transfer payload source: keeps large archives strictly disk-backed (zero whole-archive RAM copies).
public enum TransferSource: Sendable {
    case inline(Data)
    case file(url: URL, byteCount: UInt64, cleanupAfterSend: Bool)

    public var byteCount: UInt64 {
        switch self {
        case .inline(let d): return UInt64(d.count)
        case .file(_, let count, _): return count
        }
    }
}

public struct ArchiveArtifact: Sendable {
    public let fileURL: URL
    public let archiveByteCount: UInt64
    public let payloadByteCount: UInt64
    public let sha256: String
    public let entryCount: Int
    public let topLevelNames: [String]

    public init(
        fileURL: URL,
        archiveByteCount: UInt64,
        payloadByteCount: UInt64,
        sha256: String,
        entryCount: Int,
        topLevelNames: [String]
    ) {
        self.fileURL = fileURL
        self.archiveByteCount = archiveByteCount
        self.payloadByteCount = payloadByteCount
        self.sha256 = sha256
        self.entryCount = entryCount
        self.topLevelNames = topLevelNames
    }
}

public struct WireFrame: Sendable {
    public let type: FrameType
    public let flags: UInt8
    public let hlc: HLCStamp
    public let payload: Data

    public init(type: FrameType, flags: UInt8 = 0, hlc: HLCStamp, payload: Data) {
        self.type = type
        self.flags = flags
        self.hlc = hlc
        self.payload = payload
    }
}

/// N06: Shared thread-safe monotonic epoch gate for concealed password clipboard policy.
/// Ensures any in-flight inbound or outbound concealed payload captured before a disable->enable toggle
/// is deterministically rejected across network queues, worker queues, and MainActor hops.
public final class ConcealedPolicyState: @unchecked Sendable {
    private let lock = NSLock()
    private var enabled: Bool
    private var epoch: UInt64 = 0

    public init(enabled: Bool = true) {
        self.enabled = enabled
    }

    public var isEnabled: Bool {
        lock.withLock { enabled }
    }

    public var currentEpoch: UInt64 {
        lock.withLock { epoch }
    }

    /// Transitions policy state; disabling ALWAYS increments epoch so older captures cannot resurrect after re-enable.
    @discardableResult
    public func setEnabled(_ newValue: Bool) -> UInt64 {
        lock.withLock {
            if enabled && !newValue {
                epoch &+= 1
            }
            enabled = newValue
            return epoch
        }
    }

    public func captureIfAllowed() -> UInt64? {
        lock.withLock {
            guard enabled else { return nil }
            return epoch
        }
    }

    public func isAllowed(capturedEpoch: UInt64) -> Bool {
        lock.withLock {
            enabled && epoch == capturedEpoch
        }
    }

    /// H02 fix: Executes a short non-blocking critical section (such as submitting an already-encrypted wire frame to
    /// NWConnection) strictly serialized against `setEnabled(false)` epoch bumps. Returns `nil` if disallowed or epoch drifted.
    @discardableResult
    public func withAllowedLock<T>(capturedEpoch: UInt64, _ body: () -> T) -> T? {
        lock.withLock {
            guard enabled, epoch == capturedEpoch else { return nil }
            return body()
        }
    }
}

public struct HandshakeConfirmPayload: Codable, Sendable {
    public let peerID: String
    public let protocolVersion: UInt16
    /// Upgrade-probe handshake coordination flag: nil/false for initial connections, true for make-before-break probes.
    public let isUpgradeProbe: Bool?
    /// F07: Unique transaction identifier tying a probe's reverse confirm strictly to the initiating upgrade transaction.
    public let upgradeID: UUID?

    public init(
        peerID: String,
        protocolVersion: UInt16 = MacLinkConstants.protocolVersion,
        isUpgradeProbe: Bool? = nil,
        upgradeID: UUID? = nil
    ) {
        self.peerID = peerID
        self.protocolVersion = protocolVersion
        self.isUpgradeProbe = isUpgradeProbe
        self.upgradeID = upgradeID
    }
}

public struct PingPayload: Codable, Sendable {
    public let seq: UInt64
    public let sentAtNanos: UInt64

    public init(seq: UInt64, sentAtNanos: UInt64) {
        self.seq = seq
        self.sentAtNanos = sentAtNanos
    }
}

public struct WindowCreditPayload: Codable, Sendable {
    public let transferID: UUID
    public let nextExpectedChunk: UInt32
    public let creditChunks: UInt32

    public init(transferID: UUID, nextExpectedChunk: UInt32, creditChunks: UInt32) {
        self.transferID = transferID
        self.nextExpectedChunk = nextExpectedChunk
        self.creditChunks = creditChunks
    }
}

public struct TransferCancelPayload: Codable, Sendable {
    public let transferID: UUID
    public let reason: String

    public init(transferID: UUID, reason: String) {
        self.transferID = transferID
        self.reason = reason
    }
}

public struct ClipOfferPayload: Codable, Sendable {
    public let transferID: UUID
    public let originPeerID: String
    public let kind: ClipboardKind
    public let sha256: String
    public let totalBytes: UInt64
    public let chunkCount: UInt32
    public let isConcealed: Bool
    public let mimeHint: String
    public let summary: String
    public let filename: String?

    public init(
        transferID: UUID,
        originPeerID: String,
        kind: ClipboardKind,
        sha256: String,
        totalBytes: UInt64,
        chunkCount: UInt32,
        isConcealed: Bool,
        mimeHint: String,
        summary: String,
        filename: String? = nil
    ) {
        self.transferID = transferID
        self.originPeerID = originPeerID
        self.kind = kind
        self.sha256 = sha256
        self.totalBytes = totalBytes
        self.chunkCount = chunkCount
        self.isConcealed = isConcealed
        self.mimeHint = mimeHint
        self.summary = summary
        self.filename = filename
    }
}

public struct ClipCommitPayload: Codable, Sendable {
    public let transferID: UUID
    public let sha256: String

    public init(transferID: UUID, sha256: String) {
        self.transferID = transferID
        self.sha256 = sha256
    }
}

public struct FileDropOfferPayload: Codable, Sendable {
    public let transferID: UUID
    public let originPeerID: String
    public let sha256: String
    public let totalBytes: UInt64
    public let chunkCount: UInt32
    public let topLevelNames: [String]

    public init(
        transferID: UUID,
        originPeerID: String,
        sha256: String,
        totalBytes: UInt64,
        chunkCount: UInt32,
        topLevelNames: [String]
    ) {
        self.transferID = transferID
        self.originPeerID = originPeerID
        self.sha256 = sha256
        self.totalBytes = totalBytes
        self.chunkCount = chunkCount
        self.topLevelNames = topLevelNames
    }
}

public struct FileDropAckPayload: Codable, Sendable {
    public let transferID: UUID
    public let succeeded: Bool
    public let savedPath: String?
    public let errorMessage: String?

    public init(transferID: UUID, succeeded: Bool, savedPath: String? = nil, errorMessage: String? = nil) {
        self.transferID = transferID
        self.succeeded = succeeded
        self.savedPath = savedPath
        self.errorMessage = errorMessage
    }
}

public struct PeerStatusPayload: Codable, Sendable {
    public let interfaceName: String
    public let linkTier: LinkTier
    public let bleKeepaliveActive: Bool
    public let universalClipboardDecoupled: Bool
    public let wifiBandWarning: String?
    public let bridgeCapability: ControlBridgeCapability?

    enum CodingKeys: String, CodingKey {
        case interfaceName, linkTier, bleKeepaliveActive, universalClipboardDecoupled, wifiBandWarning, bridgeCapability
    }

    public init(
        interfaceName: String,
        linkTier: LinkTier,
        bleKeepaliveActive: Bool,
        universalClipboardDecoupled: Bool,
        wifiBandWarning: String? = nil,
        bridgeCapability: ControlBridgeCapability? = nil
    ) {
        self.interfaceName = interfaceName
        self.linkTier = linkTier
        self.bleKeepaliveActive = bleKeepaliveActive
        self.universalClipboardDecoupled = universalClipboardDecoupled
        self.wifiBandWarning = wifiBandWarning
        self.bridgeCapability = bridgeCapability
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.interfaceName = try c.decode(String.self, forKey: .interfaceName)
        self.linkTier = try c.decode(LinkTier.self, forKey: .linkTier)
        self.bleKeepaliveActive = try c.decode(Bool.self, forKey: .bleKeepaliveActive)
        self.universalClipboardDecoupled = try c.decode(Bool.self, forKey: .universalClipboardDecoupled)
        self.wifiBandWarning = try c.decodeIfPresent(String.self, forKey: .wifiBandWarning)
        self.bridgeCapability = try c.decodeIfPresent(ControlBridgeCapability.self, forKey: .bridgeCapability)
    }
}
