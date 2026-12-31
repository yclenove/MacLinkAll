// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation

public enum MacLinkConstants {
    public static let protocolVersion: UInt16 = 1
    public static let frameMagic: [UInt8] = [0x4D, 0x4C, 0x41, 0x31] // "MLA1"
    public static let archiveMagic: [UInt8] = [0x4D, 0x4C, 0x41, 0x52, 0x31] // "MLAR1"
    public static let bonjourServiceType = "_maclinkall._tcp"
    public static let defaultPort: UInt16 = 52891
    public static let maxFrameBodySize: Int = 16 * 1024 * 1024 // 16 MiB
    public static let defaultChunkSize: Int = 512 * 1024 // 512 KiB
    public static let defaultMaxImageBytes: Int = 64 * 1024 * 1024 // 64 MiB
    public static let defaultMaxArchiveBytes: UInt64 = 2 * 1024 * 1024 * 1024 // 2 GiB
    public static let maxArchiveEntries: Int = 50_000
}

public enum MacLinkError: Error, LocalizedError, Sendable {
    case invalidMagic
    case frameTooLarge(Int)
    case truncatedFrame
    case unknownFrameType(UInt8)
    case invalidPayload(String)
    case authenticationFailed
    case replayDetected(received: UInt64, expectedGreaterThan: UInt64)
    case cryptoFailure(String)
    case unsafeArchivePath(String)
    case archiveTooLarge(UInt64)
    case checksumMismatch(expected: String, actual: String)
    case ioFailure(String)
    case notConnected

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
        case .checksumMismatch(let expected, let actual):
            return "SHA-256 mismatch (expected \(expected.prefix(12)), got \(actual.prefix(12)))"
        case .ioFailure(let detail):
            return "I/O error: \(detail)"
        case .notConnected:
            return "No active peer connection"
        }
    }
}

public enum FrameType: UInt8, Codable, Sendable {
    case handshakeInit = 0x01
    case handshakeAccept = 0x02
    case ping = 0x10
    case pong = 0x11
    case clipOffer = 0x20
    case clipChunk = 0x21
    case clipCommit = 0x22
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

    public init(
        peerID: String,
        deviceName: String,
        osVersion: String,
        protocolVersion: UInt16 = MacLinkConstants.protocolVersion
    ) {
        self.peerID = peerID
        self.deviceName = deviceName
        self.osVersion = osVersion
        self.protocolVersion = protocolVersion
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
    case image
    case files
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

public struct PingPayload: Codable, Sendable {
    public let seq: UInt64
    public let sentAtNanos: UInt64

    public init(seq: UInt64, sentAtNanos: UInt64) {
        self.seq = seq
        self.sentAtNanos = sentAtNanos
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

    public init(
        interfaceName: String,
        linkTier: LinkTier,
        bleKeepaliveActive: Bool,
        universalClipboardDecoupled: Bool,
        wifiBandWarning: String? = nil
    ) {
        self.interfaceName = interfaceName
        self.linkTier = linkTier
        self.bleKeepaliveActive = bleKeepaliveActive
        self.universalClipboardDecoupled = universalClipboardDecoupled
        self.wifiBandWarning = wifiBandWarning
    }
}
