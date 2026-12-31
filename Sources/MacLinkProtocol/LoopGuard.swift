// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation

/// 4-layer clipboard loop prevention engine:
/// 1) `changeCount` gating
/// 2) Local write-back suppression window
/// 3) Content / pixel SHA-256 TTL deduplication
/// 4) Origin PeerID + transferID / HLC deduplication
public final class LoopGuard: @unchecked Sendable {
    private let lock = NSLock()
    private let localPeerID: String
    private let hashTTL: TimeInterval
    private let writeGraceWindow: TimeInterval

    private var lastObservedChangeCount: Int?
    private var isWritingLocalPasteboard: Bool = false
    private var suppressUntil: Date = .distantPast
    private var expectedChangeCountAfterWrite: Int?

    private var seenContentHashes: [String: Date] = [:]
    private var seenTransferIDs: [UUID: Date] = [:]
    private var lastHLCByPeer: [String: HLCStamp] = [:]

    public init(
        localPeerID: String,
        hashTTL: TimeInterval = 12.0,
        writeGraceWindow: TimeInterval = 0.65
    ) {
        self.localPeerID = localPeerID
        self.hashTTL = hashTTL
        self.writeGraceWindow = writeGraceWindow
    }

    /// Layer 1 + Layer 2 check before reading NSPasteboard on local change poll.
    public func shouldInspectLocalChange(changeCount: Int, now: Date = Date()) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        if isWritingLocalPasteboard {
            return false
        }
        if let expected = expectedChangeCountAfterWrite, changeCount == expected {
            lastObservedChangeCount = changeCount
            return false
        }
        if now < suppressUntil, let prev = lastObservedChangeCount, changeCount == prev {
            return false
        }
        if let prev = lastObservedChangeCount, changeCount == prev {
            return false
        }
        lastObservedChangeCount = changeCount
        return true
    }

    /// Marks start of remote-to-local NSPasteboard write (Layer 2).
    public func beginRemoteWrite(contentHash: String, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        isWritingLocalPasteboard = true
        pruneLocked(now: now)
        seenContentHashes[contentHash] = now.addingTimeInterval(hashTTL)
    }

    /// Marks end of remote-to-local NSPasteboard write with resulting `changeCount`.
    public func endRemoteWrite(resultingChangeCount: Int, now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        isWritingLocalPasteboard = false
        expectedChangeCountAfterWrite = resultingChangeCount
        lastObservedChangeCount = resultingChangeCount
        suppressUntil = now.addingTimeInterval(writeGraceWindow)
    }

    /// Layer 3 check before broadcasting a local clipboard item to peers.
    public func shouldBroadcastLocalContent(sha256: String, now: Date = Date()) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)
        if let expiry = seenContentHashes[sha256], expiry > now {
            return false
        }
        seenContentHashes[sha256] = now.addingTimeInterval(hashTTL)
        return true
    }

    /// Layer 4 check before accepting an incoming remote clipboard offer.
    public func shouldAcceptRemoteOffer(
        transferID: UUID,
        originPeerID: String,
        hlc: HLCStamp,
        sha256: String,
        now: Date = Date()
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)

        if originPeerID == localPeerID {
            return false
        }
        if let expiry = seenTransferIDs[transferID], expiry > now {
            return false
        }
        if let lastHLC = lastHLCByPeer[originPeerID], hlc <= lastHLC {
            return false
        }
        if let expiry = seenContentHashes[sha256], expiry > now {
            return false
        }

        seenTransferIDs[transferID] = now.addingTimeInterval(max(hashTTL, 30.0))
        lastHLCByPeer[originPeerID] = hlc
        seenContentHashes[sha256] = now.addingTimeInterval(hashTTL)
        return true
    }

    private func pruneLocked(now: Date) {
        seenContentHashes = seenContentHashes.filter { $0.value > now }
        seenTransferIDs = seenTransferIDs.filter { $0.value > now }
    }
}
