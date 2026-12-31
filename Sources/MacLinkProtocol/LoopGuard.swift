// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation

/// 4-layer clipboard loop prevention engine (v0.1.1):
/// 1) `changeCount` gating + sleep/pause baseline reset
/// 2) Local remote-write suppression window
/// 3) Remote-echo SHA-256 short TTL dedup (blocks bounce-back while allowing intentional local A->B->A re-copy!)
/// 4) Origin PeerID + transferID + HLC filtering
public final class LoopGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var localPeerID: String
    private let remoteEchoTTL: TimeInterval
    private let transferTTL: TimeInterval
    private let writeGraceWindow: TimeInterval

    private var lastObservedChangeCount: Int?
    private var isWritingLocalPasteboard: Bool = false
    private var suppressUntil: Date = .distantPast
    private var expectedChangeCountAfterWrite: Int?

    /// Hashes written by remote peer (short TTL blocks immediate bounce-back without blocking intentional user A->B->A copies)
    private var remoteWrittenHashes: [String: Date] = [:]
    private var seenTransferIDs: [UUID: Date] = [:]
    private var lastHLCByPeer: [String: HLCStamp] = [:]

    public init(
        localPeerID: String,
        remoteEchoTTL: TimeInterval = 4.0,
        transferTTL: TimeInterval = 45.0,
        writeGraceWindow: TimeInterval = 0.65
    ) {
        self.localPeerID = localPeerID
        self.remoteEchoTTL = remoteEchoTTL
        self.transferTTL = transferTTL
        self.writeGraceWindow = writeGraceWindow
    }

    /// F10: Updates local peerID after recovering persisted Ed25519 device identity from Keychain.
    public func updateLocalPeerID(_ newPeerID: String) {
        lock.lock()
        defer { lock.unlock() }
        localPeerID = newPeerID
    }

    /// Resets the baseline `changeCount` (used on startup, resume from pause, and wake from sleep).
    public func resetBaseline(changeCount: Int) {
        lock.lock()
        defer { lock.unlock() }
        lastObservedChangeCount = changeCount
        expectedChangeCountAfterWrite = changeCount
        suppressUntil = .distantPast
        isWritingLocalPasteboard = false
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

    /// Marks start of remote-to-local NSPasteboard write (Layer 2 + Layer 3 echo guard).
    public func beginRemoteWrite(contentHash: String, now: Date = Date()) {
        beginRemoteWrite(contentHashes: [contentHash], now: now)
    }

    /// Marks start of remote-to-local NSPasteboard write with multiple equivalent hashes (e.g. raw TIFF + transcoded PNG).
    public func beginRemoteWrite(contentHashes: [String], now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        isWritingLocalPasteboard = true
        pruneLocked(now: now)
        let expiry = now.addingTimeInterval(remoteEchoTTL)
        for h in contentHashes where !h.isEmpty {
            remoteWrittenHashes[h] = expiry
        }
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

    /// Layer 3 check before broadcasting a local clipboard item:
    /// Blocks bounce-back of content just written from remote, while allowing deliberate local A->B->A re-copies!
    public func shouldBroadcastLocalContent(sha256: String, now: Date = Date()) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(now: now)
        if let expiry = remoteWrittenHashes[sha256], expiry > now {
            // Consume once to block echo; subsequent deliberate copy after TTL works cleanly
            return false
        }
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

        seenTransferIDs[transferID] = now.addingTimeInterval(transferTTL)
        lastHLCByPeer[originPeerID] = hlc
        remoteWrittenHashes[sha256] = now.addingTimeInterval(remoteEchoTTL)
        return true
    }

    private func pruneLocked(now: Date) {
        remoteWrittenHashes = remoteWrittenHashes.filter { $0.value > now }
        seenTransferIDs = seenTransferIDs.filter { $0.value > now }
    }
}
