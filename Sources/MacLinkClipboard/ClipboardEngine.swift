// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import Foundation
import MacLinkProtocol
import UniformTypeIdentifiers

public struct ClipboardSettings: Codable, Equatable, Sendable {
    public var syncEnabled: Bool
    /// Two-tier password policy: sync over local encrypted link by default, but keep hidden from history/disk.
    public var syncConcealedPasswords: Bool
    public var hideConcealedFromHistory: Bool
    /// Preserve HTML + RTF alongside plain text when copying from Feishu/Safari/Notes/Word.
    public var richTextFidelityEnabled: Bool
    /// Dual-write `public.file-url + public.png + public.tiff` for WeChat/QQ 4.x compatibility.
    public var wechatDualWriteEnabled: Bool
    public var transcodeLargeTiffToPNG: Bool
    public var maxImageMB: Int
    public var maxArchiveMB: Int
    public var historyLimit: Int
    public var plainTextHotkeyEnabled: Bool

    public init(
        syncEnabled: Bool = true,
        syncConcealedPasswords: Bool = true,
        hideConcealedFromHistory: Bool = true,
        richTextFidelityEnabled: Bool = true,
        wechatDualWriteEnabled: Bool = true,
        transcodeLargeTiffToPNG: Bool = true,
        maxImageMB: Int = 64,
        maxArchiveMB: Int = 2048,
        historyLimit: Int = 25,
        plainTextHotkeyEnabled: Bool = true
    ) {
        self.syncEnabled = syncEnabled
        self.syncConcealedPasswords = syncConcealedPasswords
        self.hideConcealedFromHistory = hideConcealedFromHistory
        self.richTextFidelityEnabled = richTextFidelityEnabled
        self.wechatDualWriteEnabled = wechatDualWriteEnabled
        self.transcodeLargeTiffToPNG = transcodeLargeTiffToPNG
        self.maxImageMB = maxImageMB
        self.maxArchiveMB = maxArchiveMB
        self.historyLimit = historyLimit
        self.plainTextHotkeyEnabled = plainTextHotkeyEnabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = ClipboardSettings()
        self.syncEnabled = (try? c.decode(Bool.self, forKey: .syncEnabled)) ?? d.syncEnabled
        self.syncConcealedPasswords = (try? c.decode(Bool.self, forKey: .syncConcealedPasswords)) ?? d.syncConcealedPasswords
        self.hideConcealedFromHistory = (try? c.decode(Bool.self, forKey: .hideConcealedFromHistory)) ?? d.hideConcealedFromHistory
        self.richTextFidelityEnabled = (try? c.decode(Bool.self, forKey: .richTextFidelityEnabled)) ?? d.richTextFidelityEnabled
        self.wechatDualWriteEnabled = (try? c.decode(Bool.self, forKey: .wechatDualWriteEnabled)) ?? d.wechatDualWriteEnabled
        self.transcodeLargeTiffToPNG = (try? c.decode(Bool.self, forKey: .transcodeLargeTiffToPNG)) ?? d.transcodeLargeTiffToPNG
        self.maxImageMB = (try? c.decode(Int.self, forKey: .maxImageMB)) ?? d.maxImageMB
        self.maxArchiveMB = (try? c.decode(Int.self, forKey: .maxArchiveMB)) ?? d.maxArchiveMB
        self.historyLimit = (try? c.decode(Int.self, forKey: .historyLimit)) ?? d.historyLimit
        self.plainTextHotkeyEnabled = (try? c.decode(Bool.self, forKey: .plainTextHotkeyEnabled)) ?? d.plainTextHotkeyEnabled
    }
}

public enum HistoryStorage: Equatable, Hashable, Sendable {
    case inline(Data)
    case cachedFile(URL)
    case unavailable

    public var isReplayable: Bool {
        switch self {
        case .inline(let d):
            return !d.isEmpty
        case .cachedFile(let url):
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                  let size = (attrs[.size] as? NSNumber)?.intValue else {
                return false
            }
            return size > 0
        case .unavailable:
            return false
        }
    }
}

public struct ClipboardHistoryItem: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let kind: ClipboardKind
    public let summary: String
    public let byteCount: Int
    public let timestamp: Date
    public let fromRemote: Bool
    public let isConcealed: Bool
    public let storage: HistoryStorage
    public let thumbnailPNG: Data?
    /// Original offer SHA-256 (used for history dedup)
    public let sha256: String
    /// S1-A: SHA-256 of the ACTUAL bytes stored in `storage` (e.g. transcoded PNG bytes when receiver converted TIFF -> PNG)
    public let storedSHA256: String

    public var canReplay: Bool { storage.isReplayable }

    public init(
        id: UUID = UUID(),
        kind: ClipboardKind,
        summary: String,
        byteCount: Int,
        timestamp: Date = Date(),
        fromRemote: Bool,
        isConcealed: Bool = false,
        storage: HistoryStorage,
        thumbnailPNG: Data? = nil,
        sha256: String,
        storedSHA256: String? = nil
    ) {
        self.id = id
        self.kind = kind
        self.summary = summary
        self.byteCount = byteCount
        self.timestamp = timestamp
        self.fromRemote = fromRemote
        self.isConcealed = isConcealed
        self.storage = storage
        self.thumbnailPNG = thumbnailPNG
        self.sha256 = sha256
        self.storedSHA256 = storedSHA256 ?? sha256
    }
}

public enum ClipboardAccessState: Equatable, Sendable {
    case unknown
    case readable(String)
    case restricted(String)
}

public struct OutboundClipboardPayload: Sendable {
    public let offer: ClipOfferPayload
    public let source: TransferSource
    /// S0-09 + F02: mandatory non-empty bound target peerID frozen at first pasteboard observation
    public let targetPeerID: String
    /// H02: concealed policy epoch captured at observation/replay time so outbound network queueing rejects stale secrets after off->on toggle
    public let capturedConcealedEpoch: UInt64?

    public init(offer: ClipOfferPayload, source: TransferSource, targetPeerID: String, capturedConcealedEpoch: UInt64? = nil) {
        self.offer = offer
        self.source = source
        self.targetPeerID = targetPeerID
        self.capturedConcealedEpoch = capturedConcealedEpoch
    }
}

private final class AtomicRevision: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: UInt64 = 0

    var value: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return _value
    }

    @discardableResult
    func increment() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        _value &+= 1
        return _value
    }
}

private final class OnceLeaseRelease: @unchecked Sendable {
    private let lock = NSLock()
    private var released = false
    private var callback: (@Sendable () -> Void)?

    init(_ callback: (@Sendable () -> Void)?) {
        self.callback = callback
    }

    func release() {
        let fn: (@Sendable () -> Void)? = lock.withLock {
            guard !released else { return nil }
            released = true
            let cb = callback
            callback = nil
            return cb
        }
        fn?()
    }

    deinit {
        release()
    }
}

/// E04 fix: Thread-safe registry tracking BOTH the currently committed pasteboard cache path AND any
/// in-flight unpacked/written cache paths awaiting MainActor commit, so `clearHistory()` on `workQueue`
/// NEVER deletes a directory/file that just finished unpacking for an imminent pasteboard write!
private final class ProtectedCacheRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var activePath: String?
    private var inFlightCounts: [String: Int] = [:]

    func setActive(_ path: String?) {
        lock.withLock { activePath = path }
    }

    func addInFlight(_ path: String) {
        lock.withLock { inFlightCounts[path, default: 0] += 1 }
    }

    func removeInFlight(_ path: String) {
        lock.withLock {
            guard let cur = inFlightCounts[path] else { return }
            if cur <= 1 {
                inFlightCounts.removeValue(forKey: path)
            } else {
                inFlightCounts[path] = cur - 1
            }
        }
    }

    func allProtectedPaths() -> Set<String> {
        lock.withLock {
            var set = Set(inFlightCounts.keys)
            if let activePath { set.insert(activePath) }
            return set
        }
    }
}

@MainActor
public final class ClipboardEngine {
    public static let localOnlyMarkerType = NSPasteboard.PasteboardType("dev.maclinkall.local-only")
    public static let concealedTypes: Set<String> = [
        "org.nspasteboard.ConcealedType",
        "org.nspasteboard.TransientType",
        "org.nspasteboard.AutoGeneratedType",
        "com.agilebits.onepassword",
        "com.bitwarden.desktop",
    ]

    private nonisolated static let maxInlineHistoryItemBytes = 2 * 1024 * 1024
    private nonisolated static let maxTotalInlineHistoryBytes = 8 * 1024 * 1024

    public var settings: ClipboardSettings {
        didSet {
            if oldValue.syncEnabled != settings.syncEnabled {
                handleSyncToggle(enabled: settings.syncEnabled)
            }
            // S0-03 + F01 + N06: sync shared monotonic epoch synchronously on MainActor!
            let wasConcealedEnabled = oldValue.syncConcealedPasswords
            if wasConcealedEnabled != settings.syncConcealedPasswords {
                concealedPolicy.setEnabled(settings.syncConcealedPasswords)
            }
            if wasConcealedEnabled && !settings.syncConcealedPasswords {
                onCancelConcealedTransfers?()
            }
        }
    }
    public private(set) var history: [ClipboardHistoryItem] = []

    /// F21: Reports honest transport delivery stage (acceptedForSend / sentToWire / rejected) back to ClipboardEngine.
    public var onOutboundReady: ((OutboundClipboardPayload, @escaping @Sendable (ClipboardSendResult) -> Void) -> Void)?
    public var onHistoryChanged: (([ClipboardHistoryItem]) -> Void)?
    public var onStatusNotice: ((String) -> Void)?
    /// F19: Critical errors (e.g. clipboard file unpack failures) surface to persistent alert banner rather than 5s Toast
    public var onErrorAlert: ((String) -> Void)?
    public var onPauseRequestedCancel: (() -> Void)?
    public var onCancelConcealedTransfers: (() -> Void)?
    public var activeRemotePeerIDProvider: (() -> String?)?
    /// J01 v0.1.11: Live peer authorization callback checked before final pasteboard/cache commits on async hops.
    public var isPeerAuthorizedProvider: ((String) -> Bool)?

    public let concealedPolicy: ConcealedPolicyState

    private var localPeerID: String
    private let pasteboard: NSPasteboard
    private let cacheRootDir: URL
    private let loopGuard: LoopGuard
    private var pollTimer: Timer?
    private var debounceTask: Task<Void, Never>?
    private let captureRevisionCounter = AtomicRevision()
    private var commitRevision: UInt64 = 0
    /// E04 fix: Monotonic counter incremented on `clearHistory()` so in-flight local/remote image tasks never resurrect cleared history
    private var historyClearRevision: UInt64 = 0
    private var activeProtectedCacheURL: URL?
    private nonisolated let protectedCacheRegistry = ProtectedCacheRegistry()
    private let workQueue = DispatchQueue(label: "com.maclinkall.clipboard.work", qos: .userInitiated)

    private var imageCacheDir: URL {
        cacheRootDir.appendingPathComponent("ClipboardImages", isDirectory: true)
    }

    private var filesCacheDir: URL {
        cacheRootDir.appendingPathComponent("ClipboardFiles", isDirectory: true)
    }

    private var stagingArchiveDir: URL {
        cacheRootDir.appendingPathComponent("OutboundArchives", isDirectory: true)
    }

    public init(
        localPeerID: String,
        settings: ClipboardSettings = ClipboardSettings(),
        pasteboard: NSPasteboard = .general,
        concealedPolicy: ConcealedPolicyState? = nil,
        cacheBaseDirectory: URL? = nil
    ) {
        self.localPeerID = localPeerID
        self.pasteboard = pasteboard
        self.cacheRootDir = cacheBaseDirectory ?? FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll", isDirectory: true)
        self.settings = settings
        self.concealedPolicy = concealedPolicy ?? ConcealedPolicyState(enabled: settings.syncConcealedPasswords)
        self.concealedPolicy.setEnabled(settings.syncConcealedPasswords)
        self.loopGuard = LoopGuard(localPeerID: localPeerID)
    }

    /// F10 fix: Syncs local peerID into both ClipboardEngine and LoopGuard after Keychain identity recovery!
    public func updateLocalPeerID(_ newPeerID: String) {
        localPeerID = newPeerID
        loopGuard.updateLocalPeerID(newPeerID)
    }

    public func start() {
        stop()
        loopGuard.resetBaseline(changeCount: pasteboard.changeCount)
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.15, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.pollTick()
            }
        }
    }

    public func stop() {
        captureRevisionCounter.increment()
        commitRevision &+= 1
        pollTimer?.invalidate()
        pollTimer = nil
        debounceTask?.cancel()
        debounceTask = nil
    }

    public func handleSystemWillSleep() {
        captureRevisionCounter.increment()
        commitRevision &+= 1
        debounceTask?.cancel()
        debounceTask = nil
    }

    public func handleSystemDidWake() {
        captureRevisionCounter.increment()
        commitRevision &+= 1
        loopGuard.resetBaseline(changeCount: pasteboard.changeCount)
    }

    private func handleSyncToggle(enabled: Bool) {
        captureRevisionCounter.increment()
        commitRevision &+= 1
        debounceTask?.cancel()
        debounceTask = nil
        if !enabled {
            onPauseRequestedCancel?()
        } else {
            loopGuard.resetBaseline(changeCount: pasteboard.changeCount)
        }
    }

    /// S0-05: Writes a local-only secret (such as pairing code) to pasteboard WITHOUT ever being captured, stored, or synced
    public func writeLocalOnlySecret(_ text: String) {
        let pb = pasteboard
        let sha = PairingCrypto.sha256Hex(Data(text.utf8))
        captureRevisionCounter.increment()
        commitRevision &+= 1
        loopGuard.beginRemoteWrite(contentHash: sha)
        pb.prepareForNewContents(with: .currentHostOnly)
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: Self.localOnlyMarkerType)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)
    }

    public func clearHistory() {
        historyClearRevision &+= 1
        history.removeAll()
        onHistoryChanged?(history)
        let imgDir = imageCacheDir
        let fDir = filesCacheDir
        let registry = protectedCacheRegistry
        // E04 fix: Snapshot protected paths INSIDE `workQueue` right before deletion so any file/image
        // unpacked earlier on `workQueue` and awaiting MainActor pasteboard commit is strictly preserved!
        workQueue.async {
            let protected = registry.allProtectedPaths()
            Self.cleanupDirectory(imgDir, protectingPaths: protected)
            Self.cleanupDirectory(fDir, protectingPaths: protected)
        }
    }

    public func probeClipboardAccess() -> ClipboardAccessState {
        let pb = pasteboard
        let types = pb.types ?? []
        if types.isEmpty {
            return .unknown
        }
        if let str = pb.string(forType: .string), !str.isEmpty {
            return .readable("剪贴板读取正常（已识别文本）")
        }
        if let png = pb.data(forType: .png), !png.isEmpty {
            return .readable("剪贴板读取正常（已识别 PNG 图片）")
        }
        if let tiff = pb.data(forType: .tiff), !tiff.isEmpty {
            return .readable("剪贴板读取正常（已识别 TIFF 图片）")
        }
        if let urls = pb.propertyList(forType: .fileURL) as? String, !urls.isEmpty {
            return .readable("剪贴板读取正常（已识别文件链接）")
        }
        let standardReadable: Set<NSPasteboard.PasteboardType> = [.string, .png, .tiff, .fileURL]
        let hasStandardType = types.contains { standardReadable.contains($0) }
        if !hasStandardType {
            return .unknown
        }
        return .restricted("剪贴板存在标准类型声明但读取返回空：请在「系统设置 → 隐私与安全性」将本应用「从其他 App 粘贴」设为始终允许")
    }

    /// S0-04 + S0-03 + S0-09 + S1-08 + S1-A + F21 + F22:
    /// - Increments BOTH `captureRevision` and `commitRevision` to cancel older in-flight Finder packs
    /// - Verifies `storedSHA256`, preserves actual image format (F22), and reports honest transport status ONLY after real write/wire completion (F21)!
    public func replayHistoryItem(_ item: ClipboardHistoryItem) {
        guard item.canReplay else {
            markHistoryUnavailable(id: item.id)
            onStatusNotice?("该条历史缓存已释放或失效，无法回放")
            return
        }
        debounceTask?.cancel()
        debounceTask = nil
        captureRevisionCounter.increment()
        commitRevision &+= 1
        let expectedCommitRev = commitRevision
        let capturedConcealedEpoch: UInt64? = item.isConcealed ? concealedPolicy.captureIfAllowed() : nil

        let shouldBroadcast = settings.syncEnabled && (!item.isConcealed || settings.syncConcealedPasswords)
        let boundPeerID = currentActivePeerID()
        let peerID = localPeerID

        switch item.storage {
        case .inline(let data):
            guard !data.isEmpty else {
                markHistoryUnavailable(id: item.id)
                onStatusNotice?("该条历史无可用载荷")
                return
            }
            if item.kind == .image && ImageTranscoder.inspectMetadata(data) == nil {
                markHistoryUnavailable(id: item.id)
                onStatusNotice?("该条图片历史已损坏，已跳过回放")
                return
            }
            let payloadSHA = PairingCrypto.sha256Hex(data)
            guard payloadSHA.lowercased() == item.storedSHA256.lowercased() else {
                markHistoryUnavailable(id: item.id)
                onStatusNotice?("该条历史校验异常，已跳过回放")
                return
            }
            let mime: String
            if item.kind == .image {
                mime = ImageTranscoder.detectFormat(data)?.mime ?? "image/tiff"
            } else {
                mime = mimeHint(for: item.kind)
            }
            let offer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: peerID,
                kind: item.kind,
                sha256: payloadSHA,
                totalBytes: UInt64(data.count),
                chunkCount: chunkCount(for: UInt64(data.count)),
                isConcealed: item.isConcealed,
                mimeHint: mime,
                summary: item.summary
            )
            if item.kind == .image {
                commitImageToLocalPasteboardAsync(
                    offer: offer,
                    imageData: data,
                    recordHistory: false,
                    expectedCommitRev: expectedCommitRev,
                    requireConcealedEpoch: nil,
                    leaseRelease: nil
                ) { [weak self] committed in
                    guard let self, committed else { return }
                    let liveShouldBroadcast = self.settings.syncEnabled && (!item.isConcealed || self.settings.syncConcealedPasswords)
                    if item.isConcealed {
                        guard let epoch = capturedConcealedEpoch, self.concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                            self.onStatusNotice?("已写入本机剪贴板（隐私策略已变更，未发往对端）")
                            return
                        }
                    }
                    if liveShouldBroadcast, let targetPeerID = boundPeerID, self.currentActivePeerID() == targetPeerID {
                        self.dispatchOutboundWithHonestStatus(OutboundClipboardPayload(offer: offer, source: .inline(data), targetPeerID: targetPeerID, capturedConcealedEpoch: capturedConcealedEpoch))
                    } else {
                        self.onStatusNotice?("已写入本机剪贴板（当前未连接或已暂停跨机同步）")
                    }
                }
            } else {
                let wrote = commitInlineToLocalPasteboard(
                    offer: offer,
                    data: data,
                    recordHistory: false,
                    expectedCommitRev: expectedCommitRev,
                    requireConcealedEpoch: nil
                )
                guard wrote else {
                    onStatusNotice?("写入本机剪贴板失败，已取消回放")
                    return
                }
                if item.isConcealed {
                    guard let epoch = capturedConcealedEpoch, concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                        onStatusNotice?("已写入本机剪贴板（隐私策略已变更，未发往对端）")
                        return
                    }
                }
                if shouldBroadcast, let targetPeerID = boundPeerID, currentActivePeerID() == targetPeerID {
                    dispatchOutboundWithHonestStatus(OutboundClipboardPayload(offer: offer, source: .inline(data), targetPeerID: targetPeerID, capturedConcealedEpoch: capturedConcealedEpoch))
                } else {
                    onStatusNotice?("已写入本机剪贴板（当前未连接或已暂停跨机同步）")
                }
            }

        case .cachedFile(let fileURL):
            workQueue.async { [weak self] in
                guard let self else { return }
                guard let imgData = try? Data(contentsOf: fileURL),
                      !imgData.isEmpty,
                      ImageTranscoder.inspectMetadata(imgData) != nil else {
                    Task { @MainActor [weak self] in
                        self?.markHistoryUnavailable(id: item.id)
                        self?.onStatusNotice?("缓存图片已失效或损坏，已跳过回放")
                    }
                    return
                }
                let actualSHA = PairingCrypto.sha256Hex(imgData)
                guard actualSHA.lowercased() == item.storedSHA256.lowercased() else {
                    Task { @MainActor [weak self] in
                        self?.markHistoryUnavailable(id: item.id)
                        self?.onStatusNotice?("缓存图片完整性校验失败（SHA-256 不一致），已跳过回放")
                    }
                    return
                }
                let mime = ImageTranscoder.detectFormat(imgData)?.mime ?? "image/tiff"
                let offer = ClipOfferPayload(
                    transferID: UUID(),
                    originPeerID: peerID,
                    kind: .image,
                    sha256: actualSHA,
                    totalBytes: UInt64(imgData.count),
                    chunkCount: self.chunkCount(for: UInt64(imgData.count)),
                    isConcealed: item.isConcealed,
                    mimeHint: mime,
                    summary: item.summary
                )
                Task { @MainActor [weak self] in
                    guard let self, expectedCommitRev == self.commitRevision else { return }
                    let liveShouldBroadcast = self.settings.syncEnabled && (!item.isConcealed || self.settings.syncConcealedPasswords)
                    self.commitImageToLocalPasteboardAsync(
                        offer: offer,
                        imageData: imgData,
                        recordHistory: false,
                        expectedCommitRev: expectedCommitRev,
                        requireConcealedEpoch: nil,
                        leaseRelease: nil
                    ) { [weak self] committed in
                        guard let self, committed else { return }
                        if item.isConcealed {
                            guard let epoch = capturedConcealedEpoch, self.concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                                self.onStatusNotice?("已写入本机剪贴板（隐私策略已变更，未发往对端）")
                                return
                            }
                        }
                        if liveShouldBroadcast, let targetPeerID = boundPeerID, self.currentActivePeerID() == targetPeerID {
                            self.dispatchOutboundWithHonestStatus(OutboundClipboardPayload(offer: offer, source: .inline(imgData), targetPeerID: targetPeerID, capturedConcealedEpoch: capturedConcealedEpoch))
                        } else {
                            self.onStatusNotice?("已写入本机剪贴板（当前未连接或已暂停跨机同步）")
                        }
                    }
                }
            }

        case .unavailable:
            onStatusNotice?("该条历史缓存已释放")
        }
    }

    @discardableResult
    public func sanitizeCurrentPasteboardToPlainText() -> Bool {
        let pb = pasteboard
        let rawTypes = Set((pb.types ?? []).map(\.rawValue))
        let isConcealed = !rawTypes.isDisjoint(with: Self.concealedTypes)

        guard let text = pb.string(forType: .string), !text.isEmpty else {
            onStatusNotice?("当前剪贴板无文本可净化")
            return false
        }
        let data = Data(text.utf8)
        let sha = PairingCrypto.sha256Hex(data)
        captureRevisionCounter.increment()
        commitRevision &+= 1
        loopGuard.beginRemoteWrite(contentHash: sha)
        pb.prepareForNewContents(with: .currentHostOnly)
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        if isConcealed {
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        }
        pb.writeObjects([item])
        loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)
        onStatusNotice?(isConcealed ? "已净化隐私文本为纯文本" : "已净化为纯文本（\(text.count) 字）")
        return true
    }

    /// Applies an incoming remote clipboard transfer with strict password policy (N06 shared epoch),
    /// revision ordering (S1-08), pixel budget (S1-09), off-MainActor disk unpack, and F06 final-commit memory lease release!
    public func applyRemoteTransfer(
        offer: ClipOfferPayload,
        hlc: HLCStamp,
        payload: TransferSource,
        capturedConcealedEpoch: UInt64? = nil,
        authenticatedPeerID: String? = nil,
        onPayloadConsumed: (@Sendable () -> Void)? = nil
    ) {
        let leaseToken = OnceLeaseRelease(onPayloadConsumed)
        let effectiveAuthPeer = authenticatedPeerID ?? offer.originPeerID
        guard settings.syncEnabled else {
            cleanupIfTempFile(payload)
            leaseToken.release()
            return
        }
        if let authCheck = isPeerAuthorizedProvider, !authCheck(effectiveAuthPeer) {
            cleanupIfTempFile(payload)
            leaseToken.release()
            return
        }
        let requireConcealedEpoch: UInt64?
        if offer.isConcealed {
            guard offer.kind != .files else {
                cleanupIfTempFile(payload)
                leaseToken.release()
                return
            }
            let effectiveEpoch = capturedConcealedEpoch ?? concealedPolicy.captureIfAllowed()
            guard let epoch = effectiveEpoch, concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                cleanupIfTempFile(payload)
                leaseToken.release()
                return
            }
            requireConcealedEpoch = epoch
        } else {
            requireConcealedEpoch = nil
        }

        guard loopGuard.shouldAcceptRemoteOffer(
            transferID: offer.transferID,
            originPeerID: offer.originPeerID,
            hlc: hlc,
            sha256: offer.sha256
        ) else {
            cleanupIfTempFile(payload)
            leaseToken.release()
            return
        }

        commitRevision &+= 1
        let expectedCommitRev = commitRevision
        // E04 v0.1.11 fix: Capture `historyClearRevision` at stage 0 BEFORE any background hop!
        let expectedHistoryClearRev = historyClearRevision

        switch offer.kind {
        case .text, .richText:
            defer { leaseToken.release() }
            if case .inline(let data) = payload {
                _ = commitInlineToLocalPasteboard(
                    offer: offer,
                    data: data,
                    recordHistory: true,
                    expectedCommitRev: expectedCommitRev,
                    requireConcealedEpoch: requireConcealedEpoch
                )
            } else {
                cleanupIfTempFile(payload)
            }

        case .image:
            workQueue.async { [weak self] in
                guard let self else {
                    Self.cleanupIfTempFileStatic(payload)
                    leaseToken.release()
                    return
                }
                let rawBytes: Data?
                switch payload {
                case .inline(let d):
                    rawBytes = d
                case .file(let url, _, let cleanup):
                    rawBytes = try? Data(contentsOf: url)
                    if cleanup { try? FileManager.default.removeItem(at: url) }
                }
                guard let rawImg = rawBytes, !rawImg.isEmpty else {
                    leaseToken.release()
                    return
                }
                if let epoch = requireConcealedEpoch, !self.concealedPolicy.isAllowed(capturedEpoch: epoch) {
                    leaseToken.release()
                    return
                }
                guard let meta = ImageTranscoder.inspectMetadata(rawImg) else {
                    leaseToken.release()
                    return
                }
                let pngBytes: Data
                if ImageTranscoder.isPNG(rawImg) {
                    pngBytes = rawImg
                } else {
                    guard meta.pixelCount <= ImageTranscoder.maxTIFFTranscodePixels,
                          let converted = ImageTranscoder.transcodeToPNG(rawImg) else {
                        leaseToken.release()
                        Task { @MainActor [weak self] in
                            self?.onStatusNotice?("接收图片超过安全像素上限，已跳过")
                        }
                        return
                    }
                    pngBytes = converted
                }

                // F06 + J01 + E04 fix: Do NOT release `leaseToken` here! Hand it through MainActor & second worker until pasteboard commit finishes!
                Task { @MainActor [weak self] in
                    guard let self, self.settings.syncEnabled, expectedCommitRev == self.commitRevision else {
                        leaseToken.release()
                        return
                    }
                    if let authCheck = self.isPeerAuthorizedProvider, !authCheck(effectiveAuthPeer) {
                        leaseToken.release()
                        return
                    }
                    if let epoch = requireConcealedEpoch, !self.concealedPolicy.isAllowed(capturedEpoch: epoch) {
                        leaseToken.release()
                        return
                    }
                    self.commitImageToLocalPasteboardAsync(
                        offer: offer,
                        imageData: pngBytes,
                        recordHistory: true,
                        expectedCommitRev: expectedCommitRev,
                        expectedHistoryClearRev: expectedHistoryClearRev,
                        requireConcealedEpoch: requireConcealedEpoch,
                        authenticatedPeerID: effectiveAuthPeer,
                        leaseRelease: leaseToken,
                        onDone: nil
                    )
                }
            }

        case .files:
            let fDir = filesCacheDir
            let maxBytes = UInt64(settings.maxArchiveMB) * 1024 * 1024
            workQueue.async { [weak self] in
                defer {
                    Self.cleanupIfTempFileStatic(payload)
                    leaseToken.release()
                }
                guard let self else { return }
                guard case .file(let archiveURL, _, _) = payload else { return }
                let destDir = fDir.appendingPathComponent(offer.transferID.uuidString, isDirectory: true)
                do {
                    // Q04 + E04 fix: Protect actual published directory (including `-2`/`-3` suffix) immediately on `workQueue`
                    // BEFORE any subsequent `clearHistory()` or `pruneDirectory` can run, and hold until MainActor commits!
                    let unpacked = try DirectoryArchive.unpackFromFileWithRoot(
                        archiveURL: archiveURL,
                        expectedSHA256: offer.sha256,
                        to: destDir,
                        maxPayloadBytes: maxBytes
                    )
                    let actualDestDir = unpacked.publishedDirectory
                    let actualPath = actualDestDir.standardizedFileURL.path
                    let extractedURLs = unpacked.topLevelItems
                    let registry = self.protectedCacheRegistry
                    registry.addInFlight(actualPath)
                    Self.pruneDirectory(fDir, maxItems: 16, protectingPaths: registry.allProtectedPaths())
                    Task { @MainActor [weak self] in
                        defer { registry.removeInFlight(actualPath) }
                        guard let self, self.settings.syncEnabled, expectedCommitRev == self.commitRevision else { return }
                        if let authCheck = self.isPeerAuthorizedProvider, !authCheck(effectiveAuthPeer) {
                            try? FileManager.default.removeItem(at: actualDestDir)
                            return
                        }
                        let pb = self.pasteboard
                        self.loopGuard.beginRemoteWrite(contentHash: offer.sha256)
                        pb.prepareForNewContents(with: .currentHostOnly)
                        let wrote = pb.writeObjects(extractedURLs as [NSURL])
                        self.loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)
                        if wrote {
                            self.activeProtectedCacheURL = actualDestDir
                            registry.setActive(actualPath)
                            if expectedHistoryClearRev == self.historyClearRevision {
                                self.recordHistory(
                                    offer: offer,
                                    byteCount: Int(min(offer.totalBytes, UInt64(Int.max))),
                                    storage: .unavailable,
                                    storedSHA256: offer.sha256,
                                    thumbnailPNG: nil,
                                    fromRemote: true
                                )
                            }
                        }
                    }
                } catch {
                    Task { @MainActor [weak self] in
                        // F19 fix: surface clipboard file unpack failures to persistent alert banner!
                        if let onError = self?.onErrorAlert {
                            onError("接收文件剪贴板解包失败：\(error.localizedDescription)")
                        } else {
                            self?.onStatusNotice?("接收文件解包失败：\(error.localizedDescription)")
                        }
                    }
                }
            }
        }
    }

    /// Testable entry point for packaging & dispatching local file URLs under full revision + targetPeerID guards.
    public func scheduleLocalFileBroadcastForTesting(urls: [URL]) -> Bool {
        let rev = captureRevisionCounter.increment()
        let frozenPeer = currentActivePeerID()
        return dispatchFileURLsCapture(
            fileURLs: urls,
            isConcealed: false,
            expectedRevision: rev,
            frozenPeerID: frozenPeer,
            maxArchiveMB: settings.maxArchiveMB
        )
    }

    /// Testable entry point exercising the REAL `pollTick()` debounce & policy/peer freeze pipeline (covers F01 + F02!).
    public func triggerPollTickForTesting() {
        pollTick()
    }

    // MARK: - Local Polling & Extraction

    private func dispatchOutboundWithHonestStatus(_ payload: OutboundClipboardPayload) {
        guard let onOutboundReady else {
            onStatusNotice?("已写入本机剪贴板（未挂载跨机发送通道）")
            return
        }
        onStatusNotice?("已写入本机剪贴板，正在发送至对端…")
        onOutboundReady(payload) { [weak self] result in
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch result {
                case .acceptedForSend:
                    break
                case .sentToWire:
                    self.onStatusNotice?("已写入本机并发送至对端")
                case .rejected(let reason):
                    self.onStatusNotice?("已写入本机剪贴板，但跨机发送失败：\(reason)")
                }
            }
        }
    }

    private func currentActivePeerID() -> String? {
        activeRemotePeerIDProvider?().flatMap { $0.isEmpty ? nil : $0 }
    }

    private func pollTick() {
        guard settings.syncEnabled else { return }
        let currentCount = pasteboard.changeCount
        guard loopGuard.shouldInspectLocalChange(changeCount: currentCount) else { return }

        let rev = captureRevisionCounter.increment()
        commitRevision &+= 1
        let observedCount = currentCount
        // F01 + F02 + N06 fix: freeze BOTH concealed policy epoch/state AND connected target peerID AT FIRST OBSERVATION!
        let frozenPeerID = currentActivePeerID()
        let capturedConcealedEpoch = concealedPolicy.currentEpoch
        let allowConcealedAtCapture = concealedPolicy.isEnabled

        debounceTask?.cancel()
        debounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 130_000_000)
            guard !Task.isCancelled else { return }
            self?.inspectAndBroadcastPasteboard(
                expectedRevision: rev,
                initialChangeCount: observedCount,
                frozenPeerID: frozenPeerID,
                expectedConcealedEpoch: capturedConcealedEpoch,
                allowConcealedAtCapture: allowConcealedAtCapture,
                retryAttempt: 0
            )
        }
    }

    private func inspectAndBroadcastPasteboard(
        expectedRevision: UInt64,
        initialChangeCount: Int,
        frozenPeerID: String?,
        expectedConcealedEpoch: UInt64,
        allowConcealedAtCapture: Bool,
        retryAttempt: Int
    ) {
        guard settings.syncEnabled, expectedRevision == captureRevisionCounter.value else { return }
        let pb = pasteboard
        let currentCount = pb.changeCount
        if currentCount != initialChangeCount {
            // N02 fix: NEVER consume a newer pasteboard changeCount under the old task's frozen peer/policy snapshot!
            // Re-run pollTick() so a brand-new local event gets its own fresh snapshot (and remote writes remain suppressed).
            pollTick()
            return
        }

        let items = pb.pasteboardItems ?? []
        let allTypes = Set(items.flatMap { $0.types.map(\.rawValue) })
        guard !allTypes.isEmpty else { return }

        if allTypes.contains(Self.localOnlyMarkerType.rawValue) {
            return
        }

        let isConcealed = !allTypes.isDisjoint(with: Self.concealedTypes)
        // F01 + N06 fix: concealed content MUST pass BOTH the original capture-time policy snapshot AND live shared epoch!
        if isConcealed {
            guard allowConcealedAtCapture,
                  settings.syncConcealedPasswords,
                  concealedPolicy.isAllowed(capturedEpoch: expectedConcealedEpoch) else {
                return
            }
        }

        let currentSettings = settings
        let expectedHistoryClearRev = historyClearRevision
        let peerID = localPeerID
        // F02 fix: NEVER re-read a fresh peerID here! Only keep frozen target if connection did not switch away!
        let validatedTargetPeerID: String? = {
            guard let frozen = frozenPeerID, currentActivePeerID() == frozen else { return nil }
            return frozen
        }()

        let fileURLs = extractResolvedFileURLs(from: items)
        let primaryImageItem = items.first { $0.types.contains(.png) || $0.types.contains(.tiff) }
        var imagePayload: Data? = nil
        if let imgItem = primaryImageItem {
            if imgItem.types.contains(.png), let d = imgItem.data(forType: .png), !d.isEmpty {
                imagePayload = d
            } else if imgItem.types.contains(.tiff), let d = imgItem.data(forType: .tiff), !d.isEmpty {
                imagePayload = d
            } else if retryAttempt == 0 {
                // Propagate the EXACT frozen peer & concealed policy snapshot across the 60 ms provider retry!
                debounceTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(nanoseconds: 60_000_000)
                    guard !Task.isCancelled else { return }
                    self?.inspectAndBroadcastPasteboard(
                        expectedRevision: expectedRevision,
                        initialChangeCount: currentCount,
                        frozenPeerID: frozenPeerID,
                        expectedConcealedEpoch: expectedConcealedEpoch,
                        allowConcealedAtCapture: allowConcealedAtCapture,
                        retryAttempt: 1
                    )
                }
                return
            }
        }

        let primaryItemFileURL: URL? = primaryImageItem
            .flatMap { $0.string(forType: .fileURL) }
            .flatMap { URL(string: $0) }
            .map { ($0 as NSURL).filePathURL ?? $0 }

        let isFinderNativeFileCopy = !fileURLs.isEmpty && isLikelyFinderFileCopy(items: items, fileURLs: fileURLs)
        let isWeChatHybridImage = (imagePayload != nil)
            && (fileURLs.count == 1)
            && (primaryItemFileURL?.standardizedFileURL == fileURLs[0].standardizedFileURL)
            && !isFinderNativeFileCopy
            && isImageFileURL(fileURLs[0])

        // Priority 1: Pure Image OR WeChat/QQ hybrid screenshot
        if let imgData = imagePayload, (fileURLs.isEmpty || isWeChatHybridImage) {
            let imgDir = imageCacheDir
            workQueue.async { [weak self] in
                guard let self else { return }
                let maxBytes = currentSettings.maxImageMB * 1024 * 1024
                guard let meta = ImageTranscoder.inspectMetadata(imgData) else { return }
                // N09 fix: Inspect actual header magic/container format instead of trusting declared `.png` pasteboard UTI!
                let detectedFormat = ImageTranscoder.detectFormat(imgData)
                let actualIsPNG = ImageTranscoder.isPNG(imgData)
                let outboundBytes: Data
                let mime: String
                let cacheExt: String

                if actualIsPNG {
                    outboundBytes = imgData
                    mime = "image/png"
                    cacheExt = "png"
                } else if currentSettings.transcodeLargeTiffToPNG {
                    guard meta.pixelCount <= ImageTranscoder.maxTIFFTranscodePixels else {
                        Task { @MainActor [weak self] in
                            self?.onStatusNotice?("图片像素超过安全解码上限（\(meta.width)×\(meta.height)），已跳过")
                        }
                        return
                    }
                    outboundBytes = ImageTranscoder.transcodeToPNG(imgData) ?? imgData
                    let outFormat = ImageTranscoder.detectFormat(outboundBytes)
                    mime = outFormat?.mime ?? detectedFormat?.mime ?? "image/tiff"
                    cacheExt = outFormat?.fileExtension ?? detectedFormat?.fileExtension ?? "tiff"
                } else {
                    outboundBytes = imgData
                    mime = detectedFormat?.mime ?? "image/tiff"
                    cacheExt = detectedFormat?.fileExtension ?? "tiff"
                }

                guard outboundBytes.count <= maxBytes else {
                    Task { @MainActor [weak self] in
                        self?.onStatusNotice?("图片超过上限 (\(currentSettings.maxImageMB) MB)，已跳过")
                    }
                    return
                }

                let sha = PairingCrypto.sha256Hex(outboundBytes)
                guard self.loopGuard.shouldBroadcastLocalContent(sha256: sha) else { return }

                let thumb = isConcealed ? nil : ImageTranscoder.makeThumbnailPNG(outboundBytes, maxPixelSize: 96)
                let summary = "图片 (\(ByteCountFormatter.string(fromByteCount: Int64(outboundBytes.count), countStyle: .file)))"
                let offer = ClipOfferPayload(
                    transferID: UUID(),
                    originPeerID: peerID,
                    kind: .image,
                    sha256: sha,
                    totalBytes: UInt64(outboundBytes.count),
                    chunkCount: self.chunkCount(for: UInt64(outboundBytes.count)),
                    isConcealed: isConcealed,
                    mimeHint: mime,
                    summary: summary
                )

                var storage: HistoryStorage = .unavailable
                var inFlightLocalCachedPath: String? = nil
                let registry = self.protectedCacheRegistry
                if !isConcealed {
                    if outboundBytes.count <= Self.maxInlineHistoryItemBytes {
                        storage = .inline(outboundBytes)
                    } else {
                        let cachedURL = imgDir.appendingPathComponent("local-\(offer.transferID.uuidString).\(cacheExt)")
                        try? FileManager.default.createDirectory(at: imgDir, withIntermediateDirectories: true)
                        if (try? outboundBytes.write(to: cachedURL, options: .atomic)) != nil {
                            let stdPath = cachedURL.standardizedFileURL.path
                            // E04 fix: Hold cross-queue in-flight protection BEFORE prune and across MainActor hop!
                            registry.addInFlight(stdPath)
                            inFlightLocalCachedPath = stdPath
                            storage = .cachedFile(cachedURL)
                            let prot = registry.allProtectedPaths()
                            Self.pruneDirectory(imgDir, maxItems: 35, protectingPaths: prot)
                        }
                    }
                }

                Task { @MainActor [weak self] in
                    defer {
                        if let inFlightLocalCachedPath {
                            registry.removeInFlight(inFlightLocalCachedPath)
                        }
                    }
                    guard let self,
                          self.settings.syncEnabled,
                          expectedRevision == self.captureRevisionCounter.value else {
                        if case .cachedFile(let url) = storage { try? FileManager.default.removeItem(at: url) }
                        return
                    }
                    if isConcealed {
                        guard allowConcealedAtCapture,
                              self.settings.syncConcealedPasswords,
                              self.concealedPolicy.isAllowed(capturedEpoch: expectedConcealedEpoch) else { return }
                    }
                    // Q01 + E04 fix: Freeze whether this concealed item was actually hidden from history at recordHistory time,
                    // AND never resurrect a local cached image into history if `clearHistory()` fired while it was in-flight!
                    let hiddenFromHistoryAtRecord = self.settings.hideConcealedFromHistory
                    if expectedHistoryClearRev == self.historyClearRevision {
                        self.recordHistory(
                            offer: offer,
                            byteCount: outboundBytes.count,
                            storage: storage,
                            storedSHA256: sha,
                            thumbnailPNG: thumb,
                            fromRemote: false
                        )
                    } else if case .cachedFile(let url) = storage {
                        try? FileManager.default.removeItem(at: url)
                    }
                    if let targetPeerID = validatedTargetPeerID, self.currentActivePeerID() == targetPeerID {
                        let epoch: UInt64? = isConcealed ? expectedConcealedEpoch : nil
                        let payload = OutboundClipboardPayload(offer: offer, source: .inline(outboundBytes), targetPeerID: targetPeerID, capturedConcealedEpoch: epoch)
                        self.onOutboundReady?(payload) { [weak self] result in
                            guard isConcealed, hiddenFromHistoryAtRecord else { return }
                            Task { @MainActor [weak self] in
                                guard let self else { return }
                                switch result {
                                case .acceptedForSend: break
                                case .sentToWire: self.onStatusNotice?("已加密发送密码（历史已隐身）")
                                case .rejected(let reason): self.onStatusNotice?("密码跨机发送失败（\(reason)，历史已隐身）")
                                }
                            }
                        }
                    } else if isConcealed && hiddenFromHistoryAtRecord {
                        self.onStatusNotice?("已复制密码（当前未连接或设备已切换，历史已隐身）")
                    }
                }
            }
            return
        }

        // Priority 2: Files & Nested Folders (F02: reuses the EXACT frozenPeerID from first pollTick observation!)
        if !fileURLs.isEmpty {
            _ = dispatchFileURLsCapture(
                fileURLs: fileURLs,
                isConcealed: isConcealed,
                expectedRevision: expectedRevision,
                frozenPeerID: validatedTargetPeerID,
                maxArchiveMB: currentSettings.maxArchiveMB
            )
            return
        }

        // Priority 3: Rich Text or Pure UTF-8 Text
        let primaryTextItem = items.first { $0.string(forType: .string) != nil }
        guard let plainText = primaryTextItem?.string(forType: .string), !plainText.isEmpty else { return }

        let htmlData = (!isConcealed && currentSettings.richTextFidelityEnabled) ? primaryTextItem?.data(forType: .html) : nil
        let rtfData = (!isConcealed && currentSettings.richTextFidelityEnabled) ? primaryTextItem?.data(forType: .rtf) : nil
        let hasRich = (htmlData != nil && !(htmlData!.isEmpty)) || (rtfData != nil && !(rtfData!.isEmpty))

        let wireData: Data
        let kind: ClipboardKind
        let mime: String
        if hasRich {
            wireData = RichTextCodec.encode(RichTextRepresentation(plainText: plainText, htmlData: htmlData, rtfData: rtfData))
            kind = .richText
            mime = "application/x-maclink-richtext"
        } else {
            wireData = Data(plainText.utf8)
            kind = .text
            mime = "text/plain"
        }

        guard UInt64(wireData.count) <= MacLinkConstants.maxTextBytes else { return }
        let sha = PairingCrypto.sha256Hex(wireData)
        guard loopGuard.shouldBroadcastLocalContent(sha256: sha) else { return }

        let preview = isConcealed
            ? "•••••••• (隐私密码)"
            : String(plainText.replacingOccurrences(of: "\n", with: " ").prefix(48))
        let offer = ClipOfferPayload(
            transferID: UUID(),
            originPeerID: peerID,
            kind: kind,
            sha256: sha,
            totalBytes: UInt64(wireData.count),
            chunkCount: chunkCount(for: UInt64(wireData.count)),
            isConcealed: isConcealed,
            mimeHint: mime,
            summary: hasRich ? "\(preview) [富文本]" : preview
        )
        let storage: HistoryStorage = (!isConcealed && wireData.count <= Self.maxInlineHistoryItemBytes) ? .inline(wireData) : .unavailable
        // Q01 fix: Freeze whether this concealed item was actually hidden from history at recordHistory time!
        let hiddenFromHistoryAtRecord = settings.hideConcealedFromHistory
        recordHistory(
            offer: offer,
            byteCount: wireData.count,
            storage: storage,
            storedSHA256: sha,
            thumbnailPNG: nil,
            fromRemote: false
        )
        if let targetPeerID = validatedTargetPeerID, currentActivePeerID() == targetPeerID {
            let epoch: UInt64? = isConcealed ? expectedConcealedEpoch : nil
            let payload = OutboundClipboardPayload(offer: offer, source: .inline(wireData), targetPeerID: targetPeerID, capturedConcealedEpoch: epoch)
            onOutboundReady?(payload) { [weak self] result in
                guard isConcealed, hiddenFromHistoryAtRecord else { return }
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    switch result {
                    case .acceptedForSend: break
                    case .sentToWire: self.onStatusNotice?("已加密发送密码（历史已隐身）")
                    case .rejected(let reason): self.onStatusNotice?("密码跨机发送失败（\(reason)，历史已隐身）")
                    }
                }
            }
        } else if isConcealed && hiddenFromHistoryAtRecord {
            onStatusNotice?("已复制密码（当前未连接或设备已切换，历史已隐身）")
        }
    }

    @discardableResult
    private func dispatchFileURLsCapture(
        fileURLs: [URL],
        isConcealed: Bool,
        expectedRevision: UInt64,
        frozenPeerID: String?,
        maxArchiveMB: Int
    ) -> Bool {
        if isConcealed {
            onStatusNotice?("已跳过敏感标记文件（遵循隐私零落盘策略）")
            return false
        }
        // F02 fix: strictly require non-empty frozenPeerID captured at first observation (never re-fetch!)
        guard let boundPeerID = frozenPeerID, !boundPeerID.isEmpty, currentActivePeerID() == boundPeerID else {
            return false
        }
        let peerID = localPeerID
        let outDir = stagingArchiveDir
        let maxPayloadBytes = UInt64(maxArchiveMB) * 1024 * 1024
        let transferID = UUID()
        let revBox = captureRevisionCounter
        let expectedHistoryClearRev = historyClearRevision

        workQueue.async { [weak self] in
            guard let self else { return }
            let archiveURL = outDir.appendingPathComponent("clip-\(transferID.uuidString).mlar")
            do {
                let artifact = try DirectoryArchive.packToFile(
                    urls: fileURLs,
                    destinationArchiveURL: archiveURL,
                    maxPayloadBytes: maxPayloadBytes,
                    shouldCancel: { revBox.value != expectedRevision }
                )
                guard self.loopGuard.shouldBroadcastLocalContent(sha256: artifact.sha256) else {
                    try? FileManager.default.removeItem(at: archiveURL)
                    return
                }
                let label = artifact.topLevelNames.count == 1
                    ? artifact.topLevelNames[0]
                    : "\(artifact.topLevelNames.first ?? "文件") 等 \(artifact.topLevelNames.count) 项"
                let offer = ClipOfferPayload(
                    transferID: transferID,
                    originPeerID: peerID,
                    kind: .files,
                    sha256: artifact.sha256,
                    totalBytes: artifact.archiveByteCount,
                    chunkCount: self.chunkCount(for: artifact.archiveByteCount),
                    isConcealed: false,
                    mimeHint: "application/x-maclink-archive",
                    summary: "文件：\(label)",
                    filename: artifact.topLevelNames.first
                )
                let source = TransferSource.file(url: archiveURL, byteCount: artifact.archiveByteCount, cleanupAfterSend: true)
                Task { @MainActor [weak self] in
                    guard let self,
                          self.settings.syncEnabled,
                          expectedRevision == self.captureRevisionCounter.value,
                          self.currentActivePeerID() == boundPeerID else {
                        try? FileManager.default.removeItem(at: archiveURL)
                        return
                    }
                    if expectedHistoryClearRev == self.historyClearRevision {
                        self.recordHistory(
                            offer: offer,
                            byteCount: Int(min(artifact.archiveByteCount, UInt64(Int.max))),
                            storage: .unavailable,
                            storedSHA256: artifact.sha256,
                            thumbnailPNG: nil,
                            fromRemote: false
                        )
                    }
                    self.onOutboundReady?(OutboundClipboardPayload(offer: offer, source: source, targetPeerID: boundPeerID)) { _ in }
                }
            } catch MacLinkError.cancelled {
                try? FileManager.default.removeItem(at: archiveURL)
            } catch {
                try? FileManager.default.removeItem(at: archiveURL)
                Task { @MainActor [weak self] in
                    self?.onStatusNotice?("文件打包跳过：\(error.localizedDescription)")
                }
            }
        }
        return true
    }

    // MARK: - Remote Commit -> Local NSPasteboard

    @discardableResult
    private func commitInlineToLocalPasteboard(
        offer: ClipOfferPayload,
        data: Data,
        recordHistory shouldRecord: Bool,
        expectedCommitRev: UInt64,
        requireConcealedEpoch: UInt64?
    ) -> Bool {
        guard expectedCommitRev == commitRevision else { return false }
        if let epoch = requireConcealedEpoch {
            guard settings.syncConcealedPasswords && concealedPolicy.isAllowed(capturedEpoch: epoch) else { return false }
        }
        let pb = pasteboard
        loopGuard.beginRemoteWrite(contentHash: offer.sha256)

        var wrote = false
        switch offer.kind {
        case .text:
            if let text = String(data: data, encoding: .utf8) {
                pb.prepareForNewContents(with: .currentHostOnly)
                let item = NSPasteboardItem()
                item.setString(text, forType: .string)
                if offer.isConcealed {
                    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                }
                wrote = pb.writeObjects([item])
            }

        case .richText:
            if let rep = try? RichTextCodec.decode(data) {
                pb.prepareForNewContents(with: .currentHostOnly)
                let item = NSPasteboardItem()
                if !rep.plainText.isEmpty { item.setString(rep.plainText, forType: .string) }
                if let html = rep.htmlData, !html.isEmpty { item.setData(html, forType: .html) }
                if let rtf = rep.rtfData, !rtf.isEmpty { item.setData(rtf, forType: .rtf) }
                if offer.isConcealed {
                    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                }
                wrote = pb.writeObjects([item])
            }

        case .image:
            loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)
            commitImageToLocalPasteboardAsync(
                offer: offer,
                imageData: data,
                recordHistory: shouldRecord,
                expectedCommitRev: expectedCommitRev,
                requireConcealedEpoch: requireConcealedEpoch,
                leaseRelease: nil,
                onDone: nil
            )
            return true

        case .files:
            break
        }

        loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)
        if wrote && shouldRecord {
            let storage: HistoryStorage = (!offer.isConcealed && data.count <= Self.maxInlineHistoryItemBytes) ? .inline(data) : .unavailable
            let actualSHA = PairingCrypto.sha256Hex(data)
            recordHistory(
                offer: offer,
                byteCount: data.count,
                storage: storage,
                storedSHA256: actualSHA,
                thumbnailPNG: nil,
                fromRemote: true
            )
        }
        return wrote
    }

    /// F06 + F22 + N06 + N09 + J01 + E04 fix: Detects true image format from bytes, holds upstream memory lease until final
    /// pasteboard commit/cancel completes, freezes `historyClearRevision` at stage 0, and re-verifies concealed epoch & peer auth!
    private func commitImageToLocalPasteboardAsync(
        offer: ClipOfferPayload,
        imageData: Data,
        recordHistory shouldRecord: Bool,
        expectedCommitRev: UInt64,
        expectedHistoryClearRev: UInt64? = nil,
        requireConcealedEpoch: UInt64?,
        authenticatedPeerID: String? = nil,
        leaseRelease: OnceLeaseRelease?,
        onDone: (@MainActor @Sendable (Bool) -> Void)?
    ) {
        let dualWrite = settings.wechatDualWriteEnabled && !offer.isConcealed
        let imgDir = imageCacheDir
        let isConcealed = offer.isConcealed
        let frozenHistoryClearRev = expectedHistoryClearRev ?? historyClearRevision

        workQueue.async { [weak self] in
            guard let self else {
                leaseRelease?.release()
                if let onDone {
                    Task { @MainActor in onDone(false) }
                }
                return
            }
            if let epoch = requireConcealedEpoch, !self.concealedPolicy.isAllowed(capturedEpoch: epoch) {
                leaseRelease?.release()
                if let onDone {
                    Task { @MainActor in onDone(false) }
                }
                return
            }
            let inputFormat = ImageTranscoder.detectFormat(imageData)
            let inputIsPNG = ImageTranscoder.isPNG(imageData)
            var pngBytes: Data? = inputIsPNG ? imageData : nil
            var tiffBytes: Data? = (!inputIsPNG && (inputFormat?.mime == "image/tiff" || inputFormat == nil)) ? imageData : nil
            var cachedFileURL: URL?

            let actualStoredSHA = PairingCrypto.sha256Hex(imageData)

            if dualWrite {
                try? FileManager.default.createDirectory(at: imgDir, withIntermediateDirectories: true)
                let ext = inputFormat?.fileExtension ?? (inputIsPNG ? "png" : "tiff")
                let candidateURL = imgDir.appendingPathComponent("clip-\(offer.transferID.uuidString).\(ext)")
                if (try? imageData.write(to: candidateURL, options: .atomic)) != nil {
                    cachedFileURL = candidateURL
                    let prot = self.protectedCacheRegistry.allProtectedPaths().union([candidateURL.standardizedFileURL.path])
                    Self.pruneDirectory(imgDir, maxItems: 35, protectingPaths: prot)
                }
                if inputIsPNG {
                    if imageData.count <= 24 * 1024 * 1024 {
                        tiffBytes = ImageTranscoder.transcodeToTIFF(imageData)
                    }
                } else if let meta = ImageTranscoder.inspectMetadata(imageData),
                          meta.pixelCount <= ImageTranscoder.maxTIFFTranscodePixels {
                    pngBytes = ImageTranscoder.transcodeToPNG(imageData)
                }
            }

            // R03 fix: Ensure at least one valid pasteboard image representation exists (e.g. JPEG/HEIC with both TIFF transcode
            // and dual-write disabled) BEFORE wiping the user's current pasteboard!
            if pngBytes == nil && tiffBytes == nil && cachedFileURL == nil {
                if let meta = ImageTranscoder.inspectMetadata(imageData),
                   meta.pixelCount <= ImageTranscoder.maxTIFFTranscodePixels {
                    pngBytes = ImageTranscoder.transcodeToPNG(imageData)
                }
            }
            guard pngBytes != nil || tiffBytes != nil || cachedFileURL != nil else {
                leaseRelease?.release()
                if let onDone {
                    Task { @MainActor in onDone(false) }
                }
                return
            }

            let thumb = isConcealed ? nil : ImageTranscoder.makeThumbnailPNG(imageData, maxPixelSize: 96)
            let registry = self.protectedCacheRegistry
            let inFlightImagePath = cachedFileURL?.standardizedFileURL.path
            if let inFlightImagePath {
                registry.addInFlight(inFlightImagePath)
            }

            Task { @MainActor [weak self] in
                // F06 + E04 fix: Release memory lease and in-flight cache guard strictly AFTER pasteboard write (or abort)!
                defer {
                    if let inFlightImagePath { registry.removeInFlight(inFlightImagePath) }
                    leaseRelease?.release()
                }
                guard let self else {
                    if let url = cachedFileURL { try? FileManager.default.removeItem(at: url) }
                    onDone?(false)
                    return
                }
                guard expectedCommitRev == self.commitRevision else {
                    if let url = cachedFileURL { try? FileManager.default.removeItem(at: url) }
                    onDone?(false)
                    return
                }
                if let authPeer = authenticatedPeerID, let authCheck = self.isPeerAuthorizedProvider, !authCheck(authPeer) {
                    if let url = cachedFileURL { try? FileManager.default.removeItem(at: url) }
                    onDone?(false)
                    return
                }
                if let epoch = requireConcealedEpoch {
                    guard self.settings.syncConcealedPasswords && self.concealedPolicy.isAllowed(capturedEpoch: epoch) else {
                        if let url = cachedFileURL { try? FileManager.default.removeItem(at: url) }
                        onDone?(false)
                        return
                    }
                }
                let pb = self.pasteboard
                var echoHashes = [offer.sha256, actualStoredSHA]
                if let pngBytes, !inputIsPNG {
                    echoHashes.append(PairingCrypto.sha256Hex(pngBytes))
                }
                self.loopGuard.beginRemoteWrite(contentHashes: echoHashes)
                pb.prepareForNewContents(with: .currentHostOnly)
                let item = NSPasteboardItem()
                if let pngBytes {
                    item.setData(pngBytes, forType: .png)
                }
                if let tiffBytes {
                    item.setData(tiffBytes, forType: .tiff)
                }
                if let url = cachedFileURL {
                    item.setString(url.absoluteString, forType: .fileURL)
                }
                if isConcealed {
                    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                }
                let wrote = pb.writeObjects([item])
                self.loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)

                if wrote {
                    if let url = cachedFileURL {
                        self.activeProtectedCacheURL = url
                        registry.setActive(url.standardizedFileURL.path)
                    }
                    if shouldRecord && frozenHistoryClearRev == self.historyClearRevision {
                        let storage: HistoryStorage
                        if isConcealed {
                            storage = .unavailable
                        } else if imageData.count <= Self.maxInlineHistoryItemBytes {
                            storage = .inline(imageData)
                        } else if let url = cachedFileURL {
                            storage = .cachedFile(url)
                        } else {
                            storage = .unavailable
                        }
                        self.recordHistory(
                            offer: offer,
                            byteCount: imageData.count,
                            storage: storage,
                            storedSHA256: actualStoredSHA,
                            thumbnailPNG: thumb,
                            fromRemote: true
                        )
                    }
                }
                onDone?(wrote)
            }
        }
    }

    private func recordHistory(
        offer: ClipOfferPayload,
        byteCount: Int,
        storage: HistoryStorage,
        storedSHA256: String,
        thumbnailPNG: Data?,
        fromRemote: Bool
    ) {
        if offer.isConcealed && settings.hideConcealedFromHistory {
            // H03 fix: Do NOT falsely claim outbound concealed copy is synced before transport confirms wire send!
            if fromRemote {
                onStatusNotice?("已加密接收密码（历史已隐身）")
            }
            return
        }
        let entry = ClipboardHistoryItem(
            id: offer.transferID,
            kind: offer.kind,
            summary: offer.summary,
            byteCount: byteCount,
            timestamp: Date(),
            fromRemote: fromRemote,
            isConcealed: offer.isConcealed,
            storage: storage,
            thumbnailPNG: thumbnailPNG,
            sha256: offer.sha256,
            storedSHA256: storedSHA256
        )
        history.removeAll { $0.sha256 == offer.sha256 || $0.storedSHA256 == storedSHA256 }
        history.insert(entry, at: 0)
        if history.count > settings.historyLimit {
            let evicted = history.suffix(history.count - settings.historyLimit)
            let protectedPath = activeProtectedCacheURL?.standardizedFileURL.path
            for ev in evicted {
                if case .cachedFile(let url) = ev.storage, url.standardizedFileURL.path != protectedPath {
                    try? FileManager.default.removeItem(at: url)
                }
            }
            history.removeLast(history.count - settings.historyLimit)
        }
        enforceInlineHistoryMemoryBudget()
        onHistoryChanged?(history)
    }

    private func markHistoryUnavailable(id: UUID) {
        guard let idx = history.firstIndex(where: { $0.id == id }) else { return }
        let old = history[idx]
        history[idx] = ClipboardHistoryItem(
            id: old.id,
            kind: old.kind,
            summary: old.summary,
            byteCount: old.byteCount,
            timestamp: old.timestamp,
            fromRemote: old.fromRemote,
            isConcealed: old.isConcealed,
            storage: .unavailable,
            thumbnailPNG: old.thumbnailPNG,
            sha256: old.sha256,
            storedSHA256: old.storedSHA256
        )
        onHistoryChanged?(history)
    }

    private func enforceInlineHistoryMemoryBudget() {
        var used = 0
        for i in history.indices {
            if case .inline(let d) = history[i].storage {
                if used + d.count <= Self.maxTotalInlineHistoryBytes {
                    used += d.count
                } else {
                    let old = history[i]
                    history[i] = ClipboardHistoryItem(
                        id: old.id,
                        kind: old.kind,
                        summary: old.summary,
                        byteCount: old.byteCount,
                        timestamp: old.timestamp,
                        fromRemote: old.fromRemote,
                        isConcealed: old.isConcealed,
                        storage: .unavailable,
                        thumbnailPNG: old.thumbnailPNG,
                        sha256: old.sha256,
                        storedSHA256: old.storedSHA256
                    )
                }
            }
        }
    }

    // MARK: - Helpers

    private func extractResolvedFileURLs(from items: [NSPasteboardItem]) -> [URL] {
        var urls: [URL] = []
        for item in items {
            if let str = item.string(forType: .fileURL),
               let rawURL = URL(string: str) {
                let resolved = (rawURL as NSURL).filePathURL ?? rawURL
                if resolved.isFileURL && FileManager.default.fileExists(atPath: resolved.path) {
                    urls.append(resolved)
                }
            }
        }
        return urls
    }

    private func isLikelyFinderFileCopy(items: [NSPasteboardItem], fileURLs: [URL]) -> Bool {
        guard let firstURL = fileURLs.first else { return false }
        let pathLower = firstURL.path.lowercased()
        if pathLower.contains("com.tencent.xinwechat")
            || pathLower.contains("com.tencent.qq")
            || pathLower.contains("/containers/com.tencent.")
            || pathLower.contains("/caches/maclinkall/") {
            return false
        }
        if fileURLs.count > 1 { return true }
        let ext = firstURL.pathExtension.lowercased()
        if ext == "gif" || ext == "heic" || ext == "svg" || ext == "webp" { return true }
        let itemTypes = Set(items.flatMap { $0.types.map(\.rawValue) })
        if itemTypes.contains("com.apple.finder.node") || itemTypes.contains("NSFilenamesPboardType") {
            return true
        }
        return false
    }

    private func isImageFileURL(_ url: URL) -> Bool {
        let ext = url.pathExtension.lowercased()
        return ["png", "jpg", "jpeg", "tiff", "tif", "heic", "webp", "bmp", "gif"].contains(ext)
    }

    private nonisolated func chunkCount(for byteCount: UInt64) -> UInt32 {
        if byteCount == 0 { return 1 }
        let chunkSize = UInt64(MacLinkConstants.defaultChunkSize)
        return UInt32((byteCount + chunkSize - 1) / chunkSize)
    }

    private func mimeHint(for kind: ClipboardKind) -> String {
        switch kind {
        case .text: return "text/plain"
        case .richText: return "application/x-maclink-richtext"
        case .image: return "image/png"
        case .files: return "application/x-maclink-archive"
        }
    }

    private func cleanupIfTempFile(_ payload: TransferSource) {
        Self.cleanupIfTempFileStatic(payload)
    }

    private nonisolated static func cleanupIfTempFileStatic(_ payload: TransferSource) {
        if case .file(let url, _, true) = payload {
            try? FileManager.default.removeItem(at: url)
        }
    }

    private nonisolated static func pruneDirectory(_ dir: URL, maxItems: Int, protectingPaths: Set<String>) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ), entries.count > maxItems else {
            return
        }
        let sorted = entries.sorted { a, b in
            let da = (try? a.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            let db = (try? b.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            return da > db
        }
        for old in sorted.dropFirst(maxItems) {
            if protectingPaths.contains(old.standardizedFileURL.path) { continue }
            try? fm.removeItem(at: old)
        }
    }

    private nonisolated static func cleanupDirectory(_ dir: URL, protectingPaths: Set<String>) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { return }
        for entry in entries {
            if protectingPaths.contains(entry.standardizedFileURL.path) { continue }
            try? fm.removeItem(at: entry)
        }
    }
}
