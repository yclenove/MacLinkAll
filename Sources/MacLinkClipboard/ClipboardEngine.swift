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
    /// S1-A fix: SHA-256 of the ACTUAL bytes stored in `storage` (e.g. transcoded PNG bytes when receiver converted TIFF -> PNG!)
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
    /// S0-09 fix: mandatory non-empty bound target peerID captured BEFORE any async background work!
    public let targetPeerID: String

    public init(offer: ClipOfferPayload, source: TransferSource, targetPeerID: String) {
        self.offer = offer
        self.source = source
        self.targetPeerID = targetPeerID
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
            // S0-03 + S2-A fix: disabling concealed password sync increments ONLY `concealedPolicyRevision`
            // so in-flight concealed captures/commits/transfers abort immediately WITHOUT killing normal files/screenshots!
            if oldValue.syncConcealedPasswords && !settings.syncConcealedPasswords {
                concealedPolicyRevision &+= 1
                onCancelConcealedTransfers?()
            }
        }
    }
    public private(set) var history: [ClipboardHistoryItem] = []

    public var onOutboundReady: ((OutboundClipboardPayload) -> Void)?
    public var onHistoryChanged: (([ClipboardHistoryItem]) -> Void)?
    public var onStatusNotice: ((String) -> Void)?
    public var onPauseRequestedCancel: (() -> Void)?
    public var onCancelConcealedTransfers: (() -> Void)?
    public var activeRemotePeerIDProvider: (() -> String?)?

    private let localPeerID: String
    private let pasteboard: NSPasteboard
    private let loopGuard: LoopGuard
    private var pollTimer: Timer?
    private var debounceTask: Task<Void, Never>?
    /// Atomic capture revision so background `DirectoryArchive.packToFile` can abort mid-pack on newer copy/replay!
    private let captureRevisionCounter = AtomicRevision()
    /// Monotonic revision guarding ALL async commits (local replay & remote image/file unpack) against overwriting newer clipboard content
    private var commitRevision: UInt64 = 0
    /// S0-03 + S2-A: Independent monotonic revision strictly for concealed password policy transitions
    private var concealedPolicyRevision: UInt64 = 0
    private var activeProtectedCacheURL: URL?
    private let workQueue = DispatchQueue(label: "com.maclinkall.clipboard.work", qos: .userInitiated)

    private var imageCacheDir: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll/ClipboardImages", isDirectory: true)
    }

    private var filesCacheDir: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll/ClipboardFiles", isDirectory: true)
    }

    private var stagingArchiveDir: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll/OutboundArchives", isDirectory: true)
    }

    public init(
        localPeerID: String,
        settings: ClipboardSettings = ClipboardSettings(),
        pasteboard: NSPasteboard = .general
    ) {
        self.localPeerID = localPeerID
        self.pasteboard = pasteboard
        self.settings = settings
        self.loopGuard = LoopGuard(localPeerID: localPeerID)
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

    /// S0-05: Writes a local-only secret (such as pairing code) to NSPasteboard WITHOUT ever being captured,
    /// stored in history, or synced to any remote peer!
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
        history.removeAll()
        onHistoryChanged?(history)
        let imgDir = imageCacheDir
        let fDir = filesCacheDir
        let protectedPath = activeProtectedCacheURL?.standardizedFileURL.path
        workQueue.async {
            Self.cleanupDirectory(imgDir, protectingPath: protectedPath)
            Self.cleanupDirectory(fDir, protectingPath: protectedPath)
        }
    }

    /// Explicit user-triggered clipboard read test for macOS 27.2+ paste permission diagnostics.
    /// S2 fix: Only reports `.restricted` when standard readable types are declared yet read empty (never false-alarms on private app types!).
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

    /// S0-04 + S0-03 + S0-09 + S1-08 + S1-A:
    /// - Increments BOTH `captureRevision` and `commitRevision` so in-flight Finder packs NEVER outrank a newer history replay!
    /// - Verifies cached file SHA-256 against `storedSHA256` (handles receiver-side TIFF->PNG transcoding cleanly!)
    /// - Captures non-empty target `boundPeerID` up front so async cache replay NEVER leaks to a newly switched peer!
    public func replayHistoryItem(_ item: ClipboardHistoryItem) {
        guard item.canReplay else {
            markHistoryUnavailable(id: item.id)
            onStatusNotice?("该条历史缓存已释放或失效，无法回放")
            return
        }
        // S1-08 fix: invalidate any in-flight local capture / background Finder pack immediately!
        debounceTask?.cancel()
        debounceTask = nil
        captureRevisionCounter.increment()
        commitRevision &+= 1
        let expectedCommitRev = commitRevision
        let expectedConcealedRev = concealedPolicyRevision

        let shouldBroadcast = settings.syncEnabled && (!item.isConcealed || settings.syncConcealedPasswords)
        let boundPeerID = activeRemotePeerIDProvider?().flatMap { $0.isEmpty ? nil : $0 }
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
                mime = ImageTranscoder.isPNG(data) ? "image/png" : "image/tiff"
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
            commitInlineToLocalPasteboard(
                offer: offer,
                data: data,
                recordHistory: false,
                expectedCommitRev: expectedCommitRev,
                expectedConcealedRev: expectedConcealedRev
            )
            if shouldBroadcast, let targetPeerID = boundPeerID {
                onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(data), targetPeerID: targetPeerID))
            } else if !shouldBroadcast {
                onStatusNotice?("已写入本机剪贴板（当前已暂停跨机同步）")
            }

        case .cachedFile(let fileURL):
            workQueue.async { [weak self] in
                guard let self else { return }
                // S0-04 + S1-A fix: verify cached file SHA-256 against `storedSHA256` (actual stored PNG digest) BEFORE touching pasteboard!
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
                let mime = ImageTranscoder.isPNG(imgData) ? "image/png" : "image/tiff"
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
                    if item.isConcealed {
                        guard self.settings.syncConcealedPasswords && expectedConcealedRev == self.concealedPolicyRevision else { return }
                    }
                    let liveShouldBroadcast = self.settings.syncEnabled && (!item.isConcealed || self.settings.syncConcealedPasswords)
                    self.commitImageToLocalPasteboardAsync(
                        offer: offer,
                        pngData: imgData,
                        recordHistory: false,
                        expectedCommitRev: expectedCommitRev,
                        expectedConcealedRev: expectedConcealedRev
                    ) { [weak self] committed in
                        guard let self, committed, liveShouldBroadcast, let targetPeerID = boundPeerID else { return }
                        if item.isConcealed {
                            guard self.settings.syncConcealedPasswords && expectedConcealedRev == self.concealedPolicyRevision else { return }
                        }
                        self.onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(imgData), targetPeerID: targetPeerID))
                    }
                }
            }

        case .unavailable:
            onStatusNotice?("该条历史缓存已释放")
        }
    }

    /// Strips RTF/HTML formatting from the current pasteboard in place (`⌘⌥⇧V`), preserving ConcealedType if present!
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

    /// Applies an incoming remote clipboard transfer with strict password policy, revision ordering (S1-08),
    /// pixel budget (S1-09), and off-MainActor disk unpack.
    public func applyRemoteTransfer(offer: ClipOfferPayload, hlc: HLCStamp, payload: TransferSource) {
        guard settings.syncEnabled else {
            cleanupIfTempFile(payload)
            return
        }
        if offer.isConcealed && (!settings.syncConcealedPasswords || offer.kind == .files) {
            cleanupIfTempFile(payload)
            return
        }
        guard loopGuard.shouldAcceptRemoteOffer(
            transferID: offer.transferID,
            originPeerID: offer.originPeerID,
            hlc: hlc,
            sha256: offer.sha256
        ) else {
            cleanupIfTempFile(payload)
            return
        }

        commitRevision &+= 1
        let expectedCommitRev = commitRevision
        let expectedConcealedRev = concealedPolicyRevision

        switch offer.kind {
        case .text, .richText:
            if case .inline(let data) = payload {
                commitInlineToLocalPasteboard(
                    offer: offer,
                    data: data,
                    recordHistory: true,
                    expectedCommitRev: expectedCommitRev,
                    expectedConcealedRev: expectedConcealedRev
                )
            } else {
                cleanupIfTempFile(payload)
            }

        case .image:
            workQueue.async { [weak self] in
                guard let self else {
                    Self.cleanupIfTempFileStatic(payload)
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
                guard let rawImg = rawBytes, !rawImg.isEmpty else { return }

                // S1-09: enforce pixel budget BEFORE decoding TIFF on receive side too
                guard let meta = ImageTranscoder.inspectMetadata(rawImg) else { return }
                let pngBytes: Data
                if ImageTranscoder.isPNG(rawImg) {
                    pngBytes = rawImg
                } else {
                    guard meta.pixelCount <= ImageTranscoder.maxTIFFTranscodePixels,
                          let converted = ImageTranscoder.transcodeToPNG(rawImg) else {
                        Task { @MainActor [weak self] in
                            self?.onStatusNotice?("接收图片超过安全像素上限，已跳过")
                        }
                        return
                    }
                    pngBytes = converted
                }

                Task { @MainActor [weak self] in
                    guard let self, self.settings.syncEnabled, expectedCommitRev == self.commitRevision else { return }
                    if offer.isConcealed {
                        guard self.settings.syncConcealedPasswords && expectedConcealedRev == self.concealedPolicyRevision else { return }
                    }
                    self.commitImageToLocalPasteboardAsync(
                        offer: offer,
                        pngData: pngBytes,
                        recordHistory: true,
                        expectedCommitRev: expectedCommitRev,
                        expectedConcealedRev: expectedConcealedRev,
                        onDone: nil
                    )
                }
            }

        case .files:
            let fDir = filesCacheDir
            let maxBytes = UInt64(settings.maxArchiveMB) * 1024 * 1024
            workQueue.async { [weak self] in
                guard let self else {
                    Self.cleanupIfTempFileStatic(payload)
                    return
                }
                defer { Self.cleanupIfTempFileStatic(payload) }
                guard case .file(let archiveURL, _, _) = payload else { return }
                let destDir = fDir.appendingPathComponent(offer.transferID.uuidString, isDirectory: true)
                do {
                    let extractedURLs = try DirectoryArchive.unpackFromFile(
                        archiveURL: archiveURL,
                        expectedSHA256: offer.sha256,
                        to: destDir,
                        maxPayloadBytes: maxBytes
                    )
                    Self.pruneDirectory(fDir, maxItems: 16, protectingPath: destDir.standardizedFileURL.path)
                    Task { @MainActor [weak self] in
                        // S1-08: do NOT overwrite a newer local/remote clipboard copy if revision moved on
                        guard let self, self.settings.syncEnabled, expectedCommitRev == self.commitRevision else { return }
                        let pb = self.pasteboard
                        self.loopGuard.beginRemoteWrite(contentHash: offer.sha256)
                        pb.prepareForNewContents(with: .currentHostOnly)
                        let wrote = pb.writeObjects(extractedURLs as [NSURL])
                        self.loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)
                        if wrote {
                            self.activeProtectedCacheURL = destDir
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
                } catch {
                    Task { @MainActor [weak self] in
                        self?.onStatusNotice?("接收文件解包失败：\(error.localizedDescription)")
                    }
                }
            }
        }
    }

    /// Testable entry point for packaging & dispatching local file URLs under full revision + targetPeerID guards (used in selftest S0-09 & S1-08).
    public func scheduleLocalFileBroadcastForTesting(urls: [URL]) -> Bool {
        let rev = captureRevisionCounter.increment()
        return dispatchFileURLsCapture(fileURLs: urls, isConcealed: false, expectedRevision: rev, maxArchiveMB: settings.maxArchiveMB)
    }

    // MARK: - Local Polling & Extraction

    private func pollTick() {
        guard settings.syncEnabled else { return }
        let currentCount = pasteboard.changeCount
        guard loopGuard.shouldInspectLocalChange(changeCount: currentCount) else { return }

        let rev = captureRevisionCounter.increment()
        commitRevision &+= 1
        let observedCount = currentCount

        debounceTask?.cancel()
        debounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 130_000_000)
            guard !Task.isCancelled else { return }
            self?.inspectAndBroadcastPasteboard(expectedRevision: rev, initialChangeCount: observedCount, retryAttempt: 0)
        }
    }

    private func inspectAndBroadcastPasteboard(expectedRevision: UInt64, initialChangeCount: Int, retryAttempt: Int) {
        guard settings.syncEnabled, expectedRevision == captureRevisionCounter.value else { return }
        let pb = pasteboard
        let currentCount = pb.changeCount
        if currentCount != initialChangeCount {
            _ = loopGuard.shouldInspectLocalChange(changeCount: currentCount)
        }

        let items = pb.pasteboardItems ?? []
        let allTypes = Set(items.flatMap { $0.types.map(\.rawValue) })
        guard !allTypes.isEmpty else { return }

        // S0-05: strictly ignore local-only secret writes (e.g. pairing code copy)
        if allTypes.contains(Self.localOnlyMarkerType.rawValue) {
            return
        }

        let isConcealed = !allTypes.isDisjoint(with: Self.concealedTypes)
        if isConcealed && !settings.syncConcealedPasswords {
            return
        }

        let currentSettings = settings
        let peerID = localPeerID
        let expectedConcealedRev = concealedPolicyRevision
        // S0-09: capture bound target peerID synchronously BEFORE any background image/file processing!
        let boundPeerID = activeRemotePeerIDProvider?().flatMap { $0.isEmpty ? nil : $0 }

        // S1-10 + S1-09: inspect primary item coherently & read ONLY PNG first (read TIFF only if PNG absent)
        let fileURLs = extractResolvedFileURLs(from: items)
        let primaryImageItem = items.first { $0.types.contains(.png) || $0.types.contains(.tiff) }
        var imagePayload: (data: Data, isPNG: Bool)? = nil
        if let imgItem = primaryImageItem {
            if imgItem.types.contains(.png), let d = imgItem.data(forType: .png), !d.isEmpty {
                imagePayload = (d, true)
            } else if imgItem.types.contains(.tiff), let d = imgItem.data(forType: .tiff), !d.isEmpty {
                imagePayload = (d, ImageTranscoder.isPNG(d))
            } else if retryAttempt == 0 {
                // S1-10: delayed data provider (WeChat / Preview) returned nil transiently; retry once after 60ms
                debounceTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(nanoseconds: 60_000_000)
                    guard !Task.isCancelled else { return }
                    self?.inspectAndBroadcastPasteboard(expectedRevision: expectedRevision, initialChangeCount: currentCount, retryAttempt: 1)
                }
                return
            }
        }

        // Determine if this item is a WeChat/QQ hybrid screenshot vs Finder file copy
        let primaryItemFileURL: URL? = primaryImageItem
            .flatMap { $0.string(forType: .fileURL) }
            .flatMap { URL(string: $0) }
            .map { ($0 as NSURL).filePathURL ?? $0 }

        let isFinderNativeFileCopy = !fileURLs.isEmpty && isLikelyFinderFileCopy(items: items, fileURLs: fileURLs)
        // S1-10: verify primary image item's file URL matches the exact resolved `fileURLs[0]`
        let isWeChatHybridImage = (imagePayload != nil)
            && (fileURLs.count == 1)
            && (primaryItemFileURL?.standardizedFileURL == fileURLs[0].standardizedFileURL)
            && !isFinderNativeFileCopy
            && isImageFileURL(fileURLs[0])

        // Priority 1: Pure Image OR WeChat/QQ hybrid screenshot
        if let img = imagePayload, (fileURLs.isEmpty || isWeChatHybridImage) {
            let imgDir = imageCacheDir
            workQueue.async { [weak self] in
                guard let self else { return }
                let maxBytes = currentSettings.maxImageMB * 1024 * 1024
                guard let meta = ImageTranscoder.inspectMetadata(img.data) else { return }
                let outboundBytes: Data
                let mime: String

                if img.isPNG {
                    outboundBytes = img.data
                    mime = "image/png"
                } else if currentSettings.transcodeLargeTiffToPNG {
                    guard meta.pixelCount <= ImageTranscoder.maxTIFFTranscodePixels else {
                        Task { @MainActor [weak self] in
                            self?.onStatusNotice?("图片像素超过安全解码上限（\(meta.width)×\(meta.height)），已跳过")
                        }
                        return
                    }
                    outboundBytes = ImageTranscoder.transcodeToPNG(img.data) ?? img.data
                    mime = ImageTranscoder.isPNG(outboundBytes) ? "image/png" : "image/tiff"
                } else {
                    outboundBytes = img.data
                    mime = "image/tiff"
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
                if !isConcealed {
                    if outboundBytes.count <= Self.maxInlineHistoryItemBytes {
                        storage = .inline(outboundBytes)
                    } else {
                        let ext = (mime == "image/png") ? "png" : "tiff"
                        let cachedURL = imgDir.appendingPathComponent("local-\(offer.transferID.uuidString).\(ext)")
                        try? FileManager.default.createDirectory(at: imgDir, withIntermediateDirectories: true)
                        if (try? outboundBytes.write(to: cachedURL, options: .atomic)) != nil {
                            storage = .cachedFile(cachedURL)
                            Self.pruneDirectory(imgDir, maxItems: 35, protectingPath: cachedURL.standardizedFileURL.path)
                        }
                    }
                }

                Task { @MainActor [weak self] in
                    guard let self,
                          self.settings.syncEnabled,
                          expectedRevision == self.captureRevisionCounter.value else {
                        if case .cachedFile(let url) = storage { try? FileManager.default.removeItem(at: url) }
                        return
                    }
                    if isConcealed {
                        guard self.settings.syncConcealedPasswords && expectedConcealedRev == self.concealedPolicyRevision else { return }
                    }
                    self.recordHistory(
                        offer: offer,
                        byteCount: outboundBytes.count,
                        storage: storage,
                        storedSHA256: sha,
                        thumbnailPNG: thumb,
                        fromRemote: false
                    )
                    // S0-09 fix: NEVER transmit an image captured while disconnected to a newly connected peer!
                    if let targetPeerID = boundPeerID {
                        self.onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(outboundBytes), targetPeerID: targetPeerID))
                    }
                }
            }
            return
        }

        // Priority 2: Files & Nested Folders (S0-03: NEVER pack concealed files; S0-09: require active non-empty peerID!)
        if !fileURLs.isEmpty {
            _ = dispatchFileURLsCapture(
                fileURLs: fileURLs,
                isConcealed: isConcealed,
                expectedRevision: expectedRevision,
                maxArchiveMB: currentSettings.maxArchiveMB
            )
            return
        }

        // Priority 3: Rich Text (HTML / RTF + Plain Text) or Pure UTF-8 Text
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
        recordHistory(
            offer: offer,
            byteCount: wireData.count,
            storage: storage,
            storedSHA256: sha,
            thumbnailPNG: nil,
            fromRemote: false
        )
        if let targetPeerID = boundPeerID {
            onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(wireData), targetPeerID: targetPeerID))
        }
    }

    @discardableResult
    private func dispatchFileURLsCapture(
        fileURLs: [URL],
        isConcealed: Bool,
        expectedRevision: UInt64,
        maxArchiveMB: Int
    ) -> Bool {
        if isConcealed {
            onStatusNotice?("已跳过敏感标记文件（遵循隐私零落盘策略）")
            return false
        }
        // S0-09 fix: NEVER start background Finder packing when disconnected (nil targetPeerID)!
        guard let boundPeerID = activeRemotePeerIDProvider?(), !boundPeerID.isEmpty else {
            return false
        }
        let peerID = localPeerID
        let outDir = stagingArchiveDir
        let maxPayloadBytes = UInt64(maxArchiveMB) * 1024 * 1024
        let transferID = UUID()
        let revBox = captureRevisionCounter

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
                    guard let self, self.settings.syncEnabled, expectedRevision == self.captureRevisionCounter.value else {
                        try? FileManager.default.removeItem(at: archiveURL)
                        return
                    }
                    self.recordHistory(
                        offer: offer,
                        byteCount: Int(min(artifact.archiveByteCount, UInt64(Int.max))),
                        storage: .unavailable,
                        storedSHA256: artifact.sha256,
                        thumbnailPNG: nil,
                        fromRemote: false
                    )
                    self.onOutboundReady?(OutboundClipboardPayload(offer: offer, source: source, targetPeerID: boundPeerID))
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

    private func commitInlineToLocalPasteboard(
        offer: ClipOfferPayload,
        data: Data,
        recordHistory shouldRecord: Bool,
        expectedCommitRev: UInt64,
        expectedConcealedRev: UInt64
    ) {
        guard expectedCommitRev == commitRevision else { return }
        if offer.isConcealed {
            guard settings.syncConcealedPasswords && expectedConcealedRev == concealedPolicyRevision else { return }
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
                pngData: data,
                recordHistory: shouldRecord,
                expectedCommitRev: expectedCommitRev,
                expectedConcealedRev: expectedConcealedRev,
                onDone: nil
            )
            return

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
    }

    private func commitImageToLocalPasteboardAsync(
        offer: ClipOfferPayload,
        pngData: Data,
        recordHistory shouldRecord: Bool,
        expectedCommitRev: UInt64,
        expectedConcealedRev: UInt64,
        onDone: (@MainActor @Sendable (Bool) -> Void)?
    ) {
        let dualWrite = settings.wechatDualWriteEnabled && !offer.isConcealed
        let imgDir = imageCacheDir
        let isConcealed = offer.isConcealed

        workQueue.async { [weak self] in
            guard let self else { return }
            var cachedFileURL: URL?
            var tiffBytes: Data?

            // S1-A fix: compute the ACTUAL SHA-256 of the stored PNG bytes (differs from offer.sha256 if sender sent raw TIFF!)
            let actualStoredSHA = PairingCrypto.sha256Hex(pngData)

            if dualWrite {
                try? FileManager.default.createDirectory(at: imgDir, withIntermediateDirectories: true)
                let candidateURL = imgDir.appendingPathComponent("clip-\(offer.transferID.uuidString).png")
                if (try? pngData.write(to: candidateURL, options: .atomic)) != nil {
                    cachedFileURL = candidateURL
                    Self.pruneDirectory(imgDir, maxItems: 35, protectingPath: candidateURL.standardizedFileURL.path)
                }
                if pngData.count <= 24 * 1024 * 1024 {
                    tiffBytes = ImageTranscoder.transcodeToTIFF(pngData)
                }
            }

            let thumb = isConcealed ? nil : ImageTranscoder.makeThumbnailPNG(pngData, maxPixelSize: 96)

            Task { @MainActor [weak self] in
                guard let self else { return }
                // S1-08 + S0-03 fix: abort stale async commit if newer clipboard event or concealed policy change happened!
                guard expectedCommitRev == self.commitRevision else {
                    if let url = cachedFileURL { try? FileManager.default.removeItem(at: url) }
                    onDone?(false)
                    return
                }
                if isConcealed {
                    guard self.settings.syncConcealedPasswords && expectedConcealedRev == self.concealedPolicyRevision else {
                        if let url = cachedFileURL { try? FileManager.default.removeItem(at: url) }
                        onDone?(false)
                        return
                    }
                }
                let pb = self.pasteboard
                // Protect BOTH original offer digest and transcoded PNG digest from echo bounce-back
                self.loopGuard.beginRemoteWrite(contentHashes: [offer.sha256, actualStoredSHA])
                pb.prepareForNewContents(with: .currentHostOnly)
                let item = NSPasteboardItem()
                item.setData(pngData, forType: .png)
                if let url = cachedFileURL {
                    item.setString(url.absoluteString, forType: .fileURL)
                }
                if let tiff = tiffBytes {
                    item.setData(tiff, forType: .tiff)
                }
                if isConcealed {
                    item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                }
                let wrote = pb.writeObjects([item])
                self.loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)

                if wrote {
                    if let url = cachedFileURL {
                        self.activeProtectedCacheURL = url
                    }
                    if shouldRecord {
                        let storage: HistoryStorage
                        if isConcealed {
                            storage = .unavailable
                        } else if pngData.count <= Self.maxInlineHistoryItemBytes {
                            storage = .inline(pngData)
                        } else if let url = cachedFileURL {
                            storage = .cachedFile(url)
                        } else {
                            storage = .unavailable
                        }
                        self.recordHistory(
                            offer: offer,
                            byteCount: pngData.count,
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
            onStatusNotice?(fromRemote ? "已加密接收密码（历史已隐身）" : "已加密同步密码（历史已隐身）")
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

    private nonisolated static func pruneDirectory(_ dir: URL, maxItems: Int, protectingPath: String?) {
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
            if let prot = protectingPath, old.standardizedFileURL.path == prot { continue }
            try? fm.removeItem(at: old)
        }
    }

    private nonisolated static func cleanupDirectory(_ dir: URL, protectingPath: String?) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { return }
        for entry in entries {
            if let prot = protectingPath, entry.standardizedFileURL.path == prot { continue }
            try? fm.removeItem(at: entry)
        }
    }
}
