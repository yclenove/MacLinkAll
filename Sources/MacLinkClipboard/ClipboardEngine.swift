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
        case .inline(let d): return !d.isEmpty
        case .cachedFile(let url): return FileManager.default.fileExists(atPath: url.path)
        case .unavailable: return false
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
    public let sha256: String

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
        sha256: String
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
}

@MainActor
public final class ClipboardEngine {
    public static let concealedTypes: Set<String> = [
        "org.nspasteboard.ConcealedType",
        "org.nspasteboard.TransientType",
        "org.nspasteboard.AutoGeneratedType",
        "com.agilebits.onepassword",
        "com.bitwarden.desktop",
    ]

    /// Maximum single item stored inline in memory history (2 MiB) & total inline memory budget (8 MiB).
    private nonisolated static let maxInlineHistoryItemBytes = 2 * 1024 * 1024
    private nonisolated static let maxTotalInlineHistoryBytes = 8 * 1024 * 1024

    public var settings: ClipboardSettings {
        didSet {
            if oldValue.syncEnabled != settings.syncEnabled {
                handleSyncToggle(enabled: settings.syncEnabled)
            }
        }
    }
    public private(set) var history: [ClipboardHistoryItem] = []

    public var onOutboundReady: ((OutboundClipboardPayload) -> Void)?
    public var onHistoryChanged: (([ClipboardHistoryItem]) -> Void)?
    public var onStatusNotice: ((String) -> Void)?

    private let localPeerID: String
    private let loopGuard: LoopGuard
    private var pollTimer: Timer?
    private var debounceTask: Task<Void, Never>?
    private var captureRevision: UInt64 = 0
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

    public init(localPeerID: String, settings: ClipboardSettings = ClipboardSettings()) {
        self.localPeerID = localPeerID
        self.settings = settings
        self.loopGuard = LoopGuard(localPeerID: localPeerID)
    }

    public func start() {
        stop()
        loopGuard.resetBaseline(changeCount: NSPasteboard.general.changeCount)
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.15, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.pollTick()
            }
        }
    }

    public func stop() {
        captureRevision &+= 1
        pollTimer?.invalidate()
        pollTimer = nil
        debounceTask?.cancel()
        debounceTask = nil
    }

    public func handleSystemWillSleep() {
        captureRevision &+= 1
        debounceTask?.cancel()
        debounceTask = nil
    }

    public func handleSystemDidWake() {
        captureRevision &+= 1
        loopGuard.resetBaseline(changeCount: NSPasteboard.general.changeCount)
    }

    private func handleSyncToggle(enabled: Bool) {
        captureRevision &+= 1
        debounceTask?.cancel()
        debounceTask = nil
        if enabled {
            // Reset baseline so anything copied while paused is NOT retroactively broadcast!
            loopGuard.resetBaseline(changeCount: NSPasteboard.general.changeCount)
        }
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
    public func probeClipboardAccess() -> ClipboardAccessState {
        let pb = NSPasteboard.general
        let types = pb.types ?? []
        if types.isEmpty {
            return .readable("剪贴板当前为空（应用读取通路正常）")
        }
        if let str = pb.string(forType: .string), !str.isEmpty {
            return .readable("剪贴板读取正常（已识别文本）")
        }
        if pb.data(forType: .png) != nil || pb.data(forType: .tiff) != nil || pb.propertyList(forType: .fileURL) != nil {
            return .readable("剪贴板读取正常（已识别图片/文件）")
        }
        return .restricted("读取返回空内容：如系统弹出了粘贴授权，请在「系统设置 → 隐私与安全性」设为始终允许")
    }

    /// Re-copies a valid history entry locally and broadcasts it cleanly (respects pause & concealed flags!).
    public func replayHistoryItem(_ item: ClipboardHistoryItem) {
        guard item.canReplay else {
            onStatusNotice?("该条历史缓存已释放，无法回放")
            return
        }
        let shouldBroadcast = settings.syncEnabled && (!item.isConcealed || settings.syncConcealedPasswords)
        let peerID = localPeerID

        switch item.storage {
        case .inline(let data):
            guard !data.isEmpty else {
                onStatusNotice?("该条历史无可用载荷")
                return
            }
            let offer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: peerID,
                kind: item.kind,
                sha256: item.sha256,
                totalBytes: UInt64(data.count),
                chunkCount: chunkCount(for: UInt64(data.count)),
                isConcealed: item.isConcealed,
                mimeHint: mimeHint(for: item.kind),
                summary: item.summary
            )
            commitInlineToLocalPasteboard(offer: offer, data: data, recordHistory: false)
            if shouldBroadcast {
                onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(data)))
            } else {
                onStatusNotice?("已写入本机剪贴板（当前已暂停跨机同步）")
            }

        case .cachedFile(let fileURL):
            guard FileManager.default.fileExists(atPath: fileURL.path) else {
                onStatusNotice?("缓存文件已过期，无法回放")
                return
            }
            workQueue.async { [weak self] in
                guard let self else { return }
                if item.kind == .image, let imgData = try? Data(contentsOf: fileURL) {
                    let sha = PairingCrypto.sha256Hex(imgData)
                    let offer = ClipOfferPayload(
                        transferID: UUID(),
                        originPeerID: peerID,
                        kind: .image,
                        sha256: sha,
                        totalBytes: UInt64(imgData.count),
                        chunkCount: self.chunkCount(for: UInt64(imgData.count)),
                        isConcealed: item.isConcealed,
                        mimeHint: "image/png",
                        summary: item.summary
                    )
                    Task { @MainActor [weak self] in
                        self?.commitImageToLocalPasteboardAsync(offer: offer, pngData: imgData, recordHistory: false)
                        if shouldBroadcast {
                            self?.onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(imgData)))
                        }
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
        let pb = NSPasteboard.general
        let rawTypes = Set((pb.types ?? []).map(\.rawValue))
        let isConcealed = !rawTypes.isDisjoint(with: Self.concealedTypes)

        guard let text = pb.string(forType: .string), !text.isEmpty else {
            onStatusNotice?("当前剪贴板无文本可净化")
            return false
        }
        let data = Data(text.utf8)
        let sha = PairingCrypto.sha256Hex(data)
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

    /// Applies an incoming remote clipboard transfer with strict password policy, disk-backed streaming unpack,
    /// and off-MainActor image transcoding.
    public func applyRemoteTransfer(offer: ClipOfferPayload, hlc: HLCStamp, payload: TransferSource) {
        guard settings.syncEnabled else {
            cleanupIfTempFile(payload)
            return
        }
        // S0-03 fix: enforce concealed password gate on RECEIVING side too!
        if offer.isConcealed && !settings.syncConcealedPasswords {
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

        switch offer.kind {
        case .text, .richText:
            if case .inline(let data) = payload {
                commitInlineToLocalPasteboard(offer: offer, data: data, recordHistory: true)
            } else {
                cleanupIfTempFile(payload)
            }

        case .image:
            // Load image bytes off-MainActor if disk-staged, prepare PNG/TIFF/thumb off-MainActor!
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
                guard let rawImg = rawBytes else { return }
                let pngBytes = ImageTranscoder.isPNG(rawImg) ? rawImg : (ImageTranscoder.transcodeToPNG(rawImg) ?? rawImg)
                Task { @MainActor [weak self] in
                    self?.commitImageToLocalPasteboardAsync(offer: offer, pngData: pngBytes, recordHistory: true)
                }
            }

        case .files:
            // S0-01 fix: unpack archive on background workQueue directly from disk staging file!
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
                        guard let self, self.settings.syncEnabled else { return }
                        let pb = NSPasteboard.general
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

    // MARK: - Local Polling & Extraction

    private func pollTick() {
        guard settings.syncEnabled else { return }
        let currentCount = NSPasteboard.general.changeCount
        guard loopGuard.shouldInspectLocalChange(changeCount: currentCount) else { return }

        captureRevision &+= 1
        let rev = captureRevision
        let observedCount = currentCount

        // 130ms debounce merges WeChat 4.x double changeCount burst on macOS 27.3+
        debounceTask?.cancel()
        debounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 130_000_000)
            guard !Task.isCancelled else { return }
            self?.inspectAndBroadcastPasteboard(expectedRevision: rev, initialChangeCount: observedCount)
        }
    }

    private func inspectAndBroadcastPasteboard(expectedRevision: UInt64, initialChangeCount: Int) {
        guard settings.syncEnabled, expectedRevision == captureRevision else { return }
        let pb = NSPasteboard.general
        let currentCount = pb.changeCount
        // If pasteboard changed again during debounce window, wait for the newest snapshot
        if currentCount != initialChangeCount {
            // Re-seed and capture newest state right away
            _ = loopGuard.shouldInspectLocalChange(changeCount: currentCount)
        }

        let items = pb.pasteboardItems ?? []
        let allTypes = Set(items.flatMap { $0.types.map(\.rawValue) })
        guard !allTypes.isEmpty else { return }

        let isConcealed = !allTypes.isDisjoint(with: Self.concealedTypes)
        if isConcealed && !settings.syncConcealedPasswords {
            return
        }

        let currentSettings = settings
        let peerID = localPeerID

        // Per-item classification (fixes S1-10: no blind cross-item mixing & preserves Finder original files!)
        let fileURLs = extractResolvedFileURLs(from: items)
        let firstImageItem = items.first { $0.data(forType: .png) != nil || $0.data(forType: .tiff) != nil }
        let pngData = firstImageItem?.data(forType: .png)
        let tiffData = firstImageItem?.data(forType: .tiff)
        let hasImageBitmap = (pngData != nil || tiffData != nil)

        // Distinguish WeChat/QQ hybrid screenshot vs Finder copying an original image file (e.g. animated GIF/HEIC/PNG)
        let isFinderNativeFileCopy = !fileURLs.isEmpty && isLikelyFinderFileCopy(items: items, fileURLs: fileURLs)
        let isWeChatHybridImage = hasImageBitmap && fileURLs.count == 1 && !isFinderNativeFileCopy && isImageFileURL(fileURLs[0])

        // Priority 1: Pure Image OR WeChat/QQ hybrid screenshot
        if hasImageBitmap && (fileURLs.isEmpty || isWeChatHybridImage) {
            guard let rawImg = pngData ?? tiffData else { return }
            let rawIsPNG = (pngData != nil) || ImageTranscoder.isPNG(rawImg)
            let imgDir = imageCacheDir

            workQueue.async { [weak self] in
                guard let self else { return }
                let maxBytes = currentSettings.maxImageMB * 1024 * 1024
                let outboundBytes: Data
                let mime: String

                if rawIsPNG {
                    outboundBytes = rawImg
                    mime = "image/png"
                } else if currentSettings.transcodeLargeTiffToPNG {
                    if let meta = ImageTranscoder.inspectMetadata(rawImg), meta.pixelCount > ImageTranscoder.maxTIFFTranscodePixels {
                        Task { @MainActor [weak self] in
                            self?.onStatusNotice?("图片像素超过安全解码上限（\(meta.width)×\(meta.height)），已跳过")
                        }
                        return
                    }
                    outboundBytes = ImageTranscoder.transcodeToPNG(rawImg) ?? rawImg
                    mime = ImageTranscoder.isPNG(outboundBytes) ? "image/png" : "image/tiff"
                } else {
                    outboundBytes = rawImg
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

                // Store large non-concealed images on disk cache for safe replay instead of dropping to empty Data!
                var storage: HistoryStorage = .unavailable
                if !isConcealed {
                    if outboundBytes.count <= Self.maxInlineHistoryItemBytes {
                        storage = .inline(outboundBytes)
                    } else {
                        let cachedURL = imgDir.appendingPathComponent("local-\(offer.transferID.uuidString).png")
                        try? FileManager.default.createDirectory(at: imgDir, withIntermediateDirectories: true)
                        if (try? outboundBytes.write(to: cachedURL, options: .atomic)) != nil {
                            storage = .cachedFile(cachedURL)
                        }
                    }
                }

                Task { @MainActor [weak self] in
                    guard let self, self.settings.syncEnabled, expectedRevision == self.captureRevision else { return }
                    self.recordHistory(offer: offer, byteCount: outboundBytes.count, storage: storage, thumbnailPNG: thumb, fromRemote: false)
                    self.onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(outboundBytes)))
                }
            }
            return
        }

        // Priority 2: Files & Nested Folders (streamed straight to disk archive, zero RAM spike!)
        if !fileURLs.isEmpty {
            let outDir = stagingArchiveDir
            let maxPayloadBytes = UInt64(currentSettings.maxArchiveMB) * 1024 * 1024
            let transferID = UUID()

            workQueue.async { [weak self] in
                guard let self else { return }
                let archiveURL = outDir.appendingPathComponent("clip-\(transferID.uuidString).mlar")
                do {
                    let artifact = try DirectoryArchive.packToFile(
                        urls: fileURLs,
                        destinationArchiveURL: archiveURL,
                        maxPayloadBytes: maxPayloadBytes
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
                        isConcealed: isConcealed,
                        mimeHint: "application/x-maclink-archive",
                        summary: "文件：\(label)",
                        filename: artifact.topLevelNames.first
                    )
                    let source = TransferSource.file(url: archiveURL, byteCount: artifact.archiveByteCount, cleanupAfterSend: true)
                    Task { @MainActor [weak self] in
                        guard let self, self.settings.syncEnabled, expectedRevision == self.captureRevision else {
                            try? FileManager.default.removeItem(at: archiveURL)
                            return
                        }
                        self.recordHistory(
                            offer: offer,
                            byteCount: Int(min(artifact.archiveByteCount, UInt64(Int.max))),
                            storage: .unavailable,
                            thumbnailPNG: nil,
                            fromRemote: false
                        )
                        self.onOutboundReady?(OutboundClipboardPayload(offer: offer, source: source))
                    }
                } catch {
                    try? FileManager.default.removeItem(at: archiveURL)
                    Task { @MainActor [weak self] in
                        self?.onStatusNotice?("文件打包跳过：\(error.localizedDescription)")
                    }
                }
            }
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
        recordHistory(offer: offer, byteCount: wireData.count, storage: storage, thumbnailPNG: nil, fromRemote: false)
        onOutboundReady?(OutboundClipboardPayload(offer: offer, source: .inline(wireData)))
    }

    // MARK: - Remote Commit -> Local NSPasteboard

    private func commitInlineToLocalPasteboard(offer: ClipOfferPayload, data: Data, recordHistory shouldRecord: Bool) {
        let pb = NSPasteboard.general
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
            commitImageToLocalPasteboardAsync(offer: offer, pngData: data, recordHistory: shouldRecord)
            return

        case .files:
            break
        }

        loopGuard.endRemoteWrite(resultingChangeCount: pb.changeCount)
        if wrote && shouldRecord {
            let storage: HistoryStorage = (!offer.isConcealed && data.count <= Self.maxInlineHistoryItemBytes) ? .inline(data) : .unavailable
            recordHistory(offer: offer, byteCount: data.count, storage: storage, thumbnailPNG: nil, fromRemote: true)
        }
    }

    /// Performs TIFF transcoding, disk cache writing, and thumbnail generation OFF MainActor before committing!
    private func commitImageToLocalPasteboardAsync(offer: ClipOfferPayload, pngData: Data, recordHistory shouldRecord: Bool) {
        let dualWrite = settings.wechatDualWriteEnabled && !offer.isConcealed
        let imgDir = imageCacheDir
        let isConcealed = offer.isConcealed

        workQueue.async { [weak self] in
            guard let self else { return }
            var cachedFileURL: URL?
            var tiffBytes: Data?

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
                let pb = NSPasteboard.general
                self.loopGuard.beginRemoteWrite(contentHash: offer.sha256)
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
                        self.recordHistory(offer: offer, byteCount: pngData.count, storage: storage, thumbnailPNG: thumb, fromRemote: true)
                    }
                }
            }
        }
    }

    private func recordHistory(
        offer: ClipOfferPayload,
        byteCount: Int,
        storage: HistoryStorage,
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
            sha256: offer.sha256
        )
        history.removeAll { $0.sha256 == offer.sha256 }
        history.insert(entry, at: 0)
        if history.count > settings.historyLimit {
            history.removeLast(history.count - settings.historyLimit)
        }
        enforceInlineHistoryMemoryBudget()
        onHistoryChanged?(history)
    }

    /// Ensures total inline payloads retained across history never exceed 8 MiB!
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
                        sha256: old.sha256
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

    /// Distinguishes Finder copying an original media file (GIF/HEIC/PNG/JPG) from WeChat/QQ sandbox screenshots.
    private func isLikelyFinderFileCopy(items: [NSPasteboardItem], fileURLs: [URL]) -> Bool {
        guard let firstURL = fileURLs.first else { return false }
        let pathLower = firstURL.path.lowercased()
        // WeChat / QQ sandbox or temp screenshot paths should be treated as hybrid images, not Finder files
        if pathLower.contains("com.tencent.xinwechat")
            || pathLower.contains("com.tencent.qq")
            || pathLower.contains("/containers/com.tencent.")
            || pathLower.contains("/caches/maclinkall/") {
            return false
        }
        // Multiple files or non-image files or GIF/HEIC originals copied from Finder stay as real files
        if fileURLs.count > 1 { return true }
        let ext = firstURL.pathExtension.lowercased()
        if ext == "gif" || ext == "heic" || ext == "svg" || ext == "webp" { return true }

        // Finder adds `com.apple.finder.node` or only attaches small icon TIFFs (<= 512px) alongside file-url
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
