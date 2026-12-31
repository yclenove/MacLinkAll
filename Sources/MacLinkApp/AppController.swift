// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import Foundation
import MacLinkClipboard
import MacLinkContinuity
import MacLinkNetwork
import MacLinkProtocol
import ServiceManagement

@MainActor
final class AppController: ObservableObject {
    @Published var settings: AppSettings
    @Published var connectionState: ConnectionState = .idle
    @Published var bleStatus: BLEKeepaliveStatus = .disabled
    @Published var diagnostics: ContinuityDiagnostics = UniversalClipboardDecoupler.inspect()
    @Published var interfaces: [LocalInterfaceInfo] = []
    @Published var history: [ClipboardHistoryItem] = []
    @Published var toastMessage: String?
    @Published var launchAtLogin: Bool = false
    @Published var remotePeerStatus: PeerStatusPayload?
    @Published var selectedTab: Int = 0

    let localIdentity: PeerIdentity
    private let linkManager: LinkManager
    private let bleService = BLEKeepaliveService()
    private let clipboardEngine: ClipboardEngine
    private let hotkeyManager = GlobalHotkeyManager()
    private let fileWorkQueue = DispatchQueue(label: "com.maclinkall.filedrop", qos: .userInitiated)
    private var toastClearTask: Task<Void, Never>?

    var onIconStateChanged: ((ConnectionState) -> Void)?

    init() {
        let loaded = AppSettings.load()
        self.settings = loaded

        let deviceName = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        let identity = PeerIdentity(peerID: loaded.localPeerID, deviceName: deviceName, osVersion: osVer)
        self.localIdentity = identity
        self.linkManager = LinkManager(localIdentity: identity, config: loaded.link)
        self.clipboardEngine = ClipboardEngine(localPeerID: loaded.localPeerID, settings: loaded.clipboard)
        self.launchAtLogin = (SMAppService.mainApp.status == .enabled)

        wireCallbacks()
        refreshSystemState()
    }

    func startServices() {
        linkManager.start()
        clipboardEngine.start()
        applyBLEConfig()
        applyHotkeyConfig()
    }

    func stopServices() {
        hotkeyManager.unregister()
        clipboardEngine.stop()
        bleService.stop()
        linkManager.stop()
    }

    func refreshSystemState() {
        interfaces = NetworkInterfaceInspector.activeInterfaces()
        diagnostics = UniversalClipboardDecoupler.inspect()
    }

    func saveAndApplySettings() {
        settings.save()
        clipboardEngine.settings = settings.clipboard
        linkManager.updateConfig(settings.link)
        applyBLEConfig()
        applyHotkeyConfig()
        broadcastLocalStatus()
    }

    func toggleSyncEnabled() {
        settings.clipboard.syncEnabled.toggle()
        saveAndApplySettings()
        showToast(settings.clipboard.syncEnabled ? "已恢复剪贴板同步" : "已暂停剪贴板同步")
    }

    func toggleBLEKeepalive() {
        settings.bleKeepaliveEnabled.toggle()
        saveAndApplySettings()
    }

    func reconnectNow() {
        linkManager.reconnectNow()
        showToast("正在重新连接对端 Mac…")
    }

    func toggleUniversalClipboardDecouple() {
        let targetDisable = !diagnostics.universalClipboardDisabled
        let result = UniversalClipboardDecoupler.setUniversalClipboardDisabled(targetDisable)
        refreshSystemState()
        switch result {
        case .success:
            showToast(targetDisable ? "已关闭苹果通用剪贴板（保留通用控制）" : "已恢复苹果通用剪贴板")
            broadcastLocalStatus()
        case .failure(let err):
            showToast(err.localizedDescription)
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            launchAtLogin = (SMAppService.mainApp.status == .enabled)
        } catch {
            launchAtLogin = (SMAppService.mainApp.status == .enabled)
            showToast("开机自启设置失败：\(error.localizedDescription)")
        }
    }

    func sanitizePlainTextNow() {
        _ = clipboardEngine.sanitizeCurrentPasteboardToPlainText()
    }

    func replayHistoryItem(_ item: ClipboardHistoryItem) {
        clipboardEngine.replayHistoryItem(item)
        showToast("已重新复制并同步到对端")
    }

    func clearHistory() {
        clipboardEngine.clearHistory()
    }

    func pickAndSendFiles() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = "直传至对端下载目录"
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, !panel.urls.isEmpty {
            sendDirectFileDrop(urls: panel.urls)
        }
    }

    func sendDirectFileDrop(urls: [URL]) {
        guard !urls.isEmpty else { return }
        guard case .connected = connectionState else {
            showToast("未连接到对端 Mac，无法直传文件")
            return
        }
        showToast("正在打包直传 \(urls.count) 个项目…")
        let peerID = localIdentity.peerID
        let maxBytes = UInt64(settings.clipboard.maxArchiveMB) * 1024 * 1024

        fileWorkQueue.async { [weak self] in
            guard let self else { return }
            do {
                let packed = try DirectoryArchive.pack(urls: urls, maxBytes: maxBytes)
                let chunkSize = MacLinkConstants.defaultChunkSize
                let chunks = packed.data.isEmpty ? UInt32(1) : UInt32((packed.data.count + chunkSize - 1) / chunkSize)
                let offer = FileDropOfferPayload(
                    transferID: UUID(),
                    originPeerID: peerID,
                    sha256: packed.sha256,
                    totalBytes: UInt64(packed.data.count),
                    chunkCount: chunks,
                    topLevelNames: packed.topLevelNames
                )
                self.linkManager.sendFileDrop(offer: offer, archiveData: packed.data)
                let sizeStr = ByteCountFormatter.string(fromByteCount: Int64(packed.data.count), countStyle: .file)
                Task { @MainActor [weak self] in
                    self?.showToast("已发出 \(packed.topLevelNames.joined(separator: ", ")) (\(sizeStr))")
                }
            } catch {
                Task { @MainActor [weak self] in
                    self?.showToast("直传打包失败：\(error.localizedDescription)")
                }
            }
        }
    }

    func showToast(_ message: String) {
        toastMessage = message
        toastClearTask?.cancel()
        toastClearTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 4_500_000_000)
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }

    // MARK: - Wiring

    private func wireCallbacks() {
        linkManager.delegate = self

        clipboardEngine.onOutboundReady = { [weak self] outbound in
            self?.linkManager.sendClipboard(offer: outbound.offer, data: outbound.data)
        }
        clipboardEngine.onHistoryChanged = { [weak self] items in
            self?.history = items
        }
        clipboardEngine.onStatusNotice = { [weak self] msg in
            self?.showToast(msg)
        }
    }

    private func applyBLEConfig() {
        bleService.configure(
            enabled: settings.bleKeepaliveEnabled,
            intervalSeconds: settings.bleIntervalSeconds
        ) { [weak self] status in
            Task { @MainActor [weak self] in
                self?.bleStatus = status
            }
        }
    }

    private func applyHotkeyConfig() {
        if settings.clipboard.plainTextHotkeyEnabled {
            hotkeyManager.registerPlainTextSanitizeHotkey { [weak self] in
                self?.sanitizePlainTextNow()
            }
        } else {
            hotkeyManager.unregister()
        }
    }

    private func broadcastLocalStatus() {
        let best = interfaces.first
        let status = PeerStatusPayload(
            interfaceName: best?.name ?? "auto",
            linkTier: best?.tier ?? .other,
            bleKeepaliveActive: bleStatus.isHealthy,
            universalClipboardDecoupled: diagnostics.universalClipboardDisabled,
            wifiBandWarning: diagnostics.wifiWarning
        )
        linkManager.sendPeerStatus(status)
    }

    private func handleIncomingFileDrop(_ drop: ReceivedFileDrop) {
        let maxBytes = UInt64(settings.clipboard.maxArchiveMB) * 1024 * 1024
        fileWorkQueue.async { [weak self] in
            guard let self else { return }
            let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask)[0]
            let formatter = DateFormatter()
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            let folderName = formatter.string(from: Date())
            let destDir = downloads
                .appendingPathComponent("MacLinkAll", isDirectory: true)
                .appendingPathComponent(folderName, isDirectory: true)
            do {
                let extracted = try DirectoryArchive.unpack(
                    data: drop.data,
                    expectedSHA256: drop.offer.sha256,
                    to: destDir,
                    maxBytes: maxBytes
                )
                let savedPath = extracted.count == 1 ? extracted[0].path : destDir.path
                self.linkManager.sendFileDropAck(
                    FileDropAckPayload(transferID: drop.offer.transferID, succeeded: true, savedPath: savedPath)
                )
                let names = drop.offer.topLevelNames.joined(separator: ", ")
                Task { @MainActor [weak self] in
                    self?.showToast("已收到直传文件：\(names) → 下载/MacLinkAll/\(folderName)")
                }
            } catch {
                self.linkManager.sendFileDropAck(
                    FileDropAckPayload(
                        transferID: drop.offer.transferID,
                        succeeded: false,
                        errorMessage: error.localizedDescription
                    )
                )
                Task { @MainActor [weak self] in
                    self?.showToast("直传文件落盘失败：\(error.localizedDescription)")
                }
            }
        }
    }
}

extension AppController: LinkManagerDelegate {
    nonisolated func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.connectionState = state
            self.onIconStateChanged?(state)
            if case .connected = state {
                self.broadcastLocalStatus()
            }
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer) {
        Task { @MainActor [weak self] in
            self?.clipboardEngine.applyRemoteTransfer(
                offer: transfer.offer,
                hlc: transfer.hlc,
                data: transfer.data
            )
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop) {
        Task { @MainActor [weak self] in
            self?.handleIncomingFileDrop(drop)
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceiveFileDropAck ack: FileDropAckPayload) {
        Task { @MainActor [weak self] in
            if ack.succeeded {
                self?.showToast("对端已签收直传文件")
            } else {
                self?.showToast("对端签收失败：\(ack.errorMessage ?? "未知错误")")
            }
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload) {
        Task { @MainActor [weak self] in
            self?.remotePeerStatus = status
        }
    }
}
