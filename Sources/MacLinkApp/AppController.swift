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
    @Published var draftPairingCode: String
    @Published var draftManualPeerHost: String
    @Published var showPairingCodePlain: Bool = false

    @Published var connectionState: ConnectionState = .idle
    @Published var discoveredPeers: [DiscoveredPeerInfo] = []
    @Published var bleStatus: BLEKeepaliveStatus = .disabled
    @Published var diagnostics: ContinuityDiagnostics = ContinuityDiagnostics(
        universalClipboardDisabled: false,
        plistOwnedByRoot: false,
        wifiBandDescription: "检测中…",
        wifiWarning: nil
    )
    @Published var clipboardAccessState: ClipboardAccessState = .unknown
    @Published var hotkeyConflictWarning: String?
    @Published var interfaces: [LocalInterfaceInfo] = []
    @Published var history: [ClipboardHistoryItem] = []
    @Published var toastMessage: String?
    @Published var launchAtLogin: Bool = false
    @Published var remotePeerStatus: PeerStatusPayload?
    @Published var selectedTab: Int = 0
    @Published var activeFileDropCount: Int = 0

    let localIdentity: PeerIdentity
    let appVersionLabel: String

    private let linkManager: LinkManager
    private let bleService = BLEKeepaliveService()
    private let clipboardEngine: ClipboardEngine
    private let hotkeyManager = GlobalHotkeyManager()
    private var lifecycleCoordinator: SystemLifecycleCoordinator?
    private let fileWorkQueue = DispatchQueue(label: "com.maclinkall.filedrop", qos: .userInitiated)
    private var activeDropIDs: Set<UUID> = []
    private var pendingDropTimers: [UUID: Task<Void, Never>] = [:]
    private var toastClearTask: Task<Void, Never>?

    var onIconStateChanged: ((ConnectionState) -> Void)?

    var isConnected: Bool {
        if case .connected = connectionState { return true }
        return false
    }

    init() {
        let (loaded, kcWarn) = AppSettings.load()
        self.settings = loaded
        self.draftPairingCode = loaded.link.pairingCode
        self.draftManualPeerHost = loaded.link.manualPeerHost

        let shortVer = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.1.3"
        self.appVersionLabel = "v\(shortVer)"

        let deviceName = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        let identity = PeerIdentity(peerID: loaded.localPeerID, deviceName: deviceName, osVersion: osVer)
        self.localIdentity = identity
        self.linkManager = LinkManager(localIdentity: identity, config: loaded.link)
        self.clipboardEngine = ClipboardEngine(localPeerID: loaded.localPeerID, settings: loaded.clipboard)
        self.launchAtLogin = (SMAppService.mainApp.status == .enabled)
        if let kcWarn {
            self.toastMessage = kcWarn
        }

        wireCallbacks()
        refreshSystemStateAsync()
    }

    func startServices() {
        linkManager.start()
        clipboardEngine.start()
        applyBLEConfig()
        applyHotkeyConfig()

        lifecycleCoordinator = SystemLifecycleCoordinator(
            onWillSleep: { [weak self] in
                guard let self else { return }
                self.clipboardEngine.handleSystemWillSleep()
                self.bleService.handleSystemWillSleep()
                self.linkManager.handleSystemWillSleep()
            },
            onDidWake: { [weak self] in
                guard let self else { return }
                self.clipboardEngine.handleSystemDidWake()
                self.bleService.handleSystemDidWake()
                self.linkManager.handleSystemDidWake()
                self.refreshSystemStateAsync()
            }
        )
    }

    func stopServices() {
        lifecycleCoordinator?.stop()
        lifecycleCoordinator = nil
        for (_, task) in pendingDropTimers { task.cancel() }
        pendingDropTimers.removeAll()
        activeDropIDs.removeAll()
        activeFileDropCount = 0
        hotkeyManager.unregister()
        clipboardEngine.stop()
        bleService.stop()
        linkManager.stop()
    }

    func refreshSystemStateAsync() {
        Task.detached(priority: .utility) { [weak self] in
            let ifaces = NetworkInterfaceInspector.activeInterfaces()
            let diag = UniversalClipboardDecoupler.inspect()
            await MainActor.run { [weak self] in
                self?.interfaces = ifaces
                self?.diagnostics = diag
            }
        }
    }

    func saveAndApplySettings() {
        _ = settings.save()
        clipboardEngine.settings = settings.clipboard
        linkManager.updateConfig(settings.link)
        applyBLEConfig()
        applyHotkeyConfig()
        broadcastLocalStatus()
    }

    func applyDraftPairingCode() {
        let trimmed = draftPairingCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            showToast("配对码不能为空")
            return
        }
        settings.link.pairingCode = trimmed
        draftPairingCode = trimmed
        let status = settings.save()
        clipboardEngine.settings = settings.clipboard
        linkManager.updateConfig(settings.link)
        if status == errSecSuccess {
            showToast("配对码已安全存入钥匙串并重连")
        } else {
            showToast("钥匙串保存失败（OSStatus \(status)），已按当前配对码重连")
        }
    }

    func generateNewPairingCode() {
        let code = AppSettings.generatePairingCode()
        draftPairingCode = code
        settings.link.pairingCode = code
        let status = settings.save()
        linkManager.updateConfig(settings.link)
        copyPairingCodeToClipboard()
        if status != errSecSuccess {
            showToast("已生成并复制配对码，但钥匙串写入返回 \(status)")
        }
    }

    /// S0-05 fix: routes through `clipboardEngine.writeLocalOnlySecret` so pairing code NEVER enters history or sync!
    func copyPairingCodeToClipboard() {
        clipboardEngine.writeLocalOnlySecret(draftPairingCode)
        showToast("已仅在本机复制配对码（不会记入历史或发往对端）")
    }

    /// S1-12 fix: forgetting trusted peers rotates pairing code & disconnects so old peer cannot silently reconnect!
    func forgetTrustedPeers() {
        settings.trustedPeers.removeAll()
        let newCode = AppSettings.generatePairingCode()
        settings.link.pairingCode = newCode
        draftPairingCode = newCode
        _ = settings.save()
        linkManager.updateConfig(settings.link)
        showToast("已撤销信任设备并轮换新配对码")
    }

    func applyDraftManualPeerHost() {
        let trimmed = draftManualPeerHost.trimmingCharacters(in: .whitespacesAndNewlines)
        draftManualPeerHost = trimmed
        settings.link.manualPeerHost = trimmed
        saveAndApplySettings()
        showToast(trimmed.isEmpty ? "已切回自动发现对端模式" : "已应用直连目标：\(trimmed)")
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
        Task.detached(priority: .userInitiated) { [weak self] in
            let result = UniversalClipboardDecoupler.setUniversalClipboardDisabled(targetDisable)
            let updatedDiag = UniversalClipboardDecoupler.inspect()
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.diagnostics = updatedDiag
                switch result {
                case .success:
                    self.showToast(targetDisable ? "已关闭苹果通用剪贴板（保留通用控制）" : "已恢复苹果通用剪贴板")
                    self.broadcastLocalStatus()
                case .failure(let err):
                    self.showToast(err.localizedDescription)
                }
            }
        }
    }

    func runClipboardPermissionTest() {
        let state = clipboardEngine.probeClipboardAccess()
        clipboardAccessState = state
        switch state {
        case .readable(let msg), .restricted(let msg):
            showToast(msg)
        case .unknown:
            showToast("当前剪贴板为空，请先在任意应用复制一段文字再点测试")
        }
    }

    func openPrivacySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy") {
            NSWorkspace.shared.open(url)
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
        if item.canReplay && settings.clipboard.syncEnabled {
            showToast("已重新复制并同步到对端")
        }
    }

    func clearHistory() {
        clipboardEngine.clearHistory()
        showToast("已清空历史记录与过期缓存")
    }

    func pickAndSendFiles() {
        guard isConnected else {
            showToast("未连接到对端 Mac，无法直传文件")
            return
        }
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
        // S0-06 fix: capture exact target peerID BEFORE packing so files can NEVER mis-deliver to a different Mac!
        guard case .connected(let targetPeerID, let targetPeerName, _, _, _) = connectionState else {
            showToast("未连接到对端 Mac，无法直传文件")
            return
        }

        let transferID = UUID()
        let peerID = localIdentity.peerID
        let maxPayloadBytes = UInt64(settings.clipboard.maxArchiveMB) * 1024 * 1024
        let stagingDir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacLinkAll/OutboundDrops", isDirectory: true)

        activeDropIDs.insert(transferID)
        activeFileDropCount = activeDropIDs.count
        showToast("正在流式打包直传至 \(targetPeerName)（\(urls.count) 项）…")

        fileWorkQueue.async { [weak self] in
            guard let self else { return }
            let archiveURL = stagingDir.appendingPathComponent("drop-\(transferID.uuidString).mlar")
            do {
                let artifact = try DirectoryArchive.packToFile(
                    urls: urls,
                    destinationArchiveURL: archiveURL,
                    maxPayloadBytes: maxPayloadBytes
                )
                let chunkSize = UInt64(MacLinkConstants.defaultChunkSize)
                let chunks = artifact.archiveByteCount == 0 ? UInt32(1) : UInt32((artifact.archiveByteCount + chunkSize - 1) / chunkSize)
                let offer = FileDropOfferPayload(
                    transferID: transferID,
                    originPeerID: peerID,
                    sha256: artifact.sha256,
                    totalBytes: artifact.archiveByteCount,
                    chunkCount: chunks,
                    topLevelNames: artifact.topLevelNames
                )
                let source = TransferSource.file(url: archiveURL, byteCount: artifact.archiveByteCount, cleanupAfterSend: true)
                let sizeStr = ByteCountFormatter.string(fromByteCount: Int64(artifact.archiveByteCount), countStyle: .file)
                let names = artifact.topLevelNames.joined(separator: ", ")

                self.linkManager.sendFileDrop(
                    offer: offer,
                    source: source,
                    expectedPeerID: targetPeerID,
                    onQueued: { [weak self] queued in
                        Task { @MainActor [weak self] in
                            guard let self else { return }
                            if !queued {
                                self.finishDropTracking(transferID: transferID)
                                self.showToast("直传已安全取消：打包期间对端断开或切换了设备")
                                return
                            }
                            self.showToast("正在流式发送 \(names) (\(sizeStr)) → \(targetPeerName)…")
                        }
                    },
                    onAllChunksSent: { [weak self] in
                        Task { @MainActor [weak self] in
                            self?.startDropAckTimeout(transferID: transferID, label: names)
                        }
                    },
                    onTransferTerminated: { [weak self] completedNormally in
                        // S1-11 fix: clear activeDropIDs immediately if connection drops mid-stream before ACK timer starts!
                        guard !completedNormally else { return }
                        Task { @MainActor [weak self] in
                            guard let self, self.activeDropIDs.contains(transferID) else { return }
                            self.finishDropTracking(transferID: transferID)
                            self.showToast("直传中断（\(names)）：连接断开或读取失败")
                        }
                    }
                )
            } catch {
                try? FileManager.default.removeItem(at: archiveURL)
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.finishDropTracking(transferID: transferID)
                    self.showToast("直传打包失败：\(error.localizedDescription)")
                }
            }
        }
    }

    func showToast(_ message: String) {
        toastMessage = message
        toastClearTask?.cancel()
        toastClearTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }

    // MARK: - Wiring & Private Helpers

    private func finishDropTracking(transferID: UUID) {
        pendingDropTimers.removeValue(forKey: transferID)?.cancel()
        activeDropIDs.remove(transferID)
        activeFileDropCount = activeDropIDs.count
    }

    private func startDropAckTimeout(transferID: UUID, label: String) {
        guard activeDropIDs.contains(transferID) else { return }
        pendingDropTimers[transferID]?.cancel()
        pendingDropTimers[transferID] = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 60_000_000_000)
            guard !Task.isCancelled, let self else { return }
            if self.activeDropIDs.contains(transferID) {
                self.finishDropTracking(transferID: transferID)
                self.showToast("等待对端签收超时（\(label)），请检查对端下载目录")
            }
        }
    }

    private func wireCallbacks() {
        linkManager.delegate = self

        clipboardEngine.onOutboundReady = { [weak self] outbound in
            self?.linkManager.sendClipboard(offer: outbound.offer, source: outbound.source, expectedPeerID: outbound.targetPeerID)
        }
        clipboardEngine.onHistoryChanged = { [weak self] items in
            self?.history = items
        }
        clipboardEngine.onStatusNotice = { [weak self] msg in
            self?.showToast(msg)
        }
        clipboardEngine.onPauseRequestedCancel = { [weak self] in
            self?.linkManager.cancelPendingClipboardTransfers()
        }
        clipboardEngine.onCancelConcealedTransfers = { [weak self] in
            self?.linkManager.cancelConcealedClipboardTransfers()
        }
        clipboardEngine.activeRemotePeerIDProvider = { [weak self] in
            self?.linkManager.activeConnectionSummary?.peerID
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
            let ok = hotkeyManager.registerPlainTextSanitizeHotkey { [weak self] in
                self?.sanitizePlainTextNow()
            }
            hotkeyConflictWarning = ok ? nil : "快捷键 ⌘⌥⇧V 被其他应用占用，可直接在面板点击「纯文本净化」"
        } else {
            hotkeyManager.unregister()
            hotkeyConflictWarning = nil
        }
    }

    private func broadcastLocalStatus() {
        guard let active = linkManager.activeConnectionSummary else { return }
        let status = PeerStatusPayload(
            interfaceName: active.interfaceName,
            linkTier: active.tier,
            bleKeepaliveActive: bleStatus.isHealthy,
            universalClipboardDecoupled: diagnostics.universalClipboardDisabled,
            wifiBandWarning: diagnostics.wifiWarning
        )
        linkManager.sendPeerStatus(status)
    }

    private func handleIncomingFileDrop(_ drop: ReceivedFileDrop) {
        let maxPayloadBytes = UInt64(settings.clipboard.maxArchiveMB) * 1024 * 1024
        fileWorkQueue.async { [weak self] in
            guard let self else {
                try? FileManager.default.removeItem(at: drop.archiveURL)
                return
            }
            defer { try? FileManager.default.removeItem(at: drop.archiveURL) }

            let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask)[0]
            let formatter = DateFormatter()
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            let shortID = String(drop.offer.transferID.uuidString.prefix(8)).lowercased()
            let folderName = "\(formatter.string(from: Date()))-\(shortID)"
            let destDir = downloads
                .appendingPathComponent("MacLinkAll", isDirectory: true)
                .appendingPathComponent(folderName, isDirectory: true)

            do {
                let extracted = try DirectoryArchive.unpackFromFile(
                    archiveURL: drop.archiveURL,
                    expectedSHA256: drop.offer.sha256,
                    to: destDir,
                    maxPayloadBytes: maxPayloadBytes
                )
                let savedPath = extracted.count == 1 ? extracted[0].path : destDir.path
                self.linkManager.sendFileDropAck(
                    FileDropAckPayload(transferID: drop.offer.transferID, succeeded: true, savedPath: savedPath),
                    targetPeerID: drop.offer.originPeerID
                )
                let names = drop.offer.topLevelNames.joined(separator: ", ")
                Task { @MainActor [weak self] in
                    self?.showToast("已签收直传文件：\(names) → 下载/MacLinkAll/\(folderName)")
                }
            } catch {
                self.linkManager.sendFileDropAck(
                    FileDropAckPayload(
                        transferID: drop.offer.transferID,
                        succeeded: false,
                        errorMessage: error.localizedDescription
                    ),
                    targetPeerID: drop.offer.originPeerID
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
            if case .connected(let peerID, let peerName, _, _, _) = state {
                if self.settings.trustedPeers[peerID] != peerName {
                    self.settings.trustedPeers[peerID] = peerName
                    _ = self.settings.save()
                }
                self.broadcastLocalStatus()
            }
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didUpdateDiscoveredPeers peers: [DiscoveredPeerInfo]) {
        Task { @MainActor [weak self] in
            self?.discoveredPeers = peers
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer) {
        Task { @MainActor [weak self] in
            self?.clipboardEngine.applyRemoteTransfer(
                offer: transfer.offer,
                hlc: transfer.hlc,
                payload: transfer.payload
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
            guard let self else { return }
            // S1-11 fix: ignore duplicate or unknown late ACKs cleanly
            guard self.activeDropIDs.contains(ack.transferID) else { return }
            self.finishDropTracking(transferID: ack.transferID)
            if ack.succeeded {
                self.showToast("对端已无损签收直传文件")
            } else {
                self.showToast("对端签收失败：\(ack.errorMessage ?? "未知错误")")
            }
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload) {
        Task { @MainActor [weak self] in
            self?.remotePeerStatus = status
        }
    }
}
