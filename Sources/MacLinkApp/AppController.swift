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
    /// S2 + S0-A: Persistent error/warning banner that does NOT auto-dismiss after 5s when popover is closed!
    @Published var persistentAlertMessage: String?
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
    var onAlertStateChanged: ((Bool) -> Void)?

    var isConnected: Bool {
        if case .connected = connectionState { return true }
        return false
    }

    init() {
        let (loaded, kcWarn) = AppSettings.load()
        self.settings = loaded
        self.draftPairingCode = loaded.link.pairingCode
        self.draftManualPeerHost = loaded.link.manualPeerHost

        let shortVer = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.1.4"
        self.appVersionLabel = "v\(shortVer)"

        let deviceName = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        let identity = PeerIdentity(peerID: loaded.localPeerID, deviceName: deviceName, osVersion: osVer)
        self.localIdentity = identity
        self.linkManager = LinkManager(
            localIdentity: identity,
            config: loaded.link,
            concealedSyncEnabled: loaded.clipboard.syncConcealedPasswords
        )
        self.clipboardEngine = ClipboardEngine(localPeerID: loaded.localPeerID, settings: loaded.clipboard)
        self.launchAtLogin = (SMAppService.mainApp.status == .enabled)
        if let kcWarn {
            self.persistentAlertMessage = kcWarn
        }

        wireCallbacks()
        refreshSystemStateAsync()
    }

    func startServices() {
        linkManager.start()
        clipboardEngine.start()
        applyBLEConfig()
        applyHotkeyConfig()
        onAlertStateChanged?(persistentAlertMessage != nil)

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
            // S2 fix: include non-link-local IPv6 interfaces alongside IPv4
            let ifaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)
            let diag = UniversalClipboardDecoupler.inspect()
            await MainActor.run { [weak self] in
                self?.interfaces = ifaces
                self?.diagnostics = diag
            }
        }
    }

    func saveAndApplySettings() {
        // S0-03 fix: apply clipboard & concealed sync policy IMMEDIATELY BEFORE any synchronous Keychain/disk I/O!
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        clipboardEngine.settings = settings.clipboard
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        applyBLEConfig()
        applyHotkeyConfig()
        broadcastLocalStatus()
        _ = settings.save(persistPairingCodeToKeychain: false)
    }

    func applyDraftPairingCode() {
        let trimmed = draftPairingCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            showToast("配对码不能为空")
            return
        }
        settings.link.pairingCode = trimmed
        // Explicit new pairing code clears prior peer revocations so user can re-pair cleanly
        settings.link.revokedPeerIDs.removeAll()
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        draftPairingCode = trimmed
        let status = settings.save(persistPairingCodeToKeychain: true)
        clipboardEngine.settings = settings.clipboard
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        if status == errSecSuccess {
            dismissPersistentAlert()
            showToast("配对码已安全存入钥匙串并重连")
        } else {
            setPersistentAlert("钥匙串保存失败（OSStatus \(status)），本次仅内存生效，重启前请修复钥匙串访问权限")
        }
    }

    func generateNewPairingCode() {
        let code = AppSettings.generatePairingCode()
        draftPairingCode = code
        settings.link.pairingCode = code
        settings.link.revokedPeerIDs.removeAll()
        let status = settings.save(persistPairingCodeToKeychain: true)
        linkManager.updateConfig(settings.link)
        copyPairingCodeToClipboard()
        if status == errSecSuccess {
            dismissPersistentAlert()
        } else {
            setPersistentAlert("已生成并复制配对码，但钥匙串写入失败（OSStatus \(status)），重启后将无法持久化")
        }
    }

    /// S0-05: routes through `clipboardEngine.writeLocalOnlySecret` so pairing code NEVER enters history or sync!
    func copyPairingCodeToClipboard() {
        clipboardEngine.writeLocalOnlySecret(draftPairingCode)
        showToast("已仅在本机复制配对码（不会记入历史或发往对端）")
    }

    /// S1-12 fix: revokes a single trusted peer permanently in `revokedPeerIDs`, persists to UserDefaults, and disconnects!
    func revokeTrustedPeer(peerID: String) {
        let name = settings.trustedPeers.removeValue(forKey: peerID) ?? peerID
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        settings.link.revokedPeerIDs.insert(peerID)
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        showToast("已撤销设备「\(name)」的连接授权（需重新配对才可连回）")
    }

    /// S1-12 fix: revokes ALL trusted/connected peers, persists `revokedPeerIDs`, rotates pairing code,
    /// and STRICTLY verifies Keychain save status (never falsely claiming success on Keychain error!).
    func forgetTrustedPeers() {
        for peerID in settings.trustedPeers.keys {
            settings.link.revokedPeerIDs.insert(peerID)
        }
        if case .connected(let currentPeerID, _, _, _, _) = connectionState {
            settings.link.revokedPeerIDs.insert(currentPeerID)
        }
        settings.trustedPeers.removeAll()
        settings.link.trustedPeerIDs.removeAll()

        let newCode = AppSettings.generatePairingCode()
        settings.link.pairingCode = newCode
        draftPairingCode = newCode

        let status = settings.save(persistPairingCodeToKeychain: true)
        linkManager.updateConfig(settings.link)

        if status == errSecSuccess {
            dismissPersistentAlert()
            showToast("已撤销全部设备并安全轮换新配对码")
        } else {
            setPersistentAlert("已吊销所有旧设备授权阻止重连，但新配对码写入钥匙串失败（OSStatus \(status)），请检查钥匙串权限")
        }
    }

    func clearRevokedPeers() {
        settings.link.revokedPeerIDs.removeAll()
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        showToast("已清空设备吊销名单，允许重新配对")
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
                    self.setPersistentAlert(err.localizedDescription)
                }
            }
        }
    }

    func runClipboardPermissionTest() {
        let state = clipboardEngine.probeClipboardAccess()
        clipboardAccessState = state
        switch state {
        case .readable(let msg):
            showToast(msg)
        case .restricted(let msg):
            setPersistentAlert(msg)
        case .unknown:
            showToast("当前剪贴板为空或为非标准私有格式，请先复制一段普通文字再点测试")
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
            setPersistentAlert("开机自启设置失败：\(error.localizedDescription)")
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
        // S0-06: capture exact target peerID BEFORE packing so files can NEVER mis-deliver to a different Mac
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
                                self.setPersistentAlert("直传已安全取消（\(names)）：打包期间对端断开或切换了设备")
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
                        // S1-11: clear activeDropIDs immediately if connection drops or send stalls before ACK timer starts
                        guard !completedNormally else { return }
                        Task { @MainActor [weak self] in
                            guard let self, self.activeDropIDs.contains(transferID) else { return }
                            self.finishDropTracking(transferID: transferID)
                            self.setPersistentAlert("直传中断（\(names)）：连接断开、读取失败或发送停滞超时")
                        }
                    }
                )
            } catch {
                try? FileManager.default.removeItem(at: archiveURL)
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.finishDropTracking(transferID: transferID)
                    self.setPersistentAlert("直传打包失败：\(error.localizedDescription)")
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

    func setPersistentAlert(_ message: String) {
        persistentAlertMessage = message
        onAlertStateChanged?(true)
    }

    func dismissPersistentAlert() {
        persistentAlertMessage = nil
        onAlertStateChanged?(false)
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
                self.setPersistentAlert("等待对端签收超时（\(label)），请检查对端下载目录")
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
            // S2-B: reads non-blocking cached active summary (never blocks MainActor on network I/O queue!)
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
        // S0-09 fix: bind ACK target strictly to `drop.authenticatedPeerID` (verified by X25519/AES-GCM handshake!)
        let authedSenderPeerID = drop.authenticatedPeerID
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
                    targetPeerID: authedSenderPeerID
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
                    targetPeerID: authedSenderPeerID
                )
                Task { @MainActor [weak self] in
                    self?.setPersistentAlert("直传文件落盘失败：\(error.localizedDescription)")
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
                if self.settings.trustedPeers[peerID] != peerName || !self.settings.link.trustedPeerIDs.contains(peerID) {
                    self.settings.trustedPeers[peerID] = peerName
                    self.settings.link.trustedPeerIDs.insert(peerID)
                    _ = self.settings.save(persistPairingCodeToKeychain: false)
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
            guard self.activeDropIDs.contains(ack.transferID) else { return }
            self.finishDropTracking(transferID: ack.transferID)
            if ack.succeeded {
                self.showToast("对端已无损签收直传文件")
            } else {
                self.setPersistentAlert("对端签收失败：\(ack.errorMessage ?? "未知错误")")
            }
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload) {
        Task { @MainActor [weak self] in
            self?.remotePeerStatus = status
        }
    }
}
