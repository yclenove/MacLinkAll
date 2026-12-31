// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import CryptoKit
import Foundation
import MacLinkClipboard
import MacLinkContinuity
import MacLinkNetwork
import MacLinkProtocol
import ServiceManagement

enum PersistentAlertCategory: Equatable {
    case keychain
    case transfer
    case continuity
    case general
}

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
    /// S2 + S0-A + F19: Categorized persistent error/warning banner that does NOT auto-dismiss after 5s!
    @Published var persistentAlertMessage: String?
    @Published var persistentAlertCategory: PersistentAlertCategory?
    @Published var launchAtLogin: Bool = false
    @Published var remotePeerStatus: PeerStatusPayload?
    @Published var selectedTab: Int = 0
    @Published var activeFileDropCount: Int = 0

    let localIdentity: PeerIdentity
    let appVersionLabel: String

    private let deviceSigningKey: Curve25519.Signing.PrivateKey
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
        var (loaded, kcWarn) = AppSettings.load()
        // F10: Load or create persistent Keychain-backed Ed25519 device identity signing key!
        let (signingKey, idWarn) = KeychainHelper.loadOrCreateDeviceSigningKey()
        self.deviceSigningKey = signingKey
        let pubRaw = signingKey.publicKey.rawRepresentation
        let cryptoPeerID = PairingCrypto.peerID(fromIdentityPublicKey: pubRaw)
        if loaded.localPeerID != cryptoPeerID {
            loaded.localPeerID = cryptoPeerID
            _ = loaded.save(persistPairingCodeToKeychain: false)
        }

        self.settings = loaded
        self.draftPairingCode = loaded.link.pairingCode
        self.draftManualPeerHost = loaded.link.manualPeerHost

        let shortVer = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.1.5"
        self.appVersionLabel = "v\(shortVer)"

        let deviceName = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        let identity = PeerIdentity(
            peerID: cryptoPeerID,
            deviceName: deviceName,
            osVersion: osVer,
            identityPublicKey: pubRaw
        )
        self.localIdentity = identity
        self.linkManager = LinkManager(
            localIdentity: identity,
            config: loaded.link,
            deviceSigningKey: signingKey,
            concealedSyncEnabled: loaded.clipboard.syncConcealedPasswords
        )
        self.clipboardEngine = ClipboardEngine(localPeerID: cryptoPeerID, settings: loaded.clipboard)
        self.launchAtLogin = (SMAppService.mainApp.status == .enabled)
        if let alert = kcWarn ?? idWarn {
            self.persistentAlertMessage = alert
            self.persistentAlertCategory = .keychain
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
            let ifaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)
            let diag = UniversalClipboardDecoupler.inspect()
            await MainActor.run { [weak self] in
                self?.interfaces = ifaces
                self?.diagnostics = diag
            }
        }
    }

    func saveAndApplySettings() {
        // S0-03 + F14: apply clipboard & policy immediately; hot policy updates NEVER tear down healthy connections!
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        clipboardEngine.settings = settings.clipboard
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        applyBLEConfig()
        applyHotkeyConfig()
        broadcastLocalStatus()
        _ = settings.save(persistPairingCodeToKeychain: false)
    }

    /// F03 + F19 fix: NEVER clears `revokedPeerIDs` when saving pairing code; verifies Keychain save before updating active config;
    /// clears ONLY `.keychain` persistent alert on success!
    func applyDraftPairingCode() {
        let trimmed = draftPairingCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            showToast("配对码不能为空")
            return
        }
        let status = KeychainHelper.savePairingCode(trimmed)
        settings.link.pairingCode = trimmed
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        draftPairingCode = trimmed
        _ = settings.save(persistPairingCodeToKeychain: false)
        clipboardEngine.settings = settings.clipboard
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        if status == errSecSuccess {
            dismissPersistentAlert(matching: .keychain)
            showToast("配对码已安全存入钥匙串并重连")
        } else {
            setPersistentAlert("钥匙串保存失败（OSStatus \(status)），本次仅内存生效，重启前请修复钥匙串访问权限", category: .keychain)
        }
    }

    /// F03 fix: NEVER clears `revokedPeerIDs`; only mutates active pairingCode after Keychain persistence succeeds!
    func generateNewPairingCode() {
        let code = AppSettings.generatePairingCode()
        let status = KeychainHelper.savePairingCode(code)
        guard status == errSecSuccess else {
            setPersistentAlert("新配对码写入钥匙串失败（OSStatus \(status)），原配对码与吊销名单保持未变", category: .keychain)
            return
        }
        draftPairingCode = code
        settings.link.pairingCode = code
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        copyPairingCodeToClipboard()
        dismissPersistentAlert(matching: .keychain)
    }

    /// S0-05: routes through `clipboardEngine.writeLocalOnlySecret` so pairing code NEVER enters history or sync
    func copyPairingCodeToClipboard() {
        clipboardEngine.writeLocalOnlySecret(draftPairingCode)
        showToast("已仅在本机复制配对码（不会记入历史或发往对端）")
    }

    /// S1-12 + F10: revokes a single trusted peer permanently by its Ed25519 fingerprint, persists to UserDefaults, and disconnects
    func revokeTrustedPeer(peerID: String) {
        let name = settings.trustedPeers.removeValue(forKey: peerID) ?? peerID
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        settings.link.revokedPeerIDs.insert(peerID)
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        showToast("已按设备加密指纹撤销「\(name)」授权（若担心配对码泄露建议同时轮换配对码）")
    }

    /// S1-12 + F03 fix: atomically persists revocation list & disconnects FIRST; rotates pairingCode ONLY if Keychain save succeeds!
    func forgetTrustedPeers() {
        for peerID in settings.trustedPeers.keys {
            settings.link.revokedPeerIDs.insert(peerID)
        }
        if case .connected(let currentPeerID, _, _, _, _) = connectionState {
            settings.link.revokedPeerIDs.insert(currentPeerID)
        }
        settings.trustedPeers.removeAll()
        settings.link.trustedPeerIDs.removeAll()
        // Persist & enforce revocations immediately even if Keychain rotation below fails!
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)

        let newCode = AppSettings.generatePairingCode()
        let status = KeychainHelper.savePairingCode(newCode)
        if status == errSecSuccess {
            settings.link.pairingCode = newCode
            draftPairingCode = newCode
            _ = settings.save(persistPairingCodeToKeychain: false)
            linkManager.updateConfig(settings.link)
            dismissPersistentAlert(matching: .keychain)
            showToast("已撤销全部设备并安全轮换新配对码")
        } else {
            // Keep persisted & in-memory pairingCode consistent so restart never silently diverges!
            setPersistentAlert("已永久吊销所有旧设备授权阻止重连，但新配对码写入钥匙串失败（OSStatus \(status)），原配对码未变更", category: .keychain)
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
                    self.dismissPersistentAlert(matching: .continuity)
                    self.showToast(targetDisable ? "已关闭苹果通用剪贴板（保留通用控制）" : "已恢复苹果通用剪贴板")
                    self.broadcastLocalStatus()
                case .failure(let err):
                    self.setPersistentAlert(err.localizedDescription, category: .continuity)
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
            setPersistentAlert(msg, category: .general)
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
            setPersistentAlert("开机自启设置失败：\(error.localizedDescription)", category: .general)
        }
    }

    func sanitizePlainTextNow() {
        _ = clipboardEngine.sanitizeCurrentPasteboardToPlainText()
    }

    /// F21 fix: Do NOT prematurely toast "已同步" — let `ClipboardEngine` report actual post-verification/post-commit status!
    func replayHistoryItem(_ item: ClipboardHistoryItem) {
        clipboardEngine.replayHistoryItem(item)
    }

    func clearHistory() {
        clipboardEngine.clearHistory()
        showToast("已清空历史记录与过期缓存")
    }

    /// F02 fix: Freeze target peerID BEFORE opening modal NSOpenPanel so a peer switch while browsing NEVER mis-delivers!
    func pickAndSendFiles() {
        guard case .connected(let frozenPeerID, let frozenPeerName, _, _, _) = connectionState else {
            showToast("未连接到对端 Mac，无法直传文件")
            return
        }
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = "直传至 \(frozenPeerName)"
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, !panel.urls.isEmpty {
            sendDirectFileDrop(urls: panel.urls, expectedTargetPeerID: frozenPeerID)
        }
    }

    func sendDirectFileDrop(urls: [URL], expectedTargetPeerID: String? = nil) {
        guard !urls.isEmpty else { return }
        guard case .connected(let currentPeerID, let currentPeerName, _, _, _) = connectionState else {
            setPersistentAlert("未连接到对端 Mac，直传已取消", category: .transfer)
            return
        }
        if let expectedTargetPeerID, expectedTargetPeerID != currentPeerID {
            setPersistentAlert("直传已安全取消：选择文件期间对端设备已切换", category: .transfer)
            return
        }
        let targetPeerID = expectedTargetPeerID ?? currentPeerID
        let targetPeerName = currentPeerName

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
                                self.setPersistentAlert("直传已安全取消（\(names)）：打包期间对端断开或切换了设备", category: .transfer)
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
                        guard !completedNormally else { return }
                        Task { @MainActor [weak self] in
                            guard let self, self.activeDropIDs.contains(transferID) else { return }
                            self.finishDropTracking(transferID: transferID)
                            self.setPersistentAlert("直传中断（\(names)）：连接断开、读取失败或发送停滞超时", category: .transfer)
                        }
                    }
                )
            } catch {
                try? FileManager.default.removeItem(at: archiveURL)
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.finishDropTracking(transferID: transferID)
                    self.setPersistentAlert("直传打包失败：\(error.localizedDescription)", category: .transfer)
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

    func setPersistentAlert(_ message: String, category: PersistentAlertCategory = .general) {
        persistentAlertMessage = message
        persistentAlertCategory = category
        onAlertStateChanged?(true)
    }

    /// F19 fix: Optionally clear only alerts matching a specific category so Keychain actions NEVER wipe unread transfer errors!
    func dismissPersistentAlert(matching category: PersistentAlertCategory? = nil) {
        if let category, persistentAlertCategory != category {
            return
        }
        persistentAlertMessage = nil
        persistentAlertCategory = nil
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
                self.setPersistentAlert("等待对端签收超时（\(label)），请检查对端下载目录", category: .transfer)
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
        clipboardEngine.onErrorAlert = { [weak self] msg in
            self?.setPersistentAlert(msg, category: .transfer)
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
                    self?.setPersistentAlert("直传文件落盘失败：\(error.localizedDescription)", category: .transfer)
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
                    // F14 fix: sync hot policy to LinkManager immediately (zero connection teardown!)
                    self.linkManager.updateConfig(self.settings.link)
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
        let lease = transfer.memoryLease
        Task { @MainActor [weak self] in
            guard let self else {
                lease?.release()
                return
            }
            // F06 fix: pass memory lease release callback down through ClipboardEngine async worker!
            self.clipboardEngine.applyRemoteTransfer(
                offer: transfer.offer,
                hlc: transfer.hlc,
                payload: transfer.payload,
                onPayloadConsumed: { lease?.release() }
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
                self.setPersistentAlert("对端签收失败：\(ack.errorMessage ?? "未知错误")", category: .transfer)
            }
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload) {
        Task { @MainActor [weak self] in
            self?.remotePeerStatus = status
        }
    }
}
