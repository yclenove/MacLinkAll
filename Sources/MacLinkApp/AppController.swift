// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import CryptoKit
import Foundation
import MacLinkBridge
import MacLinkClipboard
import MacLinkContinuity
import MacLinkNetwork
import MacLinkProtocol
import ServiceManagement

enum PersistentAlertCategory: Equatable, Hashable {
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
    /// S2 + S0-A + F19: Categorized persistent alerts stored independently per category so no unread error is ever clobbered!
    @Published var persistentAlertMessage: String?
    @Published var persistentAlertCategory: PersistentAlertCategory?
    @Published var hiddenAlertCount: Int = 0
    @Published var identityPersistenceLocked: Bool = false
    /// F10 fix: Tracks when Keychain pairing code still needs unlock/reload even after Ed25519 identity recovers.
    @Published var pairingCodeReloadNeeded: Bool = false
    @Published var launchAtLogin: Bool = false
    @Published var remotePeerStatus: PeerStatusPayload?
    @Published var bridgeHardwareStatus: BridgeHardwareStatus = BridgeHardwareStatus()
    @Published var bridgeRoleState: BridgeRoleState = .idle
    @Published var selectedTab: Int = 0
    @Published var activeFileDropCount: Int = 0

    @Published private(set) var localIdentity: PeerIdentity
    let appVersionLabel: String

    private var deviceSigningKey: Curve25519.Signing.PrivateKey?
    private let concealedPolicy: ConcealedPolicyState
    private let linkManager: LinkManager
    private let bleService = BLEKeepaliveService()
    private let clipboardEngine: ClipboardEngine
    private let controlBridge = ControlBridgeCoordinator()
    private let hotkeyManager = GlobalHotkeyManager()
    private var lifecycleCoordinator: SystemLifecycleCoordinator?
    private let fileWorkQueue = DispatchQueue(label: "com.maclinkall.filedrop", qos: .userInitiated)
    /// J01 v0.1.11: Thread-safe live authorization snapshot read directly on `fileWorkQueue` right before unpack/ACK!
    private final class AuthPolicySnapshot: @unchecked Sendable {
        private let lock = NSLock()
        private var locked: Bool = false
        private var strictAllowlist: Bool = false
        private var trusted: Set<String> = []
        private var revoked: Set<String> = []

        func update(from settings: AppSettings) {
            let isLocked = settings.settingsCorruptionLocked
                || settings.link.legacyIdentityMigrationRequired
                || settings.hasLegacyRevokedPeers
            lock.withLock {
                self.locked = isLocked
                self.strictAllowlist = settings.link.requireTrustedPeersOnly
                self.trusted = settings.link.trustedPeerIDs
                self.revoked = settings.link.revokedPeerIDs
            }
        }

        func isAuthorized(_ peerID: String) -> Bool {
            lock.withLock {
                guard !locked, !peerID.isEmpty, !revoked.contains(peerID) else { return false }
                if strictAllowlist && !trusted.contains(peerID) { return false }
                return true
            }
        }
    }
    private let authPolicySnapshot = AuthPolicySnapshot()
    private let callbackSeq = PeerSessionCallbackTracker()
    private var activeDropIDs: Set<UUID> = []
    private var pendingDropTimers: [UUID: Task<Void, Never>] = [:]
    private var persistentAlertsByCategory: [PersistentAlertCategory: String] = [:]
    private var toastClearTask: Task<Void, Never>?
    private var bridgePersistTask: Task<Void, Never>?

    private static let alertPriorityOrder: [PersistentAlertCategory] = [.keychain, .transfer, .continuity, .general]

    var onIconStateChanged: ((ConnectionState) -> Void)?
    var onAlertStateChanged: ((Bool) -> Void)?

    var isConnected: Bool {
        if case .connected = connectionState { return true }
        return false
    }

    init() {
        var (loaded, kcWarn, reloadNeeded) = AppSettings.load()
        self.pairingCodeReloadNeeded = reloadNeeded
        let deviceName = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        let osVer = ProcessInfo.processInfo.operatingSystemVersionString
        let sharedConcealedPolicy = ConcealedPolicyState(enabled: loaded.clipboard.syncConcealedPasswords)
        self.concealedPolicy = sharedConcealedPolicy

        // F10 fix: Fail closed if Keychain device signing key cannot be loaded or persisted (NEVER use ephemeral identity!)
        let loadedKey: Curve25519.Signing.PrivateKey?
        let idWarn: String?
        let effectivePeerID: String
        let pubRaw: Data?

        switch KeychainHelper.loadOrCreateDeviceSigningKey() {
        case .loaded(let key):
            loadedKey = key
            idWarn = nil
            let pub = key.publicKey.rawRepresentation
            let cryptoPeerID = PairingCrypto.peerID(fromIdentityPublicKey: pub)
            effectivePeerID = cryptoPeerID
            pubRaw = pub
            if loaded.localPeerID != cryptoPeerID {
                loaded.localPeerID = cryptoPeerID
                _ = loaded.saveNonSecretSettings()
            }
        case .failed(let reason):
            loadedKey = nil
            idWarn = reason
            effectivePeerID = loaded.localPeerID
            pubRaw = nil
        }

        self.deviceSigningKey = loadedKey
        self.identityPersistenceLocked = (loadedKey == nil)
        self.settings = loaded
        self.draftPairingCode = loaded.link.pairingCode
        self.draftManualPeerHost = loaded.link.manualPeerHost

        let shortVer = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.2.0"
        self.appVersionLabel = "v\(shortVer)"

        let identity = PeerIdentity(
            peerID: effectivePeerID,
            deviceName: deviceName,
            osVersion: osVer,
            identityPublicKey: pubRaw
        )
        self.localIdentity = identity
        self.linkManager = LinkManager(
            localIdentity: identity,
            config: loaded.link,
            deviceSigningKey: loadedKey,
            identityLockReason: idWarn,
            concealedSyncEnabled: loaded.clipboard.syncConcealedPasswords,
            concealedPolicy: sharedConcealedPolicy
        )
        self.clipboardEngine = ClipboardEngine(
            localPeerID: effectivePeerID,
            settings: loaded.clipboard,
            concealedPolicy: sharedConcealedPolicy
        )
        self.launchAtLogin = (SMAppService.mainApp.status == .enabled)
        if let alert = idWarn ?? kcWarn {
            persistentAlertsByCategory[.keychain] = alert
        }
        syncDisplayedPersistentAlert()
        authPolicySnapshot.update(from: loaded)

        wireCallbacks()
        refreshSystemStateAsync()
    }

    func startServices() {
        linkManager.start()
        clipboardEngine.start()
        controlBridge.updateConfig(bridgeConfig(from: settings.bridge))
        controlBridge.start()
        applyBLEConfig()
        applyHotkeyConfig()
        onAlertStateChanged?(persistentAlertMessage != nil)

        lifecycleCoordinator = SystemLifecycleCoordinator(
            onWillSleep: { [weak self] in
                guard let self else { return }
                self.controlBridge.handleSystemWillSleep()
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
        bridgePersistTask?.cancel()
        bridgePersistTask = nil
        for (_, task) in pendingDropTimers { task.cancel() }
        pendingDropTimers.removeAll()
        activeDropIDs.removeAll()
        activeFileDropCount = 0
        hotkeyManager.unregister()
        _ = callbackSeq.resetSession()
        remotePeerStatus = nil
        let hadActiveBridgeSession = controlBridge.stopAndReturnWasActive()
        clipboardEngine.stop()
        bleService.stop()
        if hadActiveBridgeSession {
            linkManager.stop(gracefulFlushMs: 50)
        } else {
            linkManager.stop()
        }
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
        // S0-03 + F14 + N01: apply clipboard & policy immediately; re-evaluate migration status when strict allowlist toggles
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys).subtracting(settings.link.revokedPeerIDs)
        reEvaluateLegacyMigrationLockIfNeeded()
        authPolicySnapshot.update(from: settings)
        clipboardEngine.settings = settings.clipboard
        controlBridge.updateConfig(bridgeConfig(from: settings.bridge))
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        applyBLEConfig()
        applyHotkeyConfig()
        broadcastLocalStatus()
        if !settings.settingsCorruptionLocked && !settings.saveNonSecretSettings() {
            setPersistentAlert("设置持久化失败（UserDefaults 写入未确认），请检查磁盘空间与权限", category: .general)
        }
    }

    /// N01 v0.1.11 fix: Route strict-allowlist toggle through atomic candidate commit so unlocking `.legacyStrictAllowlist`
    /// never takes effect before UserDefaults persistence succeeds!
    func setRequireTrustedPeersOnly(_ enabled: Bool) {
        var candidate = settings
        candidate.link.requireTrustedPeersOnly = enabled
        candidate.link.trustedPeerIDs = Set(candidate.trustedPeers.keys).subtracting(candidate.link.revokedPeerIDs)
        reEvaluateLegacyMigrationLock(on: &candidate)
        guard candidate.saveNonSecretSettings() else {
            setPersistentAlert("严格白名单配置持久化失败，原设置与迁移锁保持不变，请检查磁盘空间与权限", category: .keychain)
            return
        }
        settings = candidate
        authPolicySnapshot.update(from: settings)
        linkManager.updateConfig(settings.link)
    }

    func applyBridgeSettings(persistImmediately: Bool = true) {
        settings.bridge.edgeResistancePx = BridgeSettings.clampedEdgeResistance(settings.bridge.edgeResistancePx)
        settings.bridge.mouseSensitivity = BridgeSettings.clampedSensitivity(settings.bridge.mouseSensitivity)
        controlBridge.updateConfig(bridgeConfig(from: settings.bridge))
        bridgePersistTask?.cancel()
        if persistImmediately {
            broadcastLocalStatus()
            if !settings.settingsCorruptionLocked && !settings.saveNonSecretSettings() {
                setPersistentAlert("设置持久化失败（UserDefaults 写入未确认），请检查磁盘空间与权限", category: .general)
            }
        } else {
            bridgePersistTask = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .milliseconds(250))
                guard let self, !Task.isCancelled else { return }
                self.broadcastLocalStatus()
                if !self.settings.settingsCorruptionLocked && !self.settings.saveNonSecretSettings() {
                    self.setPersistentAlert("设置持久化失败（UserDefaults 写入未确认），请检查磁盘空间与权限", category: .general)
                }
            }
        }
    }

    private func generateDifferentRandomPairingCode() -> String {
        let current = PairingCrypto.normalizedPairingCode(settings.link.pairingCode)
        for _ in 0..<16 {
            let candidate = AppSettings.generatePairingCode()
            if !candidate.utf8.elementsEqual(current.utf8) {
                return candidate
            }
        }
        return AppSettings.generatePairingCode()
    }

    /// F03 + N03 + N01 + F19 fix: Strictly persist pairingCode to Keychain FIRST; on failure, keep old runtime & persisted config untouched!
    /// N01 v0.1.10 minimal convergence: Manual pairing code save NEVER auto-clears legacy non-`pk-` revocations and maintains
    /// zero cross-store baseline state. Legacy revocations clear ONLY via dedicated random rotation or explicit acknowledgment buttons!
    func applyDraftPairingCode() {
        let trimmed = PairingCrypto.normalizedPairingCode(draftPairingCode)
        guard !trimmed.isEmpty else {
            showToast("配对码不能为空")
            return
        }
        let status = KeychainHelper.savePairingCode(trimmed)
        guard status == errSecSuccess else {
            setPersistentAlert("钥匙串保存失败（OSStatus \(status)），原配对码与当前连接配置保持未变，请修复钥匙串访问权限后重试", category: .keychain)
            return
        }
        pairingCodeReloadNeeded = false
        settings.link.pairingCode = trimmed
        draftPairingCode = trimmed
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys).subtracting(settings.link.revokedPeerIDs)
        reEvaluateLegacyMigrationLockIfNeeded()
        authPolicySnapshot.update(from: settings)
        let savedDefaults = settings.settingsCorruptionLocked ? false : settings.saveNonSecretSettings()
        clipboardEngine.settings = settings.clipboard
        controlBridge.updateConfig(bridgeConfig(from: settings.bridge))
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        if settings.settingsCorruptionLocked {
            setPersistentAlert("原有设备授权配置损坏，已保留原记录并保持锁定，请使用下方迁移按钮轮换并重置授权", category: .keychain)
        } else if !savedDefaults {
            setPersistentAlert("配对码已写入钥匙串，但非秘密配置持久化失败，请检查磁盘空间与权限后重试", category: .keychain)
        } else if !identityPersistenceLocked {
            dismissPersistentAlert(matching: .keychain)
        }
        if settings.settingsCorruptionLocked || settings.link.legacyIdentityMigrationRequired || settings.hasLegacyRevokedPeers {
            showToast("配对码已安全存入钥匙串；旧版迁移锁仍生效，请使用下方迁移按钮解除")
        } else if identityPersistenceLocked {
            showToast("配对码已安全存入钥匙串；请先解锁设备身份钥匙串恢复网络")
        } else {
            showToast("配对码已安全存入钥匙串并重连")
        }
    }

    /// F03 + N01 fix: Generates a fresh cryptographically random code guaranteed != current code; persists Keychain FIRST,
    /// and clears obsolete non-`pk-` legacy revocations ONLY after UserDefaults persistence succeeds (fail-closed)!
    func generateNewPairingCode() {
        let code = generateDifferentRandomPairingCode()
        let status = KeychainHelper.savePairingCode(code)
        guard status == errSecSuccess else {
            setPersistentAlert("新配对码写入钥匙串失败（OSStatus \(status)），原配对码与吊销名单保持未变", category: .keychain)
            return
        }
        pairingCodeReloadNeeded = false
        draftPairingCode = code
        let wasCorrupted = settings.settingsCorruptionLocked
        var candidate = settings
        candidate.link.pairingCode = code
        let hadLegacyRevoked = candidate.hasLegacyRevokedPeers
        if wasCorrupted {
            candidate.settingsCorruptionLocked = false
            candidate.link.requireTrustedPeersOnly = false
            candidate.trustedPeers.removeAll()
            candidate.link.trustedPeerIDs.removeAll()
            candidate.link.revokedPeerIDs.removeAll()
        } else if hadLegacyRevoked {
            candidate.link.revokedPeerIDs = candidate.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
        }
        reEvaluateLegacyMigrationLock(on: &candidate)
        if candidate.saveNonSecretSettings(allowOverwriteCorrupted: wasCorrupted) {
            settings = candidate
            authPolicySnapshot.update(from: settings)
            linkManager.updateConfig(settings.link)
            copyPairingCodeToClipboard()
            if !identityPersistenceLocked {
                dismissPersistentAlert(matching: .keychain)
            }
        } else {
            // Keychain already holds `code`, keep legacy revocations / corruption locked in memory until persistence recovers!
            settings.link.pairingCode = code
            reEvaluateLegacyMigrationLockIfNeeded()
            authPolicySnapshot.update(from: settings)
            linkManager.updateConfig(settings.link)
            copyPairingCodeToClipboard()
            setPersistentAlert(
                (hadLegacyRevoked || wasCorrupted)
                    ? "新配对码已写入钥匙串，但配置持久化失败，旧版吊销锁定保持开启，请检查磁盘权限后重试"
                    : "新配对码已写入钥匙串，但配置持久化失败，请检查磁盘空间与权限",
                category: .keychain
            )
        }
    }

    /// N01: One-click resolution for legacy migration banner — rotates to a fresh random code first, then clears non-`pk-`
    /// entries (or resets corrupted auth state) ONLY after BOTH Keychain and UserDefaults persistence succeed!
    func completeLegacyMigrationByRotatingCode() {
        let code = generateDifferentRandomPairingCode()
        let status = KeychainHelper.savePairingCode(code)
        guard status == errSecSuccess else {
            setPersistentAlert("新配对码写入钥匙串失败（OSStatus \(status)），迁移锁定保持开启", category: .keychain)
            return
        }
        pairingCodeReloadNeeded = false
        draftPairingCode = code
        let wasCorrupted = settings.settingsCorruptionLocked
        var candidate = settings
        candidate.link.pairingCode = code
        if wasCorrupted {
            candidate.settingsCorruptionLocked = false
            candidate.link.requireTrustedPeersOnly = false
            candidate.trustedPeers.removeAll()
            candidate.link.trustedPeerIDs.removeAll()
            candidate.link.revokedPeerIDs.removeAll()
        } else {
            candidate.link.revokedPeerIDs = candidate.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
            candidate.trustedPeers = candidate.trustedPeers.filter { PairingCrypto.isCryptographicPeerID($0.key) }
            candidate.link.trustedPeerIDs = Set(candidate.trustedPeers.keys).subtracting(candidate.link.revokedPeerIDs)
        }
        reEvaluateLegacyMigrationLock(on: &candidate)
        guard candidate.saveNonSecretSettings(allowOverwriteCorrupted: wasCorrupted) else {
            settings.link.pairingCode = code
            reEvaluateLegacyMigrationLockIfNeeded()
            authPolicySnapshot.update(from: settings)
            linkManager.updateConfig(settings.link)
            setPersistentAlert("新配对码已写入钥匙串，但配置持久化失败，旧版吊销锁定保持开启，请检查磁盘权限后重试", category: .keychain)
            return
        }
        settings = candidate
        authPolicySnapshot.update(from: settings)
        linkManager.updateConfig(settings.link)
        copyPairingCodeToClipboard()
        if !identityPersistenceLocked {
            dismissPersistentAlert(matching: .keychain)
        }
        showToast("已完成升级迁移并轮换新配对码")
    }

    /// R05: Explicit migration option for users who enabled strict allowlist in v0.1.4 and want seamless re-pairing.
    func completeStrictAllowlistMigrationBySwitchingToDefault() {
        var candidate = settings
        candidate.link.requireTrustedPeersOnly = false
        candidate.trustedPeers = candidate.trustedPeers.filter { PairingCrypto.isCryptographicPeerID($0.key) }
        candidate.link.trustedPeerIDs = Set(candidate.trustedPeers.keys).subtracting(candidate.link.revokedPeerIDs)
        reEvaluateLegacyMigrationLock(on: &candidate)
        guard candidate.saveNonSecretSettings() else {
            setPersistentAlert("配置持久化失败，迁移锁定保持开启，请检查磁盘空间与权限", category: .keychain)
            return
        }
        settings = candidate
        authPolicySnapshot.update(from: settings)
        linkManager.updateConfig(settings.link)
        showToast("已切换为默认配对模式并解除迁移锁定")
    }

    /// N01: Explicit user confirmation to dismiss legacy non-fingerprint migration lock (or reset corrupted config) without rotating pairing code.
    func acknowledgeAndClearLegacyMigration(forLegacyRevoked: Bool? = nil) {
        let wasCorrupted = settings.settingsCorruptionLocked
        var candidate = settings
        if wasCorrupted {
            candidate.settingsCorruptionLocked = false
            candidate.link.requireTrustedPeersOnly = false
            candidate.trustedPeers.removeAll()
            candidate.link.trustedPeerIDs.removeAll()
            candidate.link.revokedPeerIDs.removeAll()
        } else {
            let targetLegacyRevoked = forLegacyRevoked ?? (candidate.hasLegacyRevokedPeers || candidate.legacyMigrationReason == .legacyRevokedPeers)
            if targetLegacyRevoked {
                candidate.link.revokedPeerIDs = candidate.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
            } else {
                candidate.trustedPeers = candidate.trustedPeers.filter { PairingCrypto.isCryptographicPeerID($0.key) }
                candidate.link.trustedPeerIDs = Set(candidate.trustedPeers.keys).subtracting(candidate.link.revokedPeerIDs)
            }
        }
        reEvaluateLegacyMigrationLock(on: &candidate)
        guard candidate.saveNonSecretSettings(allowOverwriteCorrupted: wasCorrupted) else {
            setPersistentAlert("配置持久化失败，旧版迁移锁定保持开启，请检查磁盘空间与权限", category: .keychain)
            return
        }
        settings = candidate
        authPolicySnapshot.update(from: settings)
        linkManager.updateConfig(settings.link)
        if settings.link.legacyIdentityMigrationRequired {
            showToast("已处理当前迁移项；尚有其他旧版迁移锁需继续确认")
        } else if settings.link.requireTrustedPeersOnly && settings.trustedPeers.isEmpty {
            showToast("已清空旧白名单；因仍开启严格白名单，需关闭该开关完成新设备配对")
        } else {
            showToast(wasCorrupted ? "已重置授权配置并解除锁定" : "已解除旧版迁移锁定")
        }
    }

    /// F10 fix: Recovers from locked Keychain without restart — syncs ClipboardEngine + LoopGuard peerID,
    /// retries Keychain pairing code load independently, and reports recovery honestly according to ALL active gates!
    func retryLoadDeviceIdentity() {
        if identityPersistenceLocked || deviceSigningKey == nil {
            switch KeychainHelper.loadOrCreateDeviceSigningKey() {
            case .loaded(let key):
                self.deviceSigningKey = key
                self.identityPersistenceLocked = false
                let pub = key.publicKey.rawRepresentation
                let cryptoPeerID = PairingCrypto.peerID(fromIdentityPublicKey: pub)
                let identity = PeerIdentity(
                    peerID: cryptoPeerID,
                    deviceName: localIdentity.deviceName,
                    osVersion: localIdentity.osVersion,
                    identityPublicKey: pub
                )
                self.localIdentity = identity
                // F10 fix: keep ClipboardEngine & LoopGuard peerID synchronized with recovered Ed25519 identity!
                clipboardEngine.updateLocalPeerID(cryptoPeerID)
                if settings.localPeerID != cryptoPeerID {
                    settings.localPeerID = cryptoPeerID
                }
                linkManager.unlockWithDeviceIdentity(identity: identity, signingKey: key)
            case .failed(let reason):
                setPersistentAlert(reason, category: .keychain)
                return
            }
        }

        // Independently retry reading pairingCode from Keychain whenever startup load failed or code is still empty
        if pairingCodeReloadNeeded || !PairingCrypto.isValidPairingCode(settings.link.pairingCode) {
            switch KeychainHelper.loadPairingCode() {
            case .found(let rawCode) where !PairingCrypto.normalizedPairingCode(rawCode).isEmpty:
                let normalized = PairingCrypto.normalizedPairingCode(rawCode)
                settings.link.pairingCode = normalized
                draftPairingCode = normalized
                pairingCodeReloadNeeded = false
            case .notFound, .empty, .found:
                pairingCodeReloadNeeded = true
                setPersistentAlert("已读取设备身份密钥，但钥匙串中暂无有效配对码，请在下方输入或随机生成配对码", category: .keychain)
            case .failed(let status):
                pairingCodeReloadNeeded = true
                setPersistentAlert("已读取设备身份密钥，但配对码读取仍失败（OSStatus \(status)），请解锁钥匙串后再次重试或重新输入配对码", category: .keychain)
            }
        }

        reEvaluateLegacyMigrationLockIfNeeded()
        authPolicySnapshot.update(from: settings)
        let savedDefaults = settings.settingsCorruptionLocked ? false : settings.saveNonSecretSettings()
        linkManager.updateConfig(settings.link)

        let pairingReady = !pairingCodeReloadNeeded && PairingCrypto.isValidPairingCode(settings.link.pairingCode)
        if settings.settingsCorruptionLocked {
            setPersistentAlert("原有设备授权配置损坏，已保留原记录并保持锁定，请使用下方迁移按钮轮换并重置授权", category: .keychain)
        } else if !savedDefaults {
            setPersistentAlert("设备身份已恢复，但配置持久化失败，请检查磁盘空间与权限", category: .keychain)
        } else if !identityPersistenceLocked && pairingReady {
            dismissPersistentAlert(matching: .keychain)
            if settings.link.legacyIdentityMigrationRequired || settings.hasLegacyRevokedPeers {
                showToast("已恢复设备身份与配对码；旧版迁移锁仍生效，请在下方完成迁移确认")
            } else {
                showToast("已恢复设备身份与跨机同步网络服务")
            }
        }
    }

    /// S0-05: routes through `clipboardEngine.writeLocalOnlySecret` so pairing code NEVER enters history or sync
    func copyPairingCodeToClipboard() {
        clipboardEngine.writeLocalOnlySecret(draftPairingCode)
        showToast("已仅在本机复制配对码（不会记入历史或发往对端）")
    }

    /// S1-12 + F10 + N01: revokes a single trusted peer permanently by its Ed25519 fingerprint, re-evaluates migration reason
    /// immediately (so legacy strict allowlist -> legacy revoked syncs instantly!), persists to UserDefaults, and disconnects.
    func revokeTrustedPeer(peerID: String) {
        let name = settings.trustedPeers.removeValue(forKey: peerID) ?? peerID
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        settings.link.revokedPeerIDs.insert(peerID)
        reEvaluateLegacyMigrationLockIfNeeded()
        authPolicySnapshot.update(from: settings)
        let savedDefaults = settings.saveNonSecretSettings()
        linkManager.updateConfig(settings.link)
        let isActiveTarget = (linkManager.activeConnectionSummary?.peerID == peerID)
        let isGloballyLocked = settings.settingsCorruptionLocked
            || settings.link.legacyIdentityMigrationRequired
            || settings.hasLegacyRevokedPeers
        if isGloballyLocked {
            let resetEpoch = callbackSeq.resetSession()
            remotePeerStatus = nil
            controlBridge.updatePeerConnection(activePeerID: nil, capability: nil, epoch: resetEpoch)
        } else if isActiveTarget || linkManager.activeConnectionSummary == nil {
            if let invalidatedEpoch = callbackSeq.invalidateSessionIfPeerMatchesOrDisconnected(peerID: peerID) {
                remotePeerStatus = nil
                controlBridge.updatePeerConnection(activePeerID: nil, capability: nil, epoch: invalidatedEpoch)
            }
        }
        if !savedDefaults {
            setPersistentAlert("已内存撤销「\(name)」，但吊销名单持久化失败，请检查磁盘空间与权限", category: .keychain)
        } else {
            showToast("已按设备加密指纹撤销「\(name)」授权（若担心配对码泄露建议同时轮换配对码）")
        }
    }

    /// S1-12 + F03 + N08 + N01 fix: atomically enforces revocation list (including live `activeConnectionSummary` peer)
    /// and re-evaluates migration reason FIRST; rotates pairingCode via Keychain and clears legacy non-`pk-` revocations
    /// ONLY after BOTH Keychain and UserDefaults persistence succeed!
    func forgetTrustedPeers() {
        for peerID in settings.trustedPeers.keys {
            settings.link.revokedPeerIDs.insert(peerID)
        }
        if case .connected(let currentPeerID, _, _, _, _) = connectionState {
            settings.link.revokedPeerIDs.insert(currentPeerID)
        }
        if let livePeerID = linkManager.activeConnectionSummary?.peerID {
            settings.link.revokedPeerIDs.insert(livePeerID)
        }
        settings.trustedPeers.removeAll()
        settings.link.trustedPeerIDs.removeAll()
        reEvaluateLegacyMigrationLockIfNeeded()
        authPolicySnapshot.update(from: settings)
        // Persist & enforce revocations immediately even if Keychain rotation below fails!
        let revokedPersisted = settings.saveNonSecretSettings()
        let resetEpoch = callbackSeq.resetSession()
        remotePeerStatus = nil
        controlBridge.updatePeerConnection(activePeerID: nil, capability: nil, epoch: resetEpoch)
        linkManager.updateConfig(settings.link)

        let newCode = generateDifferentRandomPairingCode()
        let status = KeychainHelper.savePairingCode(newCode)
        if status == errSecSuccess {
            pairingCodeReloadNeeded = false
            draftPairingCode = newCode
            let wasCorrupted = settings.settingsCorruptionLocked
            var candidate = settings
            candidate.link.pairingCode = newCode
            if wasCorrupted {
                candidate.settingsCorruptionLocked = false
                candidate.link.requireTrustedPeersOnly = false
            }
            // Rotating code resolves any legacy non-`pk-` migration lock cleanly while keeping cryptographic revocations
            candidate.link.revokedPeerIDs = candidate.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
            reEvaluateLegacyMigrationLock(on: &candidate)
            if candidate.saveNonSecretSettings(allowOverwriteCorrupted: wasCorrupted) {
                settings = candidate
                authPolicySnapshot.update(from: settings)
                linkManager.updateConfig(settings.link)
                if !identityPersistenceLocked {
                    dismissPersistentAlert(matching: .keychain)
                }
                showToast("已撤销全部设备并安全轮换新配对码")
            } else {
                settings.link.pairingCode = newCode
                reEvaluateLegacyMigrationLockIfNeeded()
                authPolicySnapshot.update(from: settings)
                linkManager.updateConfig(settings.link)
                setPersistentAlert("已撤销全部设备并写入新配对码，但配置持久化失败，旧版吊销锁定保持开启，请检查磁盘权限后重试", category: .keychain)
            }
        } else {
            let persistSuffix = revokedPersisted ? "" : "（且吊销名单持久化失败，请检查磁盘权限）"
            setPersistentAlert("已永久吊销所有旧设备授权阻止重连\(persistSuffix)，但新配对码写入钥匙串失败（OSStatus \(status)），原配对码未变更", category: .keychain)
        }
    }

    func clearRevokedPeers() {
        // N01 fix: Directly guard against actual legacy non-`pk-` revocations or corrupted config lock!
        guard !settings.settingsCorruptionLocked
                && !settings.hasLegacyRevokedPeers
                && !(settings.link.legacyIdentityMigrationRequired && settings.legacyMigrationReason == .legacyRevokedPeers) else {
            showToast("请通过上方旧版吊销迁移按钮完成轮换或确认")
            return
        }
        var candidate = settings
        candidate.link.revokedPeerIDs.removeAll()
        reEvaluateLegacyMigrationLock(on: &candidate)
        guard candidate.saveNonSecretSettings() else {
            setPersistentAlert("配置持久化失败，吊销名单未清空，请检查磁盘空间与权限", category: .keychain)
            return
        }
        settings = candidate
        authPolicySnapshot.update(from: settings)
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
        if identityPersistenceLocked || pairingCodeReloadNeeded {
            retryLoadDeviceIdentity()
            return
        }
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

    /// F19 fix: Store alerts independently per category so a Keychain error/dismiss NEVER drops an unread transfer failure!
    func setPersistentAlert(_ message: String, category: PersistentAlertCategory = .general) {
        persistentAlertsByCategory[category] = message
        syncDisplayedPersistentAlert()
    }

    func dismissPersistentAlert(matching category: PersistentAlertCategory? = nil) {
        if let category {
            persistentAlertsByCategory.removeValue(forKey: category)
        } else if let current = persistentAlertCategory {
            persistentAlertsByCategory.removeValue(forKey: current)
        }
        syncDisplayedPersistentAlert()
    }

    private func syncDisplayedPersistentAlert() {
        var nextCat: PersistentAlertCategory? = nil
        var nextMsg: String? = nil
        for cat in Self.alertPriorityOrder {
            if let msg = persistentAlertsByCategory[cat] {
                nextCat = cat
                nextMsg = msg
                break
            }
        }
        persistentAlertCategory = nextCat
        persistentAlertMessage = nextMsg
        hiddenAlertCount = max(0, persistentAlertsByCategory.count - (nextMsg == nil ? 0 : 1))
        onAlertStateChanged?(!persistentAlertsByCategory.isEmpty)
    }

    private func reEvaluateLegacyMigrationLock(on target: inout AppSettings) {
        if target.settingsCorruptionLocked {
            target.link.legacyIdentityMigrationRequired = true
            target.legacyMigrationReason = .legacyRevokedPeers
            return
        }
        let allTrustedIDs = Set(target.trustedPeers.keys).union(target.link.trustedPeerIDs)
        switch LegacyIdentityMigration.evaluate(
            trustedPeerIDs: allTrustedIDs,
            revokedPeerIDs: target.link.revokedPeerIDs,
            requireTrustedPeersOnly: target.link.requireTrustedPeersOnly
        ) {
        case .locked(let reason):
            target.link.legacyIdentityMigrationRequired = true
            target.legacyMigrationReason = reason
        case .unlocked:
            target.link.legacyIdentityMigrationRequired = false
            target.legacyMigrationReason = nil
        }
    }

    private func reEvaluateLegacyMigrationLockIfNeeded() {
        reEvaluateLegacyMigrationLock(on: &settings)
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

        clipboardEngine.onOutboundReady = { [weak self] outbound, onResult in
            guard let self else {
                onResult(.rejected("应用已退出"))
                return
            }
            self.linkManager.sendClipboard(
                offer: outbound.offer,
                source: outbound.source,
                expectedPeerID: outbound.targetPeerID,
                capturedConcealedEpoch: outbound.capturedConcealedEpoch,
                onResult: onResult
            )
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
        clipboardEngine.isPeerAuthorizedProvider = { [weak self] peerID in
            self?.authPolicySnapshot.isAuthorized(peerID) ?? false
        }

        controlBridge.onSendBridgeMessage = { [weak self] message, targetPeerID in
            guard let self else { return }
            let data = ControlBridgeCodec.encode(message)
            self.linkManager.sendControlBridgePayload(data, droppable: message.isDroppable, expectedPeerID: targetPeerID)
        }
        controlBridge.onRoleStateChanged = { [weak self] role in
            Task { @MainActor [weak self] in
                self?.bridgeRoleState = role
            }
        }
        controlBridge.onHardwareStatusChanged = { [weak self] status in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.bridgeHardwareStatus = status
                self.broadcastLocalStatus()
            }
        }
        controlBridge.onNotice = { [weak self] msg in
            Task { @MainActor [weak self] in
                self?.showToast(msg)
            }
        }
    }

    func toggleRemoteControlBridge() {
        _ = controlBridge.toggleRemoteControlNow()
    }

    func triggerBridgeReleaseAll() {
        controlBridge.triggerEmergencyReleaseAll()
    }

    func refreshBridgeHardwareStatus() {
        controlBridge.refreshHardwareStatus()
    }

    private func bridgeConfig(from s: BridgeSettings) -> ControlBridgeConfig {
        ControlBridgeConfig(
            enabled: s.enabled,
            remoteScreenEdge: s.remoteScreenEdge,
            edgeResistancePx: s.edgeResistancePx,
            enableMultitouchPassThrough: s.enableMultitouchPassThrough,
            mouseSensitivity: s.mouseSensitivity
        )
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
            wifiBandWarning: diagnostics.wifiWarning,
            bridgeCapability: controlBridge.localCapability
        )
        linkManager.sendPeerStatus(status)
    }

    private func handleIncomingFileDrop(_ drop: ReceivedFileDrop) {
        let maxPayloadBytes = UInt64(settings.clipboard.maxArchiveMB) * 1024 * 1024
        let authedSenderPeerID = drop.authenticatedPeerID
        let readyFileLease = drop.readyFileLease
        fileWorkQueue.async { [weak self] in
            defer {
                try? FileManager.default.removeItem(at: drop.archiveURL)
                readyFileLease?.release()
            }
            guard let self, self.authPolicySnapshot.isAuthorized(authedSenderPeerID) else { return }

            let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask)[0]
            let formatter = DateFormatter()
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            let shortID = String(drop.offer.transferID.uuidString.prefix(8)).lowercased()
            let folderName = "\(formatter.string(from: Date()))-\(shortID)"
            let destDir = downloads
                .appendingPathComponent("MacLinkAll", isDirectory: true)
                .appendingPathComponent(folderName, isDirectory: true)

            do {
                // Q04 fix: Use actual published directory (including `-2`/`-3` suffix on collision) for ACK & toast!
                let unpacked = try DirectoryArchive.unpackFromFileWithRoot(
                    archiveURL: drop.archiveURL,
                    expectedSHA256: drop.offer.sha256,
                    to: destDir,
                    maxPayloadBytes: maxPayloadBytes
                )
                guard self.authPolicySnapshot.isAuthorized(authedSenderPeerID) else { return }
                let savedPath = unpacked.topLevelItems.count == 1 ? unpacked.topLevelItems[0].path : unpacked.publishedDirectory.path
                let publishedFolderName = unpacked.publishedDirectory.lastPathComponent
                self.linkManager.sendFileDropAck(
                    FileDropAckPayload(transferID: drop.offer.transferID, succeeded: true, savedPath: savedPath),
                    targetPeerID: authedSenderPeerID
                )
                let names = drop.offer.topLevelNames.joined(separator: ", ")
                Task { @MainActor [weak self] in
                    self?.showToast("已签收直传文件：\(names) → 下载/MacLinkAll/\(publishedFolderName)")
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
        let activeSummaryPeerID = manager.activeConnectionSummary?.peerID
        let transition: PeerSessionCallbackTracker.StateTransition
        switch state {
        case .connected(let peerID, _, _, _, _):
            if activeSummaryPeerID == peerID {
                if authPolicySnapshot.isAuthorized(peerID) {
                    transition = callbackSeq.recordConnectedAuthorized(peerID: peerID)
                    if transition.sessionChanged {
                        controlBridge.updateActivePeerID(peerID, epoch: transition.sessionEpoch)
                    }
                } else {
                    transition = callbackSeq.recordDisconnectedOrUnauthorized()
                    controlBridge.updatePeerConnection(activePeerID: nil, capability: nil, epoch: transition.sessionEpoch)
                }
            } else if activeSummaryPeerID == nil {
                transition = callbackSeq.recordDisconnectedOrUnauthorized()
                controlBridge.updatePeerConnection(activePeerID: nil, capability: nil, epoch: transition.sessionEpoch)
            } else {
                return
            }
        default:
            guard activeSummaryPeerID == nil else { return }
            transition = callbackSeq.recordDisconnectedOrUnauthorized()
            controlBridge.updatePeerConnection(activePeerID: nil, capability: nil, epoch: transition.sessionEpoch)
        }
        Task { @MainActor [weak self] in
            guard let self, self.callbackSeq.isLatestStateSeq(transition.stateSeq) else { return }
            if case .connected(let peerID, let peerName, _, _, _) = state {
                // N08 fix: Ignore stale queued `.connected` notifications for revoked, migration-locked, or superseded peers!
                guard !self.settings.settingsCorruptionLocked,
                      !self.settings.link.legacyIdentityMigrationRequired,
                      !self.settings.hasLegacyRevokedPeers,
                      !self.settings.link.revokedPeerIDs.contains(peerID),
                      self.linkManager.activeConnectionSummary?.peerID == peerID,
                      (!self.settings.link.requireTrustedPeersOnly || self.settings.link.trustedPeerIDs.contains(peerID)) else {
                    if let invalidatedEpoch = self.callbackSeq.invalidateSessionIfMatching(epoch: transition.sessionEpoch) {
                        self.remotePeerStatus = nil
                        self.controlBridge.updatePeerConnection(activePeerID: nil, capability: nil, epoch: invalidatedEpoch)
                    }
                    return
                }
                self.remotePeerStatus = self.callbackSeq.authoritativePeerStatus(
                    forSessionEpoch: transition.sessionEpoch,
                    peerID: peerID
                )
                self.connectionState = state
                self.onIconStateChanged?(state)
                if self.settings.trustedPeers[peerID] != peerName || !self.settings.link.trustedPeerIDs.contains(peerID) {
                    self.settings.trustedPeers[peerID] = peerName
                    self.settings.link.trustedPeerIDs.insert(peerID)
                    self.authPolicySnapshot.update(from: self.settings)
                    _ = self.settings.saveNonSecretSettings()
                    // F14 fix: sync hot policy to LinkManager immediately (zero connection teardown!)
                    self.linkManager.updateConfig(self.settings.link)
                }
                self.broadcastLocalStatus()
                return
            }
            guard self.linkManager.activeConnectionSummary == nil else { return }
            self.remotePeerStatus = nil
            self.connectionState = state
            self.onIconStateChanged?(state)
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didUpdateDiscoveredPeers peers: [DiscoveredPeerInfo]) {
        Task { @MainActor [weak self] in
            self?.discoveredPeers = peers
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer) {
        let memLease = transfer.memoryLease
        let fileLease = transfer.readyFileLease
        let authedPeerID = transfer.authenticatedPeerID
        Task { @MainActor [weak self] in
            guard let self else {
                memLease?.release()
                fileLease?.release()
                return
            }
            // J01 defense-in-depth: Reject queued inbound clipboard deliveries if sender was revoked or migration-locked!
            guard !self.settings.settingsCorruptionLocked,
                  !self.settings.link.legacyIdentityMigrationRequired,
                  !self.settings.hasLegacyRevokedPeers,
                  !self.settings.link.revokedPeerIDs.contains(authedPeerID),
                  (!self.settings.link.requireTrustedPeersOnly || self.settings.link.trustedPeerIDs.contains(authedPeerID)) else {
                if case .file(let url, _, true) = transfer.payload {
                    try? FileManager.default.removeItem(at: url)
                }
                memLease?.release()
                fileLease?.release()
                return
            }
            // F06 + F12 + N06 + J01 fix: hold memory/ready-file leases until FINAL commit/unpack finishes,
            // pass captured concealed epoch, AND propagate authenticatedPeerID for late-commit authorization checks!
            self.clipboardEngine.applyRemoteTransfer(
                offer: transfer.offer,
                hlc: transfer.hlc,
                payload: transfer.payload,
                capturedConcealedEpoch: transfer.capturedConcealedEpoch,
                authenticatedPeerID: authedPeerID,
                onPayloadConsumed: {
                    memLease?.release()
                    fileLease?.release()
                }
            )
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop) {
        Task { @MainActor [weak self] in
            guard let self else {
                try? FileManager.default.removeItem(at: drop.archiveURL)
                drop.readyFileLease?.release()
                return
            }
            // J01 defense-in-depth: Reject queued inbound file drops if sender was revoked or migration-locked!
            guard !self.settings.settingsCorruptionLocked,
                  !self.settings.link.legacyIdentityMigrationRequired,
                  !self.settings.hasLegacyRevokedPeers,
                  !self.settings.link.revokedPeerIDs.contains(drop.authenticatedPeerID),
                  (!self.settings.link.requireTrustedPeersOnly || self.settings.link.trustedPeerIDs.contains(drop.authenticatedPeerID)) else {
                try? FileManager.default.removeItem(at: drop.archiveURL)
                drop.readyFileLease?.release()
                return
            }
            self.handleIncomingFileDrop(drop)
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

    nonisolated func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload, fromPeerID peerID: String) {
        guard authPolicySnapshot.isAuthorized(peerID),
              manager.activeConnectionSummary?.peerID == peerID else {
            return
        }
        let token = callbackSeq.recordPeerStatus(peerID: peerID, status: status)
        controlBridge.updatePeerConnection(activePeerID: peerID, capability: status.bridgeCapability, epoch: token.sessionEpoch)
        Task { @MainActor [weak self] in
            guard let self,
                  self.callbackSeq.isLatestStatus(seq: token.statusSeq, sessionEpoch: token.sessionEpoch),
                  self.isConnected,
                  let activeID = self.linkManager.activeConnectionSummary?.peerID,
                  activeID == peerID,
                  self.authPolicySnapshot.isAuthorized(peerID),
                  !self.settings.settingsCorruptionLocked,
                  !self.settings.link.legacyIdentityMigrationRequired,
                  !self.settings.hasLegacyRevokedPeers,
                  !self.settings.link.revokedPeerIDs.contains(peerID),
                  (!self.settings.link.requireTrustedPeersOnly || self.settings.link.trustedPeerIDs.contains(peerID)) else {
                return
            }
            self.remotePeerStatus = status
        }
    }

    nonisolated func linkManager(_ manager: LinkManager, didReceiveControlBridgePayload payload: Data, fromPeerID peerID: String) {
        guard authPolicySnapshot.isAuthorized(peerID),
              let msg = try? ControlBridgeCodec.decode(payload) else {
            return
        }
        controlBridge.handleIncomingMessage(msg, fromPeerID: peerID)
    }
}
