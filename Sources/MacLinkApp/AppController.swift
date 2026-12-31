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
    @Published var selectedTab: Int = 0
    @Published var activeFileDropCount: Int = 0

    @Published private(set) var localIdentity: PeerIdentity
    let appVersionLabel: String

    private var deviceSigningKey: Curve25519.Signing.PrivateKey?
    /// N01 fix: Normalized pre-migration pairing code baseline read from Keychain (nil whenever unknown or lost!).
    private var verifiedPreMigrationPairingBaseline: String?
    private let concealedPolicy: ConcealedPolicyState
    private let linkManager: LinkManager
    private let bleService = BLEKeepaliveService()
    private let clipboardEngine: ClipboardEngine
    private let hotkeyManager = GlobalHotkeyManager()
    private var lifecycleCoordinator: SystemLifecycleCoordinator?
    private let fileWorkQueue = DispatchQueue(label: "com.maclinkall.filedrop", qos: .userInitiated)
    private var activeDropIDs: Set<UUID> = []
    private var pendingDropTimers: [UUID: Task<Void, Never>] = [:]
    private var persistentAlertsByCategory: [PersistentAlertCategory: String] = [:]
    private var toastClearTask: Task<Void, Never>?

    private static let alertPriorityOrder: [PersistentAlertCategory] = [.keychain, .transfer, .continuity, .general]

    var onIconStateChanged: ((ConnectionState) -> Void)?
    var onAlertStateChanged: ((Bool) -> Void)?

    var isConnected: Bool {
        if case .connected = connectionState { return true }
        return false
    }

    init() {
        var (loaded, kcWarn, verifiedBaseline, reloadNeeded) = AppSettings.load()
        self.verifiedPreMigrationPairingBaseline = verifiedBaseline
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
                _ = loaded.save(persistPairingCodeToKeychain: false)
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

        let shortVer = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "0.1.9"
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
        // S0-03 + F14 + N01: apply clipboard & policy immediately; re-evaluate migration status when strict allowlist toggles
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys).subtracting(settings.link.revokedPeerIDs)
        reEvaluateLegacyMigrationLockIfNeeded()
        clipboardEngine.settings = settings.clipboard
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        applyBLEConfig()
        applyHotkeyConfig()
        broadcastLocalStatus()
        _ = settings.save(persistPairingCodeToKeychain: false)
    }

    /// F03 + N03 + N01 + F19 fix: Strictly persist pairingCode to Keychain FIRST; on failure, keep old runtime & persisted config untouched!
    /// Never clears `revokedPeerIDs` unless a verified pre-migration baseline proves genuine credential rotation,
    /// AND latches `legacyRevokedBaselineLost = true` to UserDefaults BEFORE overwriting Keychain whenever legacy revocations exist (crash-safe)!
    func applyDraftPairingCode() {
        let trimmed = PairingCrypto.normalizedPairingCode(draftPairingCode)
        guard !trimmed.isEmpty else {
            showToast("配对码不能为空")
            return
        }
        let hasLegacyRevoked = settings.link.revokedPeerIDs.contains { !PairingCrypto.isCryptographicPeerID($0) }
        // N01 fix: Only compare normalized UTF-8 bytes against a VERIFIED pre-migration baseline!
        let didVerifyGenuineRotation: Bool
        if let baseline = verifiedPreMigrationPairingBaseline, !settings.legacyRevokedBaselineLost {
            didVerifyGenuineRotation = !trimmed.utf8.elementsEqual(baseline.utf8)
        } else {
            didVerifyGenuineRotation = false
        }

        // N01 crash-safety fix: If legacy revocations exist and this Keychain write could change Keychain away from the
        // pre-migration credential (either baseline is unknown OR user is rotating to a new code), durably latch
        // `legacyRevokedBaselineLost = true` BEFORE calling `KeychainHelper.savePairingCode` so a crash between Keychain
        // and UserDefaults writes can NEVER promote the newly written code into a trusted pre-migration baseline on restart!
        let willOverwriteWhileLegacyRevoked = hasLegacyRevoked && (verifiedPreMigrationPairingBaseline == nil || didVerifyGenuineRotation)
        if willOverwriteWhileLegacyRevoked && !settings.legacyRevokedBaselineLost {
            settings.legacyRevokedBaselineLost = true
            _ = settings.save(persistPairingCodeToKeychain: false)
            UserDefaults.standard.synchronize()
        }

        let status = KeychainHelper.savePairingCode(trimmed)
        guard status == errSecSuccess else {
            setPersistentAlert("钥匙串保存失败（OSStatus \(status)），原配对码与当前连接配置保持未变，请修复钥匙串访问权限后重试", category: .keychain)
            return
        }
        if hasLegacyRevoked && !didVerifyGenuineRotation && verifiedPreMigrationPairingBaseline == nil {
            settings.legacyRevokedBaselineLost = true
        }
        pairingCodeReloadNeeded = false
        settings.link.pairingCode = trimmed
        draftPairingCode = trimmed
        // N01: Rotating to a genuinely NEW pairing code (proven against verified baseline) resolves legacy revoked-peer lock safely!
        if didVerifyGenuineRotation && settings.link.legacyIdentityMigrationRequired && settings.legacyMigrationReason == .legacyRevokedPeers {
            settings.link.revokedPeerIDs = settings.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
            settings.legacyRevokedBaselineLost = false
            verifiedPreMigrationPairingBaseline = trimmed
            settings.link.legacyIdentityMigrationRequired = false
            settings.legacyMigrationReason = nil
            reEvaluateLegacyMigrationLockIfNeeded()
        } else if !hasLegacyRevoked {
            settings.legacyRevokedBaselineLost = false
            verifiedPreMigrationPairingBaseline = trimmed
        }
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys).subtracting(settings.link.revokedPeerIDs)
        _ = settings.save(persistPairingCodeToKeychain: false)
        clipboardEngine.settings = settings.clipboard
        linkManager.setConcealedSyncEnabled(settings.clipboard.syncConcealedPasswords)
        linkManager.updateConfig(settings.link)
        if !identityPersistenceLocked {
            dismissPersistentAlert(matching: .keychain)
        }
        if settings.link.legacyIdentityMigrationRequired {
            showToast("配对码已安全存入钥匙串；旧版迁移锁仍生效，请使用下方迁移按钮解除")
        } else if identityPersistenceLocked {
            showToast("配对码已安全存入钥匙串；请先解锁设备身份钥匙串恢复网络")
        } else {
            showToast("配对码已安全存入钥匙串并重连")
        }
    }

    /// F03 + N01 fix: NEVER clears `revokedPeerIDs` (except obsolete non-`pk-` entries upon cryptographically random rotation);
    /// only mutates active pairingCode after Keychain persistence succeeds!
    func generateNewPairingCode() {
        let code = AppSettings.generatePairingCode()
        if settings.link.revokedPeerIDs.contains(where: { !PairingCrypto.isCryptographicPeerID($0) }) && !settings.legacyRevokedBaselineLost {
            settings.legacyRevokedBaselineLost = true
            _ = settings.save(persistPairingCodeToKeychain: false)
            UserDefaults.standard.synchronize()
        }
        let status = KeychainHelper.savePairingCode(code)
        guard status == errSecSuccess else {
            setPersistentAlert("新配对码写入钥匙串失败（OSStatus \(status)），原配对码与吊销名单保持未变", category: .keychain)
            return
        }
        pairingCodeReloadNeeded = false
        draftPairingCode = code
        settings.link.pairingCode = code
        verifiedPreMigrationPairingBaseline = code
        if settings.link.legacyIdentityMigrationRequired && settings.legacyMigrationReason == .legacyRevokedPeers {
            settings.link.revokedPeerIDs = settings.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
            settings.legacyRevokedBaselineLost = false
            settings.link.legacyIdentityMigrationRequired = false
            settings.legacyMigrationReason = nil
            reEvaluateLegacyMigrationLockIfNeeded()
        } else if !settings.link.revokedPeerIDs.contains(where: { !PairingCrypto.isCryptographicPeerID($0) }) {
            settings.legacyRevokedBaselineLost = false
        }
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        copyPairingCodeToClipboard()
        if !identityPersistenceLocked {
            dismissPersistentAlert(matching: .keychain)
        }
    }

    /// N01: One-click resolution for legacy migration banner — rotates pairing code first (fail-closed if Keychain fails).
    func completeLegacyMigrationByRotatingCode() {
        let code = AppSettings.generatePairingCode()
        if settings.link.revokedPeerIDs.contains(where: { !PairingCrypto.isCryptographicPeerID($0) }) && !settings.legacyRevokedBaselineLost {
            settings.legacyRevokedBaselineLost = true
            _ = settings.save(persistPairingCodeToKeychain: false)
            UserDefaults.standard.synchronize()
        }
        let status = KeychainHelper.savePairingCode(code)
        guard status == errSecSuccess else {
            setPersistentAlert("新配对码写入钥匙串失败（OSStatus \(status)），迁移锁定保持开启", category: .keychain)
            return
        }
        pairingCodeReloadNeeded = false
        draftPairingCode = code
        settings.link.pairingCode = code
        verifiedPreMigrationPairingBaseline = code
        settings.legacyRevokedBaselineLost = false
        settings.link.revokedPeerIDs = settings.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
        settings.trustedPeers = settings.trustedPeers.filter { PairingCrypto.isCryptographicPeerID($0.key) }
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys).subtracting(settings.link.revokedPeerIDs)
        settings.link.legacyIdentityMigrationRequired = false
        settings.legacyMigrationReason = nil
        reEvaluateLegacyMigrationLockIfNeeded()
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        copyPairingCodeToClipboard()
        if !identityPersistenceLocked {
            dismissPersistentAlert(matching: .keychain)
        }
        showToast("已完成升级迁移并轮换新配对码")
    }

    /// R05: Explicit migration option for users who enabled strict allowlist in v0.1.4 and want seamless re-pairing.
    func completeStrictAllowlistMigrationBySwitchingToDefault() {
        settings.link.requireTrustedPeersOnly = false
        settings.trustedPeers = settings.trustedPeers.filter { PairingCrypto.isCryptographicPeerID($0.key) }
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys).subtracting(settings.link.revokedPeerIDs)
        settings.link.legacyIdentityMigrationRequired = false
        settings.legacyMigrationReason = nil
        reEvaluateLegacyMigrationLockIfNeeded()
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        showToast("已切换为默认配对模式并解除迁移锁定")
    }

    /// N01: Explicit user confirmation to dismiss legacy non-fingerprint migration lock without rotating pairing code.
    func acknowledgeAndClearLegacyMigration() {
        if settings.legacyMigrationReason == .legacyRevokedPeers {
            settings.link.revokedPeerIDs = settings.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
            settings.legacyRevokedBaselineLost = false
            if PairingCrypto.isValidPairingCode(settings.link.pairingCode) {
                verifiedPreMigrationPairingBaseline = PairingCrypto.normalizedPairingCode(settings.link.pairingCode)
            }
        }
        if settings.legacyMigrationReason == .legacyStrictAllowlist {
            settings.trustedPeers = settings.trustedPeers.filter { PairingCrypto.isCryptographicPeerID($0.key) }
            settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys).subtracting(settings.link.revokedPeerIDs)
        }
        settings.link.legacyIdentityMigrationRequired = false
        settings.legacyMigrationReason = nil
        reEvaluateLegacyMigrationLockIfNeeded()
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        if settings.link.requireTrustedPeersOnly && settings.trustedPeers.isEmpty {
            showToast("已清空旧白名单；因仍开启严格白名单，需关闭该开关完成新设备配对")
        } else {
            showToast("已解除旧版迁移锁定")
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
                if !settings.legacyRevokedBaselineLost {
                    verifiedPreMigrationPairingBaseline = normalized
                }
            case .notFound, .empty, .found:
                pairingCodeReloadNeeded = true
                if settings.link.revokedPeerIDs.contains(where: { !PairingCrypto.isCryptographicPeerID($0) }) {
                    settings.legacyRevokedBaselineLost = true
                    verifiedPreMigrationPairingBaseline = nil
                }
                setPersistentAlert("已读取设备身份密钥，但钥匙串中暂无有效配对码，请在下方输入或随机生成配对码", category: .keychain)
            case .failed(let status):
                pairingCodeReloadNeeded = true
                setPersistentAlert("已读取设备身份密钥，但配对码读取仍失败（OSStatus \(status)），请解锁钥匙串后再次重试或重新输入配对码", category: .keychain)
            }
        }

        reEvaluateLegacyMigrationLockIfNeeded()
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)

        let pairingReady = !pairingCodeReloadNeeded && PairingCrypto.isValidPairingCode(settings.link.pairingCode)
        if !identityPersistenceLocked && pairingReady {
            dismissPersistentAlert(matching: .keychain)
            if settings.link.legacyIdentityMigrationRequired {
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

    /// S1-12 + F10: revokes a single trusted peer permanently by its Ed25519 fingerprint, persists to UserDefaults, and disconnects
    func revokeTrustedPeer(peerID: String) {
        let name = settings.trustedPeers.removeValue(forKey: peerID) ?? peerID
        settings.link.trustedPeerIDs = Set(settings.trustedPeers.keys)
        settings.link.revokedPeerIDs.insert(peerID)
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)
        showToast("已按设备加密指纹撤销「\(name)」授权（若担心配对码泄露建议同时轮换配对码）")
    }

    /// S1-12 + F03 + N08 fix: atomically persists revocation list (including live `activeConnectionSummary` peer not yet delivered to MainActor!) & disconnects FIRST;
    /// rotates pairingCode ONLY if Keychain save succeeds!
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
        // Persist & enforce revocations immediately even if Keychain rotation below fails!
        _ = settings.save(persistPairingCodeToKeychain: false)
        linkManager.updateConfig(settings.link)

        let newCode = AppSettings.generatePairingCode()
        if settings.link.revokedPeerIDs.contains(where: { !PairingCrypto.isCryptographicPeerID($0) }) && !settings.legacyRevokedBaselineLost {
            settings.legacyRevokedBaselineLost = true
            _ = settings.save(persistPairingCodeToKeychain: false)
            UserDefaults.standard.synchronize()
        }
        let status = KeychainHelper.savePairingCode(newCode)
        if status == errSecSuccess {
            pairingCodeReloadNeeded = false
            verifiedPreMigrationPairingBaseline = newCode
            settings.legacyRevokedBaselineLost = false
            settings.link.pairingCode = newCode
            draftPairingCode = newCode
            // Rotating code resolves any legacy non-`pk-` migration lock cleanly while keeping cryptographic revocations
            settings.link.revokedPeerIDs = settings.link.revokedPeerIDs.filter { PairingCrypto.isCryptographicPeerID($0) }
            settings.link.legacyIdentityMigrationRequired = false
            settings.legacyMigrationReason = nil
            reEvaluateLegacyMigrationLockIfNeeded()
            _ = settings.save(persistPairingCodeToKeychain: false)
            linkManager.updateConfig(settings.link)
            if !identityPersistenceLocked {
                dismissPersistentAlert(matching: .keychain)
            }
            showToast("已撤销全部设备并安全轮换新配对码")
        } else {
            // Keep persisted & in-memory pairingCode consistent so restart never silently diverges!
            setPersistentAlert("已永久吊销所有旧设备授权阻止重连，但新配对码写入钥匙串失败（OSStatus \(status)），原配对码未变更", category: .keychain)
        }
    }

    func clearRevokedPeers() {
        // N01 fix: When legacy revoked migration lock is active, require the dedicated migration flow rather than generic clear!
        guard !(settings.link.legacyIdentityMigrationRequired && settings.legacyMigrationReason == .legacyRevokedPeers) else {
            showToast("请通过上方旧版吊销迁移按钮完成轮换或确认")
            return
        }
        settings.link.revokedPeerIDs.removeAll()
        settings.legacyRevokedBaselineLost = false
        if PairingCrypto.isValidPairingCode(settings.link.pairingCode) {
            verifiedPreMigrationPairingBaseline = PairingCrypto.normalizedPairingCode(settings.link.pairingCode)
        }
        reEvaluateLegacyMigrationLockIfNeeded()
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

    private func reEvaluateLegacyMigrationLockIfNeeded() {
        let allTrustedIDs = Set(settings.trustedPeers.keys).union(settings.link.trustedPeerIDs)
        switch LegacyIdentityMigration.evaluate(
            trustedPeerIDs: allTrustedIDs,
            revokedPeerIDs: settings.link.revokedPeerIDs,
            requireTrustedPeersOnly: settings.link.requireTrustedPeersOnly
        ) {
        case .locked(let reason):
            settings.link.legacyIdentityMigrationRequired = true
            settings.legacyMigrationReason = reason
        case .unlocked:
            if settings.legacyMigrationReason == .legacyStrictAllowlist && !settings.link.requireTrustedPeersOnly {
                settings.link.legacyIdentityMigrationRequired = false
                settings.legacyMigrationReason = nil
            } else if settings.link.legacyIdentityMigrationRequired == false {
                settings.legacyMigrationReason = nil
            } else {
                settings.link.legacyIdentityMigrationRequired = false
                settings.legacyMigrationReason = nil
            }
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
        let readyFileLease = drop.readyFileLease
        fileWorkQueue.async { [weak self] in
            defer {
                try? FileManager.default.removeItem(at: drop.archiveURL)
                readyFileLease?.release()
            }
            guard let self else { return }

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
        Task { @MainActor [weak self] in
            guard let self else { return }
            if case .connected(let peerID, let peerName, _, _, _) = state {
                // N08 fix: Ignore stale queued `.connected` notifications for revoked, migration-locked, or superseded peers!
                guard !self.settings.link.legacyIdentityMigrationRequired,
                      !self.settings.link.revokedPeerIDs.contains(peerID),
                      self.linkManager.activeConnectionSummary?.peerID == peerID,
                      (!self.settings.link.requireTrustedPeersOnly || self.settings.link.trustedPeerIDs.contains(peerID)) else {
                    return
                }
                self.connectionState = state
                self.onIconStateChanged?(state)
                if self.settings.trustedPeers[peerID] != peerName || !self.settings.link.trustedPeerIDs.contains(peerID) {
                    self.settings.trustedPeers[peerID] = peerName
                    self.settings.link.trustedPeerIDs.insert(peerID)
                    _ = self.settings.save(persistPairingCodeToKeychain: false)
                    // F14 fix: sync hot policy to LinkManager immediately (zero connection teardown!)
                    self.linkManager.updateConfig(self.settings.link)
                }
                self.broadcastLocalStatus()
                return
            }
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
        Task { @MainActor [weak self] in
            guard let self else {
                memLease?.release()
                fileLease?.release()
                return
            }
            // F06 + F12 + N06 fix: hold memory/ready-file leases until FINAL commit/unpack finishes AND pass captured concealed epoch!
            self.clipboardEngine.applyRemoteTransfer(
                offer: transfer.offer,
                hlc: transfer.hlc,
                payload: transfer.payload,
                capturedConcealedEpoch: transfer.capturedConcealedEpoch,
                onPayloadConsumed: {
                    memLease?.release()
                    fileLease?.release()
                }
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
