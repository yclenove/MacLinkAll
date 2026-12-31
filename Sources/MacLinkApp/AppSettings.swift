// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation
import MacLinkClipboard
import MacLinkNetwork
import MacLinkProtocol

struct BridgeSettings: Codable, Equatable {
    var enabled: Bool = false
    var remoteScreenEdge: ScreenEdge = .right
    var edgeResistancePx: Double = 12
    var enableMultitouchPassThrough: Bool = true
    var mouseSensitivity: Double = 1.0

    enum CodingKeys: String, CodingKey {
        case enabled, remoteScreenEdge, edgeResistancePx, enableMultitouchPassThrough, mouseSensitivity
    }

    init(
        enabled: Bool = false,
        remoteScreenEdge: ScreenEdge = .right,
        edgeResistancePx: Double = 12,
        enableMultitouchPassThrough: Bool = true,
        mouseSensitivity: Double = 1.0
    ) {
        self.enabled = enabled
        self.remoteScreenEdge = remoteScreenEdge
        self.edgeResistancePx = Self.clampedEdgeResistance(edgeResistancePx)
        self.enableMultitouchPassThrough = enableMultitouchPassThrough
        self.mouseSensitivity = Self.clampedSensitivity(mouseSensitivity)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = (try? c.decode(Bool.self, forKey: .enabled)) ?? false
        self.remoteScreenEdge = (try? c.decode(ScreenEdge.self, forKey: .remoteScreenEdge)) ?? .right
        self.edgeResistancePx = Self.clampedEdgeResistance((try? c.decode(Double.self, forKey: .edgeResistancePx)) ?? 12)
        self.enableMultitouchPassThrough = (try? c.decode(Bool.self, forKey: .enableMultitouchPassThrough)) ?? true
        self.mouseSensitivity = Self.clampedSensitivity((try? c.decode(Double.self, forKey: .mouseSensitivity)) ?? 1.0)
    }

    static func clampedEdgeResistance(_ raw: Double) -> Double {
        raw.isFinite ? min(max(raw, 4.0), 48.0) : 12.0
    }

    static func clampedSensitivity(_ raw: Double) -> Double {
        raw.isFinite ? min(max(raw, 0.5), 2.0) : 1.0
    }
}

struct AppSettings: Codable, Equatable {
    var schemaVersion: Int
    var localPeerID: String
    var link: LinkConfig
    var clipboard: ClipboardSettings
    var bleKeepaliveEnabled: Bool
    var bleIntervalSeconds: Double
    var bridge: BridgeSettings = BridgeSettings()
    /// Persistent map of previously paired peerID -> deviceName
    var trustedPeers: [String: String]
    /// N01: Optional persisted reason when upgrading from legacy non-`pk-` revocations or strict allowlist
    var legacyMigrationReason: LegacyMigrationReason?
    /// N01 v0.1.11: Runtime-only flag set when existing UserDefaults settings data was present but failed strict decoding;
    /// preserves the raw payload untouched and keeps networking locked until explicit user rotation/reset!
    var settingsCorruptionLocked: Bool = false

    var hasLegacyRevokedPeers: Bool {
        link.revokedPeerIDs.contains { !PairingCrypto.isCryptographicPeerID($0) }
    }

    static let currentSchemaVersion = 9
    private static let storageKey = "dev.maclinkall.settings.v1"

    enum CodingKeys: String, CodingKey {
        case schemaVersion, localPeerID, link, clipboard, bleKeepaliveEnabled, bleIntervalSeconds, bridge, trustedPeers, legacyMigrationReason
    }

    init(
        schemaVersion: Int = AppSettings.currentSchemaVersion,
        localPeerID: String,
        link: LinkConfig,
        clipboard: ClipboardSettings,
        bleKeepaliveEnabled: Bool,
        bleIntervalSeconds: Double,
        bridge: BridgeSettings = BridgeSettings(),
        trustedPeers: [String: String] = [:],
        legacyMigrationReason: LegacyMigrationReason? = nil,
        settingsCorruptionLocked: Bool = false
    ) {
        self.schemaVersion = schemaVersion
        self.localPeerID = localPeerID
        self.link = link
        self.clipboard = clipboard
        self.bleKeepaliveEnabled = bleKeepaliveEnabled
        self.bleIntervalSeconds = bleIntervalSeconds
        self.bridge = bridge
        self.trustedPeers = trustedPeers
        self.legacyMigrationReason = legacyMigrationReason
        self.settingsCorruptionLocked = settingsCorruptionLocked
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let ver = (try? c.decode(Int.self, forKey: .schemaVersion)) ?? 1
        self.schemaVersion = ver
        self.localPeerID = (try? c.decode(String.self, forKey: .localPeerID)) ?? UUID().uuidString
        // N01 v0.1.11: Strictly decode authorization-critical containers whenever present — NEVER swallow corruption into empty sets!
        self.link = try c.decode(LinkConfig.self, forKey: .link)
        var clip = (try? c.decode(ClipboardSettings.self, forKey: .clipboard)) ?? ClipboardSettings()
        // S1-02 fix: migrate legacy 1024 MiB default up to 2048 MiB from v0.1 & v0.1.1 (schema < 3)
        if ver < 3 && clip.maxArchiveMB == 1024 {
            clip.maxArchiveMB = 2048
        }
        self.clipboard = clip
        self.bleKeepaliveEnabled = (try? c.decode(Bool.self, forKey: .bleKeepaliveEnabled)) ?? true
        self.bleIntervalSeconds = (try? c.decode(Double.self, forKey: .bleIntervalSeconds)) ?? 8.0
        self.bridge = c.contains(.bridge) ? ((try? c.decode(BridgeSettings.self, forKey: .bridge)) ?? BridgeSettings()) : BridgeSettings()
        self.trustedPeers = c.contains(.trustedPeers) ? try c.decode([String: String].self, forKey: .trustedPeers) : [:]
        self.legacyMigrationReason = c.contains(.legacyMigrationReason)
            ? try c.decodeIfPresent(LegacyMigrationReason.self, forKey: .legacyMigrationReason)
            : nil
        self.settingsCorruptionLocked = false
        // S1-12 + N08: keep link.trustedPeerIDs synchronized and free of revoked peers
        let combinedTrusted = Set(self.trustedPeers.keys).union(self.link.trustedPeerIDs)
        self.link.trustedPeerIDs = combinedTrusted.subtracting(self.link.revokedPeerIDs)
        for revoked in self.link.revokedPeerIDs {
            self.trustedPeers.removeValue(forKey: revoked)
        }
    }

    static func defaultSettings() -> AppSettings {
        let code = Self.generatePairingCode()
        return AppSettings(
            localPeerID: UUID().uuidString,
            link: LinkConfig(
                listenPort: MacLinkConstants.defaultPort,
                pairingCode: code,
                pinnedInterfaceName: nil,
                manualPeerHost: "",
                manualPeerPort: MacLinkConstants.defaultPort,
                requireCryptographicPeerIdentity: true
            ),
            clipboard: ClipboardSettings(),
            bleKeepaliveEnabled: true,
            bleIntervalSeconds: 8.0
        )
    }

    static func generatePairingCode() -> String {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        var rng = SystemRandomNumberGenerator()
        let chars = (0..<8).map { _ in alphabet[Int.random(in: 0..<alphabet.count, using: &rng)] }
        return String(chars.prefix(4)) + "-" + String(chars.suffix(4))
    }

    static func load() -> (
        settings: AppSettings,
        keychainWarning: String?,
        pairingCodeReloadNeeded: Bool
    ) {
        var loaded: AppSettings
        if let rawStoredValue = UserDefaults.standard.object(forKey: storageKey) {
            do {
                guard let data = rawStoredValue as? Data else {
                    throw DecodingError.typeMismatch(
                        Data.self,
                        DecodingError.Context(codingPath: [], debugDescription: "Stored settings value is not Data")
                    )
                }
                loaded = try JSONDecoder().decode(AppSettings.self, from: data)
            } catch {
                // N01 v0.1.11/v0.1.12 fix: Existing configuration exists (even non-Data plist value!) but failed strict decoding!
                // NEVER fall back to open defaults with the old Keychain pairing code and NEVER overwrite raw value!
                var locked = defaultSettings()
                locked.link.pairingCode = ""
                locked.link.requireTrustedPeersOnly = true
                locked.link.requireCryptographicPeerIdentity = true
                locked.link.legacyIdentityMigrationRequired = true
                locked.legacyMigrationReason = .legacyRevokedPeers
                locked.settingsCorruptionLocked = true
                return (
                    locked,
                    "检测到原有设备授权配置损坏或格式异常，已保留原记录并锁定网络（请在下方「轮换新配对码」或「忽略并重置」后恢复）",
                    true
                )
            }
        } else {
            loaded = defaultSettings()
        }

        var warning: String? = nil
        var reloadNeeded = false

        // S1-16 + F15 + N01 fix: NEVER persist plaintext pairingCode to UserDefaults, NEVER overwrite Keychain on read error,
        // and NEVER derive or trust any pre-migration pairing baseline across Keychain/UserDefaults. Legacy revocations stay locked
        // until resolved explicitly via dedicated migration / random rotation actions!
        switch KeychainHelper.loadPairingCode() {
        case .found(let rawCode) where !PairingCrypto.normalizedPairingCode(rawCode).isEmpty:
            loaded.link.pairingCode = PairingCrypto.normalizedPairingCode(rawCode)
        case .notFound, .empty, .found:
            if PairingCrypto.normalizedPairingCode(loaded.link.pairingCode).isEmpty {
                loaded.link.pairingCode = generatePairingCode()
            } else {
                loaded.link.pairingCode = PairingCrypto.normalizedPairingCode(loaded.link.pairingCode)
            }
            let status = KeychainHelper.savePairingCode(loaded.link.pairingCode)
            if status != errSecSuccess {
                warning = "钥匙串写入受限（OSStatus \(status)），本次仅内存生效，未写入明文配置"
                reloadNeeded = true
            }
        case .failed(let status):
            loaded.link.pairingCode = ""
            reloadNeeded = true
            warning = "钥匙串读取失败（OSStatus \(status)），请解锁本机钥匙串后点击「重试读取」或重新输入配对码"
        }

        // F10 + F08: Enforce cryptographic peer identity unconditionally in protocol v3
        loaded.link.requireCryptographicPeerIdentity = true

        // N01 fix: Evaluate legacy non-`pk-` authorization migration directly from actual peer sets.
        // Normal default users (no legacy revoked IDs & requireTrustedPeersOnly == false) upgrade silently with ZERO friction!
        let allTrustedIDs = Set(loaded.trustedPeers.keys).union(loaded.link.trustedPeerIDs)
        switch LegacyIdentityMigration.evaluate(
            trustedPeerIDs: allTrustedIDs,
            revokedPeerIDs: loaded.link.revokedPeerIDs,
            requireTrustedPeersOnly: loaded.link.requireTrustedPeersOnly
        ) {
        case .locked(let reason):
            loaded.link.legacyIdentityMigrationRequired = true
            loaded.legacyMigrationReason = reason
        case .unlocked(let validTrustedIDs):
            loaded.link.legacyIdentityMigrationRequired = false
            loaded.legacyMigrationReason = nil
            // Silently prune obsolete non-cryptographic entries for zero-friction normal upgrades
            loaded.trustedPeers = loaded.trustedPeers.filter { validTrustedIDs.contains($0.key) }
            loaded.link.trustedPeerIDs = validTrustedIDs.subtracting(loaded.link.revokedPeerIDs)
        }

        loaded.schemaVersion = currentSchemaVersion
        // Keychain already saved above if needed; only persist scrubbed non-secret settings to UserDefaults
        if !loaded.saveNonSecretSettings() {
            let persistMsg = "配置持久化失败（UserDefaults 写入未确认），请检查磁盘空间与权限"
            warning = warning.map { "\($0)；\(persistMsg)" } ?? persistMsg
        }
        return (loaded, warning, reloadNeeded)
    }

    /// N01 v0.1.11 fix: Saves scrubbed non-secret settings to UserDefaults atomically with rollback if `synchronize()` fails!
    /// Never removes existing UserDefaults payload if JSON encoding fails, and refuses to overwrite corrupted raw data
    /// unless `allowOverwriteCorrupted` is explicitly set by a dedicated user reset/rotation recovery action.
    @discardableResult
    func saveNonSecretSettings(allowOverwriteCorrupted: Bool = false) -> Bool {
        if settingsCorruptionLocked && !allowOverwriteCorrupted {
            return false
        }
        var copy = self
        copy.settingsCorruptionLocked = false
        // S1-16 + N08 fix: unconditionally scrub pairingCode AND keep trusted/revoked sets disjoint!
        copy.link.pairingCode = ""
        for revoked in copy.link.revokedPeerIDs {
            copy.trustedPeers.removeValue(forKey: revoked)
        }
        copy.link.trustedPeerIDs = Set(copy.trustedPeers.keys).subtracting(copy.link.revokedPeerIDs)
        copy.schemaVersion = Self.currentSchemaVersion
        guard let data = try? JSONEncoder().encode(copy) else {
            return false
        }
        let defaults = UserDefaults.standard
        let previousValue = defaults.object(forKey: Self.storageKey)
        defaults.set(data, forKey: Self.storageKey)
        if defaults.synchronize() {
            return true
        }
        // Roll back in-memory/pending defaults state so unconfirmed unlocked candidates cannot become visible later!
        if let previousValue {
            defaults.set(previousValue, forKey: Self.storageKey)
        } else {
            defaults.removeObject(forKey: Self.storageKey)
        }
        _ = defaults.synchronize()
        return false
    }

    /// Convenience wrapper saving pairingCode to Keychain (if requested) and non-secret settings to UserDefaults.
    @discardableResult
    func save(persistPairingCodeToKeychain: Bool = true) -> OSStatus {
        var keychainStatus: OSStatus = errSecSuccess
        if persistPairingCodeToKeychain && !link.pairingCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            keychainStatus = KeychainHelper.savePairingCode(link.pairingCode)
        }
        _ = saveNonSecretSettings()
        return keychainStatus
    }
}
