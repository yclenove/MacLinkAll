// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation
import MacLinkClipboard
import MacLinkNetwork
import MacLinkProtocol

struct AppSettings: Codable, Equatable {
    var schemaVersion: Int
    var localPeerID: String
    var link: LinkConfig
    var clipboard: ClipboardSettings
    var bleKeepaliveEnabled: Bool
    var bleIntervalSeconds: Double
    /// Persistent map of previously paired peerID -> deviceName
    var trustedPeers: [String: String]

    static let currentSchemaVersion = 3
    private static let storageKey = "dev.maclinkall.settings.v1"

    enum CodingKeys: String, CodingKey {
        case schemaVersion, localPeerID, link, clipboard, bleKeepaliveEnabled, bleIntervalSeconds, trustedPeers
    }

    init(
        schemaVersion: Int = AppSettings.currentSchemaVersion,
        localPeerID: String,
        link: LinkConfig,
        clipboard: ClipboardSettings,
        bleKeepaliveEnabled: Bool,
        bleIntervalSeconds: Double,
        trustedPeers: [String: String] = [:]
    ) {
        self.schemaVersion = schemaVersion
        self.localPeerID = localPeerID
        self.link = link
        self.clipboard = clipboard
        self.bleKeepaliveEnabled = bleKeepaliveEnabled
        self.bleIntervalSeconds = bleIntervalSeconds
        self.trustedPeers = trustedPeers
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let ver = (try? c.decode(Int.self, forKey: .schemaVersion)) ?? 1
        self.schemaVersion = ver
        self.localPeerID = (try? c.decode(String.self, forKey: .localPeerID)) ?? UUID().uuidString
        self.link = (try? c.decode(LinkConfig.self, forKey: .link)) ?? LinkConfig()
        var clip = (try? c.decode(ClipboardSettings.self, forKey: .clipboard)) ?? ClipboardSettings()
        // S1-02 fix: migrate legacy 1024 MiB default up to 2048 MiB when upgrading from v0.1
        if ver < 2 && clip.maxArchiveMB == 1024 {
            clip.maxArchiveMB = 2048
        }
        self.clipboard = clip
        self.bleKeepaliveEnabled = (try? c.decode(Bool.self, forKey: .bleKeepaliveEnabled)) ?? true
        self.bleIntervalSeconds = (try? c.decode(Double.self, forKey: .bleIntervalSeconds)) ?? 8.0
        self.trustedPeers = (try? c.decode([String: String].self, forKey: .trustedPeers)) ?? [:]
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
                manualPeerPort: MacLinkConstants.defaultPort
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

    static func load() -> (settings: AppSettings, keychainWarning: String?) {
        var loaded: AppSettings
        if let data = UserDefaults.standard.data(forKey: storageKey),
           let decoded = try? JSONDecoder().decode(AppSettings.self, from: data) {
            loaded = decoded
        } else {
            loaded = defaultSettings()
        }

        var warning: String? = nil
        // S1-16 fix: distinguish Keychain notFound vs real Keychain failure; never scrub legacy code if save fails!
        switch KeychainHelper.loadPairingCode() {
        case .found(let code) where !code.isEmpty:
            loaded.link.pairingCode = code
        case .notFound, .found:
            if loaded.link.pairingCode.isEmpty {
                loaded.link.pairingCode = generatePairingCode()
            }
            let status = KeychainHelper.savePairingCode(loaded.link.pairingCode)
            if status != errSecSuccess {
                warning = "钥匙串写入受限（OSStatus \(status)），本次会话暂用内存配对码"
            }
        case .failed(let status):
            warning = "钥匙串读取失败（OSStatus \(status)），请检查本机钥匙串解锁状态"
            if loaded.link.pairingCode.isEmpty {
                loaded.link.pairingCode = generatePairingCode()
            }
        }

        loaded.schemaVersion = currentSchemaVersion
        _ = loaded.save()
        return (loaded, warning)
    }

    /// Saves non-secret settings to UserDefaults and pairing code to Keychain.
    /// Returns `errSecSuccess` when Keychain persistence succeeded; preserves legacy fallback if Keychain fails.
    @discardableResult
    func save() -> OSStatus {
        var keychainStatus: OSStatus = errSecSuccess
        if !link.pairingCode.isEmpty {
            keychainStatus = KeychainHelper.savePairingCode(link.pairingCode)
        }
        var copy = self
        if keychainStatus == errSecSuccess {
            copy.link.pairingCode = ""
        }
        copy.schemaVersion = Self.currentSchemaVersion
        if let data = try? JSONEncoder().encode(copy) {
            UserDefaults.standard.set(data, forKey: Self.storageKey)
        }
        return keychainStatus
    }
}
