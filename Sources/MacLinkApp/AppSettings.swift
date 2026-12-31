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

    static let currentSchemaVersion = 2
    private static let storageKey = "dev.maclinkall.settings.v1"

    enum CodingKeys: String, CodingKey {
        case schemaVersion, localPeerID, link, clipboard, bleKeepaliveEnabled, bleIntervalSeconds
    }

    init(
        schemaVersion: Int = AppSettings.currentSchemaVersion,
        localPeerID: String,
        link: LinkConfig,
        clipboard: ClipboardSettings,
        bleKeepaliveEnabled: Bool,
        bleIntervalSeconds: Double
    ) {
        self.schemaVersion = schemaVersion
        self.localPeerID = localPeerID
        self.link = link
        self.clipboard = clipboard
        self.bleKeepaliveEnabled = bleKeepaliveEnabled
        self.bleIntervalSeconds = bleIntervalSeconds
    }

    /// Resilient decoder preserves `localPeerID` & user preferences across schema upgrades.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.schemaVersion = (try? c.decode(Int.self, forKey: .schemaVersion)) ?? 1
        self.localPeerID = (try? c.decode(String.self, forKey: .localPeerID)) ?? UUID().uuidString
        self.link = (try? c.decode(LinkConfig.self, forKey: .link)) ?? LinkConfig()
        self.clipboard = (try? c.decode(ClipboardSettings.self, forKey: .clipboard)) ?? ClipboardSettings()
        self.bleKeepaliveEnabled = (try? c.decode(Bool.self, forKey: .bleKeepaliveEnabled)) ?? true
        self.bleIntervalSeconds = (try? c.decode(Double.self, forKey: .bleIntervalSeconds)) ?? 8.0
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

    static func load() -> AppSettings {
        var loaded: AppSettings
        if let data = UserDefaults.standard.data(forKey: storageKey),
           let decoded = try? JSONDecoder().decode(AppSettings.self, from: data) {
            loaded = decoded
        } else {
            loaded = defaultSettings()
        }

        // Migrate legacy UserDefaults pairingCode into Keychain and scrub from UserDefaults!
        if let keychainCode = KeychainHelper.loadPairingCode(), !keychainCode.isEmpty {
            loaded.link.pairingCode = keychainCode
        } else if !loaded.link.pairingCode.isEmpty {
            _ = KeychainHelper.savePairingCode(loaded.link.pairingCode)
        } else {
            let fresh = generatePairingCode()
            loaded.link.pairingCode = fresh
            _ = KeychainHelper.savePairingCode(fresh)
        }
        loaded.schemaVersion = currentSchemaVersion
        loaded.save()
        return loaded
    }

    func save() {
        // Persist pairing code strictly in Keychain, never plaintext in UserDefaults JSON
        if !link.pairingCode.isEmpty {
            _ = KeychainHelper.savePairingCode(link.pairingCode)
        }
        var sanitized = self
        sanitized.link.pairingCode = ""
        sanitized.schemaVersion = Self.currentSchemaVersion
        if let data = try? JSONEncoder().encode(sanitized) {
            UserDefaults.standard.set(data, forKey: Self.storageKey)
        }
    }
}
