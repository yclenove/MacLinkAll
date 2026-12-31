// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation
import MacLinkClipboard
import MacLinkNetwork
import MacLinkProtocol

struct AppSettings: Codable, Equatable {
    var localPeerID: String
    var link: LinkConfig
    var clipboard: ClipboardSettings
    var bleKeepaliveEnabled: Bool
    var bleIntervalSeconds: Double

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

    private static let storageKey = "dev.maclinkall.settings.v1"

    static func load() -> AppSettings {
        if let data = UserDefaults.standard.data(forKey: storageKey),
           let decoded = try? JSONDecoder().decode(AppSettings.self, from: data) {
            return decoded
        }
        let fresh = defaultSettings()
        fresh.save()
        return fresh
    }

    func save() {
        if let data = try? JSONEncoder().encode(self) {
            UserDefaults.standard.set(data, forKey: Self.storageKey)
        }
    }
}
