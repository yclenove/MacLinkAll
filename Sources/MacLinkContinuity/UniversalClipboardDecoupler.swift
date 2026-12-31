// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreWLAN
import Foundation

public struct ContinuityDiagnostics: Equatable, Sendable {
    public let universalClipboardDisabled: Bool
    public let plistOwnedByRoot: Bool
    public let wifiBandDescription: String
    public let wifiWarning: String?

    public init(
        universalClipboardDisabled: Bool,
        plistOwnedByRoot: Bool,
        wifiBandDescription: String,
        wifiWarning: String?
    ) {
        self.universalClipboardDisabled = universalClipboardDisabled
        self.plistOwnedByRoot = plistOwnedByRoot
        self.wifiBandDescription = wifiBandDescription
        self.wifiWarning = wifiWarning
    }
}

public enum UniversalClipboardDecoupler {
    private static let domain = "com.apple.coreservices.useractivityd"
    private static let key = "ClipboardSharingEnabled"

    private static var plistURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Preferences/\(domain).plist")
    }

    public static func inspect() -> ContinuityDiagnostics {
        let disabled = isUniversalClipboardDisabled()
        let rootOwned = isPlistOwnedByRoot()
        let (bandDesc, warning) = inspectWiFiHealth()
        return ContinuityDiagnostics(
            universalClipboardDisabled: disabled,
            plistOwnedByRoot: rootOwned,
            wifiBandDescription: bandDesc,
            wifiWarning: warning
        )
    }

    public static func isUniversalClipboardDisabled() -> Bool {
        if let val = CFPreferencesCopyAppValue(key as CFString, domain as CFString) {
            if let num = val as? NSNumber {
                return !num.boolValue
            }
            if let str = val as? String {
                return str == "0" || str.lowercased() == "false"
            }
        }
        // Fallback via `/usr/bin/defaults read`
        let output = runProcess("/usr/bin/defaults", arguments: ["read", domain, key])
        let trimmed = output.stdout.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed == "0" || trimmed == "false"
    }

    public static func isPlistOwnedByRoot() -> Bool {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: plistURL.path),
              let owner = attrs[.ownerAccountName] as? String else {
            return false
        }
        return owner == "root"
    }

    /// Disables (or re-enables) Apple Universal Clipboard while keeping Universal Control intact.
    /// Strictly restarts only `useractivityd` (never kills `rapportd`/`sharingd` alone to avoid Link Storm).
    @discardableResult
    public static func setUniversalClipboardDisabled(_ disable: Bool) -> Result<Void, Error> {
        if isPlistOwnedByRoot() {
            return .failure(
                NSError(
                    domain: "MacLinkContinuity",
                    code: 1,
                    userInfo: [
                        NSLocalizedDescriptionKey:
                            "偏好文件属主为 root:wheel，请在终端执行：sudo chown $(whoami):staff ~/Library/Preferences/\(domain).plist && defaults write \(domain) \(key) -bool \(disable ? "false" : "true") && killall useractivityd"
                    ]
                )
            )
        }
        let boolArg = disable ? "false" : "true"
        let writeRes = runProcess("/usr/bin/defaults", arguments: ["write", domain, key, "-bool", boolArg])
        guard writeRes.exitCode == 0 else {
            return .failure(
                NSError(
                    domain: "MacLinkContinuity",
                    code: Int(writeRes.exitCode),
                    userInfo: [NSLocalizedDescriptionKey: "写入系统配置失败：\(writeRes.stderr)"]
                )
            )
        }
        // Restart only useractivityd so Universal Control session is untouched.
        _ = runProcess("/usr/bin/killall", arguments: ["useractivityd"])
        return .success(())
    }

    private static func inspectWiFiHealth() -> (description: String, warning: String?) {
        guard let iface = CWWiFiClient.shared().interface(),
              let channel = iface.wlanChannel() else {
            return ("未连接 Wi-Fi（纯有线/雷雳）", nil)
        }
        let bandStr: String
        let is24GHz: Bool
        switch channel.channelBand {
        case .band2GHz:
            bandStr = "2.4GHz"
            is24GHz = true
        case .band5GHz:
            bandStr = "5GHz"
            is24GHz = false
        case .band6GHz:
            bandStr = "6GHz"
            is24GHz = false
        default:
            bandStr = "Wi-Fi"
            is24GHz = false
        }

        let widthStr: String
        let isNarrow: Bool
        switch channel.channelWidth {
        case .width20MHz:
            widthStr = "20MHz"
            isNarrow = true
        case .width40MHz:
            widthStr = "40MHz"
            isNarrow = false
        case .width80MHz:
            widthStr = "80MHz"
            isNarrow = false
        case .width160MHz:
            widthStr = "160MHz"
            isNarrow = false
        default:
            widthStr = ""
            isNarrow = false
        }

        let desc = "\(bandStr) Ch\(channel.channelNumber) \(widthStr)".trimmingCharacters(in: .whitespaces)
        if is24GHz {
            return (desc, "当前 Wi-Fi 在 2.4GHz，通用控制易受 AWDL 跳频抖动，建议两机连 5GHz")
        }
        if isNarrow {
            return (desc, "当前 5GHz 频宽偏窄 (20MHz)，若通用控制偶发发飘属企业 AP 切频所致")
        }
        return (desc, nil)
    }

    private static func runProcess(_ path: String, arguments: [String]) -> (exitCode: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            return (proc.terminationStatus, out, err)
        } catch {
            return (-1, "", error.localizedDescription)
        }
    }
}
