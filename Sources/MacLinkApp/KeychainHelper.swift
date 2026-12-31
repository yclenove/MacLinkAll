// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Foundation
import Security

enum KeychainReadResult {
    case found(String)
    case notFound
    case empty
    case failed(OSStatus)
}

/// F10: Fail-closed device identity load result — NEVER falls back to an ephemeral Ed25519 key!
enum DeviceIdentityLoadResult {
    case loaded(Curve25519.Signing.PrivateKey)
    case failed(String)
}

enum KeychainHelper {
    private static let service = "dev.maclinkall.pairing"
    private static let account = "default-pairing-code"
    private static let identityService = "dev.maclinkall.identity"
    private static let identityAccount = "device-ed25519-key"

    static func loadPairingCode() -> KeychainReadResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return .notFound
        }
        guard status == errSecSuccess else {
            return .failed(status)
        }
        guard let data = result as? Data,
              let str = String(data: data, encoding: .utf8) else {
            return .failed(errSecDecode)
        }
        if str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .empty
        }
        return .found(str)
    }

    static func savePairingCode(_ code: String) -> OSStatus {
        let data = Data(code.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return errSecSuccess
        }
        var addQuery = query
        for (k, v) in attrs { addQuery[k] = v }
        return SecItemAdd(addQuery as CFDictionary, nil)
    }

    /// F10 fix: Persists a hardware-local Ed25519 device signing key in Keychain so peerIDs are cryptographically unforgeable.
    /// Fails closed on read/write errors (and retries read ONCE on concurrent `errSecDuplicateItem`) instead of inventing ephemeral identities!
    static func loadOrCreateDeviceSigningKey() -> DeviceIdentityLoadResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: identityService,
            kSecAttrAccount as String: identityAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let raw = result as? Data,
                  let existing = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else {
                return .failed("设备身份密钥已损坏，已锁定网络同步以防误生成临时身份")
            }
            return .loaded(existing)
        }
        if status != errSecItemNotFound {
            // Do NOT overwrite an unreadable Keychain identity key or fall back to an ephemeral key!
            return .failed("设备身份密钥读取失败（OSStatus \(status)），已锁定网络同步，请解锁本机钥匙串后重试")
        }
        let fresh = Curve25519.Signing.PrivateKey()
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: identityService,
            kSecAttrAccount as String: identityAccount,
            kSecValueData as String: fresh.rawRepresentation,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return .loaded(fresh)
        }
        if addStatus == errSecDuplicateItem {
            // Concurrent launch race: another instance created the item first -> re-read ONCE!
            var retryResult: AnyObject?
            let retryStatus = SecItemCopyMatching(query as CFDictionary, &retryResult)
            if retryStatus == errSecSuccess,
               let raw = retryResult as? Data,
               let existing = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) {
                return .loaded(existing)
            }
            return .failed("设备身份密钥并发读取失败（OSStatus \(retryStatus)），已锁定网络同步，请解锁本机钥匙串后重试")
        }
        return .failed("设备身份密钥写入钥匙串失败（OSStatus \(addStatus)），已锁定网络同步以防产生临时设备身份")
    }
}
