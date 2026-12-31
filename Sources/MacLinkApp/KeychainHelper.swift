// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Foundation
import Security

enum KeychainReadResult {
    case found(String)
    case notFound
    case failed(OSStatus)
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
        guard status == errSecSuccess,
              let data = result as? Data,
              let str = String(data: data, encoding: .utf8),
              !str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .failed(status == errSecSuccess ? errSecDecode : status)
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

    /// F10: Persists a hardware-local Ed25519 device signing key in Keychain so peerIDs are cryptographically unforgeable.
    static func loadOrCreateDeviceSigningKey() -> (key: Curve25519.Signing.PrivateKey, warning: String?) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: identityService,
            kSecAttrAccount as String: identityAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess,
           let raw = result as? Data,
           let existing = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) {
            return (existing, nil)
        }
        if status != errSecItemNotFound {
            // Do NOT overwrite an unreadable Keychain identity key; use ephemeral key for this session & alert user
            return (
                Curve25519.Signing.PrivateKey(),
                "设备身份密钥读取失败（OSStatus \(status)），本次会话使用临时加密身份，请解锁本机钥匙串"
            )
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
        if addStatus != errSecSuccess {
            return (
                fresh,
                "设备身份密钥写入钥匙串受限（OSStatus \(addStatus)），本次会话仅内存生效"
            )
        }
        return (fresh, nil)
    }
}
