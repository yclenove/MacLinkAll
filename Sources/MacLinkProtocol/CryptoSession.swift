// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Foundation

public struct HandshakeInitMessage: Codable, Sendable {
    public let identity: PeerIdentity
    public let ephemeralPublicKey: Data
    public let clientNonce: Data
    public let authTag: Data
    /// F10: Optional Ed25519 signature over client handshake transcript proving ownership of `identity.identityPublicKey`
    public let identitySignature: Data?

    public init(
        identity: PeerIdentity,
        ephemeralPublicKey: Data,
        clientNonce: Data,
        authTag: Data,
        identitySignature: Data? = nil
    ) {
        self.identity = identity
        self.ephemeralPublicKey = ephemeralPublicKey
        self.clientNonce = clientNonce
        self.authTag = authTag
        self.identitySignature = identitySignature
    }
}

public struct HandshakeAcceptMessage: Codable, Sendable {
    public let identity: PeerIdentity
    public let ephemeralPublicKey: Data
    public let serverNonce: Data
    public let authTag: Data
    /// F10: Optional Ed25519 signature over server handshake transcript proving ownership of `identity.identityPublicKey`
    public let identitySignature: Data?

    public init(
        identity: PeerIdentity,
        ephemeralPublicKey: Data,
        serverNonce: Data,
        authTag: Data,
        identitySignature: Data? = nil
    ) {
        self.identity = identity
        self.ephemeralPublicKey = ephemeralPublicKey
        self.serverNonce = serverNonce
        self.authTag = authTag
        self.identitySignature = identitySignature
    }
}

public enum SessionRole: Sendable {
    case client
    case server
}

public enum PairingCrypto {
    public static func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func normalizedPairingCode(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public static func isValidPairingCode(_ raw: String) -> Bool {
        !normalizedPairingCode(raw).isEmpty
    }

    public static func derivePairingKey(from pairingCode: String) throws -> SymmetricKey {
        let normalized = normalizedPairingCode(pairingCode)
        // S0-A fix: NEVER derive a pairing key from an empty or whitespace-only credential!
        guard !normalized.isEmpty else {
            throw MacLinkError.authenticationFailed
        }
        var material = Data("MacLinkAll-v3-Pairing:".utf8)
        material.append(Data(normalized.utf8))
        let digest = SHA256.hash(data: material)
        return SymmetricKey(data: digest)
    }

    public static func randomBytes(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        if status == errSecSuccess {
            return Data(bytes)
        }
        // Fallback to SystemRandomNumberGenerator if SecRandomCopyBytes fails
        var rng = SystemRandomNumberGenerator()
        for i in 0..<count {
            bytes[i] = UInt8.random(in: 0...255, using: &rng)
        }
        return Data(bytes)
    }

    /// F10: Derives a stable, unforgeable peerID fingerprint from a 32-byte Ed25519 device identity public key.
    public static func peerID(fromIdentityPublicKey publicKeyData: Data) -> String {
        let digest = sha256Hex(publicKeyData)
        return "pk-\(digest.prefix(24))"
    }

    /// N01: Strictly checks whether a peerID matches the v0.1.5+/protocol-v3 Ed25519 fingerprint format (`pk-` + 24 lowercase hex chars).
    public static func isCryptographicPeerID(_ id: String) -> Bool {
        guard id.hasPrefix("pk-"), id.count == 27 else { return false }
        let suffix = id.dropFirst(3)
        return suffix.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
        }
    }

    public static func generateDeviceSigningKey() -> Curve25519.Signing.PrivateKey {
        Curve25519.Signing.PrivateKey()
    }

    public static func makeClientInit(
        identity: PeerIdentity,
        pairingCode: String,
        signingKey: Curve25519.Signing.PrivateKey
    ) throws -> (message: HandshakeInitMessage, privateKey: Curve25519.KeyAgreement.PrivateKey) {
        guard identity.protocolVersion == MacLinkConstants.protocolVersion else {
            throw MacLinkError.unsupportedProtocolVersion(identity.protocolVersion)
        }
        let pairingKey = try derivePairingKey(from: pairingCode)
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let publicKeyData = privateKey.publicKey.rawRepresentation
        let clientNonce = randomBytes(count: 16)

        let authInput = clientAuthTranscript(
            publicKey: publicKeyData,
            clientNonce: clientNonce,
            peerID: identity.peerID
        )
        let mac = Data(HMAC<SHA256>.authenticationCode(for: authInput, using: pairingKey))

        let pubRaw = signingKey.publicKey.rawRepresentation
        guard identity.identityPublicKey == pubRaw,
              identity.peerID == peerID(fromIdentityPublicKey: pubRaw) else {
            throw MacLinkError.cryptoFailure("Local identity does not match Ed25519 signing key")
        }
        let sig = try signingKey.signature(for: authInput)

        let msg = HandshakeInitMessage(
            identity: identity,
            ephemeralPublicKey: publicKeyData,
            clientNonce: clientNonce,
            authTag: mac,
            identitySignature: sig
        )
        return (msg, privateKey)
    }

    public static func acceptClientInit(
        _ clientMsg: HandshakeInitMessage,
        serverIdentity: PeerIdentity,
        pairingCode: String,
        serverSigningKey: Curve25519.Signing.PrivateKey
    ) throws -> (message: HandshakeAcceptMessage, session: EncryptedSession) {
        guard clientMsg.identity.protocolVersion == MacLinkConstants.protocolVersion else {
            throw MacLinkError.unsupportedProtocolVersion(clientMsg.identity.protocolVersion)
        }
        guard serverIdentity.protocolVersion == MacLinkConstants.protocolVersion else {
            throw MacLinkError.unsupportedProtocolVersion(serverIdentity.protocolVersion)
        }
        guard clientMsg.clientNonce.count == 16,
              clientMsg.ephemeralPublicKey.count == 32 else {
            throw MacLinkError.invalidPayload("Malformed handshake init key or nonce")
        }
        let pairingKey = try derivePairingKey(from: pairingCode)
        let expectedInput = clientAuthTranscript(
            publicKey: clientMsg.ephemeralPublicKey,
            clientNonce: clientMsg.clientNonce,
            peerID: clientMsg.identity.peerID
        )
        guard HMAC<SHA256>.isValidAuthenticationCode(
            clientMsg.authTag,
            authenticating: expectedInput,
            using: pairingKey
        ) else {
            throw MacLinkError.authenticationFailed
        }

        // F08 + F10: Protocol v3 unconditionally requires Ed25519 device identity & peerID fingerprint binding!
        try verifyIdentitySignature(
            identity: clientMsg.identity,
            signature: clientMsg.identitySignature,
            transcript: expectedInput
        )

        let clientPublicKey: Curve25519.KeyAgreement.PublicKey
        do {
            clientPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientMsg.ephemeralPublicKey)
        } catch {
            throw MacLinkError.cryptoFailure("Invalid client X25519 public key")
        }

        let serverPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let serverPublicData = serverPrivateKey.publicKey.rawRepresentation
        let serverNonce = randomBytes(count: 16)

        let (c2sKey, s2cKey) = try deriveDirectionalKeys(
            localPrivateKey: serverPrivateKey,
            remotePublicKey: clientPublicKey,
            pairingKey: pairingKey,
            clientNonce: clientMsg.clientNonce,
            serverNonce: serverNonce
        )

        let serverAuthInput = serverAuthTranscript(
            serverPublicKey: serverPublicData,
            serverNonce: serverNonce,
            clientNonce: clientMsg.clientNonce,
            serverPeerID: serverIdentity.peerID
        )
        let serverTag = Data(HMAC<SHA256>.authenticationCode(for: serverAuthInput, using: pairingKey))

        let pubRaw = serverSigningKey.publicKey.rawRepresentation
        guard serverIdentity.identityPublicKey == pubRaw,
              serverIdentity.peerID == peerID(fromIdentityPublicKey: pubRaw) else {
            throw MacLinkError.cryptoFailure("Server identity does not match Ed25519 signing key")
        }
        let serverSig = try serverSigningKey.signature(for: serverAuthInput)

        let acceptMsg = HandshakeAcceptMessage(
            identity: serverIdentity,
            ephemeralPublicKey: serverPublicData,
            serverNonce: serverNonce,
            authTag: serverTag,
            identitySignature: serverSig
        )
        let session = EncryptedSession(
            role: .server,
            sendKey: s2cKey,
            receiveKey: c2sKey,
            remoteIdentity: clientMsg.identity
        )
        return (acceptMsg, session)
    }

    public static func finalizeClient(
        acceptMsg: HandshakeAcceptMessage,
        clientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        clientNonce: Data,
        pairingCode: String
    ) throws -> EncryptedSession {
        guard acceptMsg.identity.protocolVersion == MacLinkConstants.protocolVersion else {
            throw MacLinkError.unsupportedProtocolVersion(acceptMsg.identity.protocolVersion)
        }
        guard acceptMsg.serverNonce.count == 16,
              acceptMsg.ephemeralPublicKey.count == 32 else {
            throw MacLinkError.invalidPayload("Malformed handshake accept key or nonce")
        }
        let pairingKey = try derivePairingKey(from: pairingCode)
        let expectedServerInput = serverAuthTranscript(
            serverPublicKey: acceptMsg.ephemeralPublicKey,
            serverNonce: acceptMsg.serverNonce,
            clientNonce: clientNonce,
            serverPeerID: acceptMsg.identity.peerID
        )
        guard HMAC<SHA256>.isValidAuthenticationCode(
            acceptMsg.authTag,
            authenticating: expectedServerInput,
            using: pairingKey
        ) else {
            throw MacLinkError.authenticationFailed
        }

        // F08 + F10: Protocol v3 unconditionally requires server Ed25519 device identity & peerID fingerprint binding!
        try verifyIdentitySignature(
            identity: acceptMsg.identity,
            signature: acceptMsg.identitySignature,
            transcript: expectedServerInput
        )

        let serverPublicKey: Curve25519.KeyAgreement.PublicKey
        do {
            serverPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: acceptMsg.ephemeralPublicKey)
        } catch {
            throw MacLinkError.cryptoFailure("Invalid server X25519 public key")
        }

        let (c2sKey, s2cKey) = try deriveDirectionalKeys(
            localPrivateKey: clientPrivateKey,
            remotePublicKey: serverPublicKey,
            pairingKey: pairingKey,
            clientNonce: clientNonce,
            serverNonce: acceptMsg.serverNonce
        )
        return EncryptedSession(
            role: .client,
            sendKey: c2sKey,
            receiveKey: s2cKey,
            remoteIdentity: acceptMsg.identity
        )
    }

    private static func verifyIdentitySignature(
        identity: PeerIdentity,
        signature: Data?,
        transcript: Data
    ) throws {
        guard let pubData = identity.identityPublicKey,
              let sigData = signature,
              pubData.count == 32,
              identity.peerID == peerID(fromIdentityPublicKey: pubData) else {
            throw MacLinkError.authenticationFailed
        }
        let pubKey: Curve25519.Signing.PublicKey
        do {
            pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubData)
        } catch {
            throw MacLinkError.authenticationFailed
        }
        guard pubKey.isValidSignature(sigData, for: transcript) else {
            throw MacLinkError.authenticationFailed
        }
    }

    private static func clientAuthTranscript(publicKey: Data, clientNonce: Data, peerID: String) -> Data {
        var data = Data("C2S:".utf8)
        data.append(publicKey)
        data.append(clientNonce)
        data.append(Data(peerID.utf8))
        return data
    }

    private static func serverAuthTranscript(
        serverPublicKey: Data,
        serverNonce: Data,
        clientNonce: Data,
        serverPeerID: String
    ) -> Data {
        var data = Data("S2C:".utf8)
        data.append(serverPublicKey)
        data.append(serverNonce)
        data.append(clientNonce)
        data.append(Data(serverPeerID.utf8))
        return data
    }

    private static func deriveDirectionalKeys(
        localPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        remotePublicKey: Curve25519.KeyAgreement.PublicKey,
        pairingKey: SymmetricKey,
        clientNonce: Data,
        serverNonce: Data
    ) throws -> (c2s: SymmetricKey, s2c: SymmetricKey) {
        let sharedSecret: SharedSecret
        do {
            sharedSecret = try localPrivateKey.sharedSecretFromKeyAgreement(with: remotePublicKey)
        } catch {
            throw MacLinkError.cryptoFailure("ECDH key agreement failed: \(error.localizedDescription)")
        }

        var salt = pairingKey.withUnsafeBytes { Data($0) }
        salt.append(clientNonce)
        salt.append(serverNonce)

        let c2s = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Data("MacLinkAll-v3-C2S".utf8),
            outputByteCount: 32
        )
        let s2c = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Data("MacLinkAll-v3-S2C".utf8),
            outputByteCount: 32
        )
        return (c2s, s2c)
    }
}

/// Thread-safe AES-256-GCM authenticated encrypted session with monotonic anti-replay counters.
public final class EncryptedSession: @unchecked Sendable {
    public let role: SessionRole
    public let remoteIdentity: PeerIdentity

    private let lock = NSLock()
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let sendTag: [UInt8]
    private let receiveTag: [UInt8]
    private var sendCounter: UInt64 = 0
    private var lastReceiveCounter: UInt64 = 0

    public init(role: SessionRole, sendKey: SymmetricKey, receiveKey: SymmetricKey, remoteIdentity: PeerIdentity) {
        self.role = role
        self.sendKey = sendKey
        self.receiveKey = receiveKey
        self.remoteIdentity = remoteIdentity
        switch role {
        case .client:
            self.sendTag = [0x43, 0x32, 0x53, 0x00] // "C2S\0"
            self.receiveTag = [0x53, 0x32, 0x43, 0x00] // "S2C\0"
        case .server:
            self.sendTag = [0x53, 0x32, 0x43, 0x00]
            self.receiveTag = [0x43, 0x32, 0x53, 0x00]
        }
    }

    public func encrypt(_ frame: WireFrame) throws -> Data {
        lock.lock()
        sendCounter &+= 1
        let counter = sendCounter
        lock.unlock()

        let plaintext = FrameCodec.encodeEnvelope(frame)
        let aad = counterBytes(counter)
        let nonce = try makeNonce(tag: sendTag, counter: counter)

        let sealed: AES.GCM.SealedBox
        do {
            sealed = try AES.GCM.seal(plaintext, using: sendKey, nonce: nonce, authenticating: aad)
        } catch {
            throw MacLinkError.cryptoFailure("AES-GCM seal failed: \(error.localizedDescription)")
        }

        var body = Data(capacity: 8 + sealed.ciphertext.count + 16)
        body.append(aad)
        body.append(sealed.ciphertext)
        body.append(sealed.tag)
        return body
    }

    public func decrypt(_ body: Data) throws -> WireFrame {
        guard body.count >= 8 + 16 else {
            throw MacLinkError.truncatedFrame
        }
        let header = [UInt8](body.prefix(8))
        let counter = FrameCodec.readUInt64BE(header, offset: 0)

        lock.lock()
        if counter <= lastReceiveCounter {
            let prev = lastReceiveCounter
            lock.unlock()
            throw MacLinkError.replayDetected(received: counter, expectedGreaterThan: prev)
        }
        lock.unlock()

        let aad = Data(header)
        let nonce = try makeNonce(tag: receiveTag, counter: counter)
        let ciphertextEnd = body.count - 16
        let ciphertext = body.subdata(in: 8..<ciphertextEnd)
        let tag = body.subdata(in: ciphertextEnd..<body.count)

        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            plaintext = try AES.GCM.open(box, using: receiveKey, authenticating: aad)
        } catch {
            throw MacLinkError.cryptoFailure("AES-GCM open failed: \(error.localizedDescription)")
        }

        lock.lock()
        if counter > lastReceiveCounter {
            lastReceiveCounter = counter
        }
        lock.unlock()

        return try FrameCodec.decodeEnvelope(plaintext)
    }

    private func counterBytes(_ counter: UInt64) -> Data {
        var be = counter.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    private func makeNonce(tag: [UInt8], counter: UInt64) throws -> AES.GCM.Nonce {
        var bytes = Data(capacity: 12)
        bytes.append(contentsOf: tag)
        bytes.append(counterBytes(counter))
        do {
            return try AES.GCM.Nonce(data: bytes)
        } catch {
            throw MacLinkError.cryptoFailure("Failed to construct AES-GCM nonce")
        }
    }
}
