// MacLinkAll - Standard XCTest suite (runs in Xcode & GitHub Actions macOS CI)
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import XCTest
@testable import MacLinkClipboard
@testable import MacLinkNetwork
@testable import MacLinkProtocol

final class MacLinkProtocolTests: XCTestCase {
    func testStreamFramingFragmentedAndCoalesced() throws {
        let p1 = try FrameCodec.encodeWirePacket(body: Data("alpha".utf8))
        let p2 = try FrameCodec.encodeWirePacket(body: Data("beta".utf8))
        var streamData = Data()
        streamData.append(p1)
        streamData.append(p2)

        let buf = StreamFrameBuffer()
        var frames: [Data] = []
        for b in streamData {
            frames.append(contentsOf: try buf.append(Data([b])))
        }
        XCTAssertEqual(frames.count, 2)
        XCTAssertEqual(String(data: frames[0], encoding: .utf8), "alpha")
        XCTAssertEqual(String(data: frames[1], encoding: .utf8), "beta")
    }

    func testEncryptedHandshakeAndReplayProtection() throws {
        let keyA = PairingCrypto.generateDeviceSigningKey()
        let keyB = PairingCrypto.generateDeviceSigningKey()
        let a = PeerIdentity(
            peerID: PairingCrypto.peerID(fromIdentityPublicKey: keyA.publicKey.rawRepresentation),
            deviceName: "MacA",
            osVersion: "15.8",
            identityPublicKey: keyA.publicKey.rawRepresentation
        )
        let b = PeerIdentity(
            peerID: PairingCrypto.peerID(fromIdentityPublicKey: keyB.publicKey.rawRepresentation),
            deviceName: "MacB",
            osVersion: "27.3",
            identityPublicKey: keyB.publicKey.rawRepresentation
        )
        XCTAssertThrowsError(try PairingCrypto.makeClientInit(identity: a, pairingCode: "", signingKey: keyA))
        XCTAssertThrowsError(try PairingCrypto.makeClientInit(identity: a, pairingCode: "   \n", signingKey: keyA))
        let (initMsg, privA) = try PairingCrypto.makeClientInit(identity: a, pairingCode: "PAIR-1234", signingKey: keyA)
        XCTAssertThrowsError(try PairingCrypto.acceptClientInit(initMsg, serverIdentity: b, pairingCode: "BAD", serverSigningKey: keyB))
        XCTAssertThrowsError(try PairingCrypto.acceptClientInit(initMsg, serverIdentity: b, pairingCode: "", serverSigningKey: keyB))

        // Spoofed/unsigned peerID must be rejected unconditionally in protocol v3!
        let spoof = PeerIdentity(peerID: "fake-peer", deviceName: "Spoof", osVersion: "15.8")
        let unsignedInit = HandshakeInitMessage(
            identity: spoof,
            ephemeralPublicKey: initMsg.ephemeralPublicKey,
            clientNonce: initMsg.clientNonce,
            authTag: initMsg.authTag,
            identitySignature: nil
        )
        XCTAssertThrowsError(try PairingCrypto.acceptClientInit(unsignedInit, serverIdentity: b, pairingCode: "PAIR-1234", serverSigningKey: keyB))

        // Legacy v2 protocol version must be rejected cleanly in v3!
        let v2ID = PeerIdentity(peerID: a.peerID, deviceName: "MacA", osVersion: "15.8", protocolVersion: 2, identityPublicKey: a.identityPublicKey)
        XCTAssertThrowsError(try PairingCrypto.makeClientInit(identity: v2ID, pairingCode: "PAIR-1234", signingKey: keyA))

        let (acceptMsg, server) = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: b, pairingCode: "PAIR-1234", serverSigningKey: keyB)
        let client = try PairingCrypto.finalizeClient(
            acceptMsg: acceptMsg,
            clientPrivateKey: privA,
            clientNonce: initMsg.clientNonce,
            pairingCode: "PAIR-1234"
        )
        let wire = WireFrame(type: .clipOffer, hlc: HLCStamp(timestampMs: 1, counter: 0), payload: Data("ok".utf8))
        let cipher = try client.encrypt(wire)
        let plain = try server.decrypt(cipher)
        XCTAssertEqual(plain.payload, Data("ok".utf8))
        XCTAssertThrowsError(try server.decrypt(cipher))
    }

    func testStreamingDirectoryArchiveAndCollisionProtection() throws {
        XCTAssertThrowsError(try DirectoryArchive.validateRelativePath("../escape"))
        XCTAssertThrowsError(try DirectoryArchive.validateRelativePath("/abs/path"))

        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("mla-xctest-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tmp) }
        let dir = tmp.appendingPathComponent("目录A/空目录", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data("hi".utf8).write(to: tmp.appendingPathComponent("目录A/hello.txt"))

        let arch = tmp.appendingPathComponent("a.mlar")
        let art = try DirectoryArchive.packToFile(urls: [tmp.appendingPathComponent("目录A")], destinationArchiveURL: arch)
        let out = tmp.appendingPathComponent("out", isDirectory: true)
        let u1 = try DirectoryArchive.unpackFromFile(archiveURL: arch, expectedSHA256: art.sha256, to: out)
        let u2 = try DirectoryArchive.unpackFromFile(archiveURL: arch, expectedSHA256: art.sha256, to: out)
        XCTAssertNotEqual(u1[0].path, u2[0].path)
        XCTAssertEqual(try Data(contentsOf: u1[0].appendingPathComponent("hello.txt")), Data("hi".utf8))
    }

    func testRichTextBinaryRoundtrip() throws {
        let rep = RichTextRepresentation(plainText: "Hi", htmlData: Data("<b>Hi</b>".utf8), rtfData: Data("{\\rtf1 Hi}".utf8))
        let decoded = try RichTextCodec.decode(RichTextCodec.encode(rep))
        XCTAssertEqual(decoded, rep)
    }

    func testLoopGuardAllowsLocalRepeatCopy() {
        let g = LoopGuard(localPeerID: "mac-a")
        XCTAssertTrue(g.shouldBroadcastLocalContent(sha256: "h1"))
        XCTAssertTrue(g.shouldBroadcastLocalContent(sha256: "h2"))
        XCTAssertTrue(g.shouldBroadcastLocalContent(sha256: "h1"))
        g.beginRemoteWrite(contentHash: "h3")
        g.endRemoteWrite(resultingChangeCount: 2)
        XCTAssertFalse(g.shouldBroadcastLocalContent(sha256: "h3"))
    }

    func testInterfacePriorityOrdering() {
        XCTAssertLessThan(
            NetworkInterfaceInspector.classify(name: "bridge0", displayName: "Thunderbolt Bridge"),
            NetworkInterfaceInspector.classify(name: "en0", displayName: "Ethernet")
        )
        XCTAssertLessThan(
            NetworkInterfaceInspector.classify(name: "en0", displayName: "Ethernet"),
            NetworkInterfaceInspector.classify(name: "en1", displayName: "Wi-Fi")
        )
        XCTAssertEqual(NetworkInterfaceInspector.classify(name: "bridge100"), .other)
        XCTAssertEqual(NetworkInterfaceInspector.classify(name: "en0"), .other)
    }
}
