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
        let a = PeerIdentity(peerID: "a", deviceName: "MacA", osVersion: "15.8")
        let b = PeerIdentity(peerID: "b", deviceName: "MacB", osVersion: "27.3")
        let (initMsg, privA) = PairingCrypto.makeClientInit(identity: a, pairingCode: "PAIR-1234")
        XCTAssertThrowsError(try PairingCrypto.acceptClientInit(initMsg, serverIdentity: b, pairingCode: "BAD"))

        let (acceptMsg, server) = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: b, pairingCode: "PAIR-1234")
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

    func testDirectoryArchiveSecurityAndIntegrity() throws {
        XCTAssertThrowsError(try DirectoryArchive.validateRelativePath("../escape"))
        XCTAssertThrowsError(try DirectoryArchive.validateRelativePath("/abs/path"))

        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("mla-xctest-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tmp) }
        let dir = tmp.appendingPathComponent("目录A/空目录", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let sample = tmp.appendingPathComponent("目录A/hello.txt")
        try Data("hi".utf8).write(to: sample)

        let packed = try DirectoryArchive.pack(urls: [tmp.appendingPathComponent("目录A")])
        let out = tmp.appendingPathComponent("out", isDirectory: true)
        let urls = try DirectoryArchive.unpack(data: packed.data, expectedSHA256: packed.sha256, to: out)
        XCTAssertEqual(urls.count, 1)
        XCTAssertEqual(try Data(contentsOf: out.appendingPathComponent("目录A/hello.txt")), Data("hi".utf8))
    }

    func testInterfacePriorityOrdering() {
        XCTAssertLessThan(
            NetworkInterfaceInspector.classify(name: "bridge0"),
            NetworkInterfaceInspector.classify(name: "en0", displayName: "Wi-Fi")
        )
        XCTAssertLessThan(
            NetworkInterfaceInspector.classify(name: "en0", displayName: "Wi-Fi"),
            NetworkInterfaceInspector.classify(name: "utun4")
        )
    }
}
