// MacLinkAll - Standard XCTest suite (runs in Xcode & GitHub Actions macOS CI)
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreGraphics
import XCTest
@testable import MacLinkBridge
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

    func testControlBridgeCodecRoundtripAndValidation() throws {
        let msgs: [ControlBridgeMessage] = [
            .keepalive,
            .sessionEnter(edge: .right, normalizedPos: 5250),
            .sessionExit,
            .emergencyReleaseAll,
            .mouse(buttons: 0x05, dx: -320, dy: 412, wheelV: -3),
            .multiTouch(
                buttons: 0x01,
                flags: 0x00,
                fingers: [
                    BridgeTouchPoint(id: 2, state: 3, fingerType: 2, x: -5000, y: 5000),
                    BridgeTouchPoint(id: 3, state: 4, fingerType: 3, x: 1200, y: -800),
                ]
            ),
            .keyboard(modifiers: 0x08, keycodes: [0x04, 0x16]),
            .consumerKey(usage: 0x00E9),
            .edgeReturn(edge: .left, normalizedPos: 4000),
        ]
        for msg in msgs {
            let encoded = ControlBridgeCodec.encode(msg)
            let decoded = try ControlBridgeCodec.decode(encoded)
            XCTAssertEqual(decoded, msg)
        }
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data()))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x02, 0x00])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x00, 0xFF])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x10, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x11, 0x80, 0x00, 0x00])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x11, 0x00, 0x02, 0x00])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x11, 0x00, 0x00, 0x01, 0x70, 0x17, 0x00, 0x00, 0x00, 0x04, 0x02, 0x20, 0x20, 0x20])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x11, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x02, 0x20, 0x20, 0x20])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x12, 0x00, 0x01, 0x01])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x12, 0x00, 0x02, 0x04, 0x04])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data([0x01, 0x13, 0x30, 0x00])))
        XCTAssertThrowsError(try ControlBridgeCodec.decode(Data(repeating: 0x01, count: 257)))

        XCTAssertFalse(ControlBridgeMessage.multiTouch(buttons: 0, flags: 0x01, fingers: []).isDroppable)
        XCTAssertFalse(ControlBridgeMessage.multiTouch(buttons: 0, flags: 0x00, fingers: [BridgeTouchPoint(id: 0, state: 7, x: 0, y: 0)]).isDroppable)
        XCTAssertTrue(ControlBridgeMessage.multiTouch(buttons: 0, flags: 0x00, fingers: [BridgeTouchPoint(id: 0, state: 4, x: 0, y: 0)]).isDroppable)

        var tracking = false
        let a = BridgeTouchPoint(id: 0, state: 4, x: -100, y: 0)
        let b = BridgeTouchPoint(id: 1, state: 4, x: 100, y: 0)
        let bStop = BridgeTouchPoint(id: 1, state: 7, x: 100, y: 0)
        XCTAssertNil(MultitouchCaptureBridge.processTouchContactSnapshot([a], isTracking: &tracking))
        XCTAssertEqual(MultitouchCaptureBridge.processTouchContactSnapshot([a, b], isTracking: &tracking)?.count, 2)
        XCTAssertTrue(tracking)
        XCTAssertEqual(MultitouchCaptureBridge.processTouchContactSnapshot([a, bStop], isTracking: &tracking), [])
        XCTAssertFalse(tracking)
    }

    func testPeerStatusBackwardCompatibilityAndUSBKeyMapper() throws {
        let legacyJSON = """
        {"interfaceName":"bridge0","linkTier":0,"bleKeepaliveActive":true,"universalClipboardDecoupled":true}
        """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(PeerStatusPayload.self, from: legacyJSON)
        XCTAssertNil(decoded.bridgeCapability)
        XCTAssertEqual(USBKeycodeMapper.usbKeycode(for: 0x00), 0x04) // 'A'
        XCTAssertEqual(USBKeycodeMapper.usbKeycode(for: 0x35), 0x29) // Esc
        XCTAssertEqual(USBKeycodeMapper.consumerUsage(forSystemMediaKeyType: 0), 0x00E9)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskControl.rawValue | 0x0000_0001)), 0x01)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskControl.rawValue | 0x0000_2000)), 0x10)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskShift.rawValue | 0x0000_0002)), 0x02)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskShift.rawValue | 0x0000_0004)), 0x20)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskAlternate.rawValue | 0x0000_0020)), 0x04)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskAlternate.rawValue | 0x0000_0040)), 0x40)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskCommand.rawValue | 0x0000_0008)), 0x08)
        XCTAssertEqual(USBKeycodeMapper.usbModifierBits(from: CGEventFlags(rawValue: CGEventFlags.maskCommand.rawValue | 0x0000_0010)), 0x80)
    }

    func testControlBridgeCoordinatorStateMachineAndReleaseSafeguards() throws {
        final class XCMockDriver: ControlBridgeDriver, @unchecked Sendable {
            private let lock = NSLock()
            var isAccessibilityTrusted: Bool { true }
            var isMultitouchAvailable: Bool { false }
            var isCapsLockActive: Bool { false }
            var receiverHardwareStatus: BridgeHardwareStatus {
                BridgeHardwareStatus(connected: true, serial: "MACLINK_S3_V2", mtDriverReady: true, keyboardReady: true, firmwareVersion: "v0.2")
            }
            var captureActive = false
            var restoreCount = 0
            var releaseAllCount = 0
            func currentCursorLocation() -> CGPoint? { CGPoint(x: 400, y: 400) }
            func displayBounds(containing point: CGPoint) -> CGRect { CGRect(x: 0, y: 0, width: 1920, height: 1080) }
            func warpCursor(to point: CGPoint) {}
            func startCapture(onEvent: @escaping @Sendable (CapturedBridgeInputEvent) -> Bool) -> Bool {
                lock.withLock { captureActive = true }; return true
            }
            func stopCaptureAndRestoreCursor() {
                lock.withLock { captureActive = false; restoreCount += 1 }
            }
            func startMultitouch(onFrame: @escaping @Sendable ([BridgeTouchPoint]) -> Void) -> Bool { false }
            func stopMultitouch() {}
            func startHardware(onStatus: @escaping @Sendable (BridgeHardwareStatus) -> Void) {}
            func stopHardware() {}
            func refreshHardwareNow() {}
            func sendHardwareMouse(buttons: UInt8, dx: Int16, dy: Int16, wheelV: Int8) {}
            func sendHardwareMultiTouch(buttons: UInt8, flags: UInt8, fingers: [BridgeTouchPoint]) {}
            func sendHardwareKeyboard(modifiers: UInt8, keycodes: [UInt8]) {}
            func sendHardwareConsumerKey(usage: UInt16) {}
            func sendHardwareKeepalive() {}
            func sendHardwareReleaseAll() { lock.withLock { releaseAllCount += 1 } }
            func startReceiverEdgeMonitor(returnEdge: ScreenEdge, onReturn: @escaping @Sendable (ScreenEdge, UInt16) -> Void) {}
            func stopReceiverEdgeMonitor() {}
            var state: (Bool, Int, Int) { lock.withLock { (captureActive, restoreCount, releaseAllCount) } }
        }

        let drv = XCMockDriver()
        let coord = ControlBridgeCoordinator(driver: drv)
        coord.start()
        defer { coord.stop() }
        coord.updatePeerConnection(
            activePeerID: "pk-peer01",
            capability: ControlBridgeCapability(supported: true, hardwareBridgeReady: true, multitouchReady: true, keyboardReady: true, firmwareVersion: "v0.2")
        )
        coord.syncForTesting()
        coord.updateConfig(ControlBridgeConfig(enabled: false))
        XCTAssertFalse(coord.localCapability.hardwareBridgeReady)
        coord.updateConfig(ControlBridgeConfig(enabled: true))
        coord.syncForTesting()
        XCTAssertTrue(coord.localCapability.hardwareBridgeReady)
        let restoreBeforeEsc = drv.state.1
        XCTAssertTrue(coord.toggleRemoteControlNow())
        XCTAssertEqual(coord.currentRole, .controllingRemote(peerID: "pk-peer01"))
        XCTAssertTrue(coord.handleCapturedInputEvent(.keyDown(cgKeyCode: 0x35, flags: [.maskControl, .maskAlternate, .maskCommand])))
        coord.syncForTesting()
        XCTAssertEqual(coord.currentRole, .idle)
        XCTAssertFalse(drv.state.0)
        XCTAssertEqual(drv.state.1, restoreBeforeEsc + 1)

        // Verify receiver silence releases held inputs ONCE (no 16ms spam) and exits to .idle at >=5s
        coord.handleIncomingMessage(.sessionEnter(edge: .right, normalizedPos: 5000), fromPeerID: "pk-peer01")
        coord.syncForTesting()
        XCTAssertEqual(coord.currentRole, .receivingRemote(peerID: "pk-peer01"))
        let baseRel = drv.state.2
        coord.runTickForTesting(simulatedSilenceSeconds: 2.6)
        XCTAssertEqual(drv.state.2, baseRel + 1)
        coord.runTickForTesting(simulatedSilenceSeconds: 3.1)
        XCTAssertEqual(drv.state.2, baseRel + 1)
        coord.runTickForTesting(simulatedSilenceSeconds: 5.1)
        XCTAssertEqual(coord.currentRole, .idle)

        // Round 16 S1-1 / S1-2 regression checks: PeerSessionCallbackTracker RTT stability & disconnect isolation
        let tracker = PeerSessionCallbackTracker()
        let c1 = tracker.recordConnectedAuthorized(peerID: "pk-peer01")
        XCTAssertTrue(c1.sessionChanged)
        let capReady = ControlBridgeCapability(supported: true, hardwareBridgeReady: true, multitouchReady: true, keyboardReady: true, firmwareVersion: "v0.2")
        let sNew = PeerStatusPayload(interfaceName: "bridge0", linkTier: .thunderbolt, bleKeepaliveActive: true, universalClipboardDecoupled: true, bridgeCapability: capReady)
        let tok = tracker.recordPeerStatus(peerID: "pk-peer01", status: sNew)
        let rtt = tracker.recordConnectedAuthorized(peerID: "pk-peer01")
        XCTAssertFalse(rtt.sessionChanged)
        XCTAssertEqual(rtt.sessionEpoch, c1.sessionEpoch)
        XCTAssertTrue(tracker.isLatestStatus(seq: tok.statusSeq, sessionEpoch: tok.sessionEpoch))
        XCTAssertEqual(tracker.authoritativePeerStatus(forSessionEpoch: rtt.sessionEpoch, peerID: "pk-peer01")?.bridgeCapability, capReady)

        let disc = tracker.recordDisconnectedOrUnauthorized()
        let reconn = tracker.recordConnectedAuthorized(peerID: "pk-peer01")
        XCTAssertTrue(disc.sessionChanged)
        XCTAssertTrue(reconn.sessionChanged)
        XCTAssertNotEqual(reconn.sessionEpoch, c1.sessionEpoch)
        XCTAssertFalse(tracker.isLatestStatus(seq: tok.statusSeq, sessionEpoch: tok.sessionEpoch))
        XCTAssertNil(tracker.authoritativePeerStatus(forSessionEpoch: reconn.sessionEpoch, peerID: "pk-peer01"))
        XCTAssertNotNil(tracker.invalidateSessionIfMatching(epoch: reconn.sessionEpoch))
        XCTAssertNil(tracker.invalidateSessionIfMatching(epoch: reconn.sessionEpoch))
        let p2Conn = tracker.recordConnectedAuthorized(peerID: "pk-peer02")
        XCTAssertNil(tracker.invalidateSessionIfPeerMatchesOrDisconnected(peerID: "pk-peer01"))
        XCTAssertNotNil(tracker.invalidateSessionIfPeerMatchesOrDisconnected(peerID: "pk-peer02"))
        let resetEpoch = tracker.resetSession()
        XCTAssertGreaterThan(resetEpoch, p2Conn.sessionEpoch)

        // Round 17 B S1-1: Monotonic epoch guard prevents stale clear from clobbering newer active peer
        let epochDrv = XCMockDriver()
        let epochCoord = ControlBridgeCoordinator(driver: epochDrv)
        epochCoord.start()
        defer { epochCoord.stop() }
        epochCoord.updateConfig(ControlBridgeConfig(enabled: true))
        epochCoord.updatePeerConnection(activePeerID: "pk-peer02", capability: capReady, epoch: 10)
        epochCoord.syncForTesting()
        XCTAssertTrue(epochCoord.toggleRemoteControlNow())
        XCTAssertEqual(epochCoord.currentRole, .controllingRemote(peerID: "pk-peer02"))
        epochCoord.updatePeerConnection(activePeerID: nil, capability: nil, epoch: 9)
        epochCoord.syncForTesting()
        XCTAssertEqual(epochCoord.currentRole, .controllingRemote(peerID: "pk-peer02"))
        let capDown = ControlBridgeCapability(supported: true, hardwareBridgeReady: false, multitouchReady: true, keyboardReady: false, firmwareVersion: "v0.2")
        epochCoord.updatePeerConnection(activePeerID: "pk-peer02", capability: capDown, epoch: 10)
        epochCoord.syncForTesting()
        XCTAssertEqual(epochCoord.currentRole, .idle)
        epochCoord.updatePeerConnection(activePeerID: "pk-peer02", capability: capReady, epoch: 10)
        epochCoord.updatePeerConnection(activePeerID: nil, capability: nil, epoch: 11)
        epochCoord.syncForTesting()
        XCTAssertEqual(epochCoord.currentRole, .idle)
    }
}
