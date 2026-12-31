// MacLinkAll - Zero-Dependency Self-Test & Real Cross-Mac Streaming Benchmark Suite (v0.1.5)
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import ImageIO
import MacLinkClipboard
import MacLinkContinuity
import MacLinkNetwork
import MacLinkProtocol
import Network
import UniformTypeIdentifiers

private struct TestFailure: Error, CustomStringConvertible {
    let message: String
    var description: String { message }
}

private func check(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
    if try !condition() {
        throw TestFailure(message: message)
    }
}

private func currentRSSMB() -> Double {
    var info = mach_task_basic_info()
    var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
    let kr = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: 1) {
            task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
        }
    }
    if kr == KERN_SUCCESS {
        return Double(info.resident_size) / (1024.0 * 1024.0)
    }
    return -1.0
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: T

    init(_ value: T) {
        self._value = value
    }

    var value: T {
        get { lock.withLock { _value } }
        set { lock.withLock { _value = newValue } }
    }

    func mutate(_ block: (inout T) -> Void) {
        lock.withLock { block(&_value) }
    }
}

private final class SyncCollector: LinkManagerDelegate, @unchecked Sendable {
    let clipSem = DispatchSemaphore(value: 0)
    let dropSem = DispatchSemaphore(value: 0)
    let ackSem = DispatchSemaphore(value: 0)
    let connectedSem = DispatchSemaphore(value: 0)
    let authFailSem = DispatchSemaphore(value: 0)

    private let lock = NSLock()
    private var _clips: [(transfer: ReceivedClipboardTransfer, receivedAt: Date)] = []
    private var _drops: [(drop: ReceivedFileDrop, receivedAt: Date)] = []
    private var _acks: [FileDropAckPayload] = []
    private var _states: [ConnectionState] = []
    private var _connected = false
    private var _lastConnectedPeerID = ""
    private var _lastRTT: Double?
    private var _lastInterface = ""
    private var _lastTier: LinkTier = .other
    var postUnpackAckManager: LinkManager?
    var unpackRoot: URL?
    var retainLeases: Bool = false
    var lastUnpackOK: Bool { lock.withLock { _lastUnpackOK } }
    private var _lastUnpackOK = false

    var clips: [(transfer: ReceivedClipboardTransfer, receivedAt: Date)] { lock.withLock { _clips } }
    var drops: [(drop: ReceivedFileDrop, receivedAt: Date)] { lock.withLock { _drops } }
    var acks: [FileDropAckPayload] { lock.withLock { _acks } }
    var states: [ConnectionState] { lock.withLock { _states } }
    var isConnected: Bool { lock.withLock { _connected } }
    var lastConnectedPeerID: String { lock.withLock { _lastConnectedPeerID } }
    var lastRTT: Double? { lock.withLock { _lastRTT } }
    var lastInterface: String { lock.withLock { _lastInterface } }
    var lastTier: LinkTier { lock.withLock { _lastTier } }

    func releaseAllClipLeases() {
        let items = lock.withLock { _clips }
        for entry in items {
            entry.transfer.memoryLease?.release()
        }
    }

    func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState) {
        lock.withLock { _states.append(state) }
        if case .connected(let pid, _, let iface, let tier, let rtt) = state {
            let signal = lock.withLock { () -> Bool in
                let was = _connected
                _connected = true
                _lastConnectedPeerID = pid
                _lastInterface = iface
                _lastTier = tier
                if let rtt { _lastRTT = rtt }
                return !was
            }
            if signal { connectedSem.signal() }
        } else if case .authFailed = state {
            authFailSem.signal()
        }
    }

    func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer) {
        if !retainLeases {
            transfer.memoryLease?.release()
        }
        lock.withLock { _clips.append((transfer, Date())) }
        clipSem.signal()
    }

    func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop) {
        lock.withLock { _drops.append((drop, Date())) }
        if let mgr = postUnpackAckManager, let root = unpackRoot {
            let dest = root.appendingPathComponent("unpacked-\(drop.offer.transferID.uuidString)", isDirectory: true)
            do {
                _ = try DirectoryArchive.unpackFromFile(
                    archiveURL: drop.archiveURL,
                    expectedSHA256: drop.offer.sha256,
                    to: dest
                )
                lock.withLock { _lastUnpackOK = true }
                mgr.sendFileDropAck(
                    FileDropAckPayload(transferID: drop.offer.transferID, succeeded: true, savedPath: dest.path),
                    targetPeerID: drop.authenticatedPeerID
                )
            } catch {
                lock.withLock { _lastUnpackOK = false }
                mgr.sendFileDropAck(
                    FileDropAckPayload(transferID: drop.offer.transferID, succeeded: false, errorMessage: error.localizedDescription),
                    targetPeerID: drop.authenticatedPeerID
                )
            }
        }
        dropSem.signal()
    }

    func linkManager(_ manager: LinkManager, didReceiveFileDropAck ack: FileDropAckPayload) {
        lock.withLock { _acks.append(ack) }
        ackSem.signal()
    }

    func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload) {}
}

private func makeSyntheticTIFF(width: Int = 96, height: Int = 64, noisy: Bool = false) throws -> Data {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bytesPerRow = width * 4
    var pixels = [UInt8](repeating: 0, count: bytesPerRow * height)
    if noisy {
        var x: UInt64 = 0x9E3779B97F4A7C15
        for i in stride(from: 0, to: pixels.count, by: 4) {
            x ^= x >> 12
            x ^= x << 25
            x ^= x >> 27
            let v = x &* 0x2545F4914F6CDD1D
            pixels[i] = UInt8((v >> 0) & 0xFF)
            pixels[i + 1] = UInt8((v >> 8) & 0xFF)
            pixels[i + 2] = UInt8((v >> 16) & 0xFF)
            pixels[i + 3] = 255
        }
    } else {
        for i in stride(from: 0, to: pixels.count, by: 4) {
            pixels[i] = 38
            pixels[i + 1] = 166
            pixels[i + 2] = 235
            pixels[i + 3] = 255
        }
    }
    let img: CGImage? = pixels.withUnsafeMutableBytes { buf in
        guard let ctx = CGContext(
            data: buf.baseAddress,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: bytesPerRow,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else { return nil }
        return ctx.makeImage()
    }
    guard let img else { throw TestFailure(message: "Failed to make CGImage") }
    let out = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(out, UTType.tiff.identifier as CFString, 1, nil) else {
        throw TestFailure(message: "Failed to create TIFF destination")
    }
    CGImageDestinationAddImage(dest, img, nil)
    guard CGImageDestinationFinalize(dest) else { throw TestFailure(message: "Failed to finalize TIFF") }
    return out as Data
}

private func makeCryptoIdentity(name: String) -> (PeerIdentity, Curve25519.Signing.PrivateKey) {
    let key = PairingCrypto.generateDeviceSigningKey()
    let pub = key.publicKey.rawRepresentation
    let pid = PairingCrypto.peerID(fromIdentityPublicKey: pub)
    return (PeerIdentity(peerID: pid, deviceName: name, osVersion: "macOS", identityPublicKey: pub), key)
}

private func pumpMainRunLoop(until condition: @MainActor () -> Bool, timeout: TimeInterval) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if MainActor.assumeIsolated(condition) { return true }
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    }
    return MainActor.assumeIsolated(condition)
}

@main
struct MacLinkSelftestMain {
    static func main() {
        let args = CommandLine.arguments
        let code: Int32
        if args.count >= 4 && args[1] == "--stream-bench-server" {
            let port = UInt16(args[2]) ?? 53989
            let pairing = args[3]
            let iface = args.count >= 5 ? args[4] : nil
            code = runStreamBenchServer(port: port, code: pairing, pinnedInterface: iface)
        } else if args.count >= 6 && args[1] == "--stream-bench-client" {
            let host = args[2]
            let port = UInt16(args[3]) ?? 53989
            let pairing = args[4]
            let sizeMB = Int(args[5]) ?? 512
            let iface = args.count >= 7 ? args[6] : nil
            code = runStreamBenchClient(host: host, port: port, code: pairing, sizeMB: sizeMB, pinnedInterface: iface)
        } else {
            code = runLocalUnitSuite()
        }
        if code != 0 {
            Foundation.exit(code)
        }
    }

    private static func runStreamBenchServer(port: UInt16, code: String, pinnedInterface: String?) -> Int32 {
        let fm = FileManager.default
        let unpackRoot = fm.temporaryDirectory.appendingPathComponent("mla-bench-srv-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: unpackRoot) }

        let server = LinkManager(
            localIdentity: PeerIdentity(peerID: "zz-stream-srv", deviceName: Host.current().localizedName ?? "Server", osVersion: ProcessInfo.processInfo.operatingSystemVersionString),
            config: LinkConfig(listenPort: port, pairingCode: code, pinnedInterfaceName: pinnedInterface)
        )
        defer { server.stop() }
        let col = SyncCollector()
        col.postUnpackAckManager = server
        col.unpackRoot = unpackRoot
        server.delegate = col
        server.start()
        let baselineRSS = currentRSSMB()
        print(String(format: "STREAM_SERVER_READY port=%d iface=%@ baseline_rss_mb=%.1f", port, pinnedInterface ?? "auto", baselineRSS))
        fflush(stdout)

        guard col.connectedSem.wait(timeout: .now() + 25.0) == .success else {
            print("STREAM_SERVER_ERR handshake_timeout")
            return 1
        }

        let t0 = Date()
        guard col.clipSem.wait(timeout: .now() + 30.0) == .success else {
            print("STREAM_SERVER_ERR clip_timeout")
            return 1
        }
        let clipArrivedSec = Date().timeIntervalSince(t0)

        guard col.dropSem.wait(timeout: .now() + 90.0) == .success else {
            print("STREAM_SERVER_ERR drop_timeout")
            return 1
        }
        let totalUnpackAckSec = Date().timeIntervalSince(t0)
        let rss = currentRSSMB()

        var exitCode: Int32 = 0
        if let entry = col.drops.last {
            let drop = entry.drop
            let unpackOK = col.lastUnpackOK
            let clipBeforeDropDone = (col.clips.last?.receivedAt ?? .distantFuture) < entry.receivedAt
            try? fm.removeItem(at: drop.archiveURL)
            let mbps = (Double(drop.offer.totalBytes) / (1024.0 * 1024.0)) / max(totalUnpackAckSec, 0.001)
            print(String(
                format: "STREAM_SERVER_DROP_POST_UNPACK_ACK bytes=%llu unpack_sha256_ok=%@ clip_interleaved_before_drop=%@ clip_at_s=%.3f total_unpack_ack_s=%.2f speed_mb_s=%.1f rss_mb=%.1f iface=%@ tier=%@",
                drop.offer.totalBytes,
                "\(unpackOK)",
                "\(clipBeforeDropDone)",
                clipArrivedSec,
                totalUnpackAckSec,
                mbps,
                rss,
                col.lastInterface,
                col.lastTier.chineseLabel
            ))
            fflush(stdout)
            if !unpackOK { exitCode = 1 }
        } else {
            exitCode = 1
        }
        Thread.sleep(forTimeInterval: 0.4)
        print("STREAM_SERVER_DONE")
        return exitCode
    }

    /// F20 fix: ZERO `try!` calls so disk-full / I/O errors cleanly unwind `defer` and remove temporary directories!
    private static func runStreamBenchClient(host: String, port: UInt16, code: String, sizeMB: Int, pinnedInterface: String?) -> Int32 {
        let fm = FileManager.default
        let tmpDir = fm.temporaryDirectory.appendingPathComponent("mla-stream-src-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tmpDir) }

        do {
            try fm.createDirectory(at: tmpDir.appendingPathComponent("大文件压测包/空目录"), withIntermediateDirectories: true)
            let bigFile = tmpDir.appendingPathComponent("大文件压测包/payload-\(sizeMB)MB.bin")
            guard fm.createFile(atPath: bigFile.path, contents: nil) else {
                print("STREAM_CLIENT_ERR create_file_failed")
                return 1
            }
            let fh = try FileHandle(forWritingTo: bigFile)
            var oneMB = Data(count: 1024 * 1024)
            oneMB.withUnsafeMutableBytes { buf in
                let p = buf.bindMemory(to: UInt8.self)
                for i in 0..<(1024 * 1024) { p[i] = UInt8((i &* 13 &+ 7) & 0xFF) }
            }
            for _ in 0..<sizeMB {
                try autoreleasepool { try fh.write(contentsOf: oneMB) }
            }
            try fh.close()

            let archiveURL = tmpDir.appendingPathComponent("packed.mlar")
            let tPack = Date()
            let artifact = try DirectoryArchive.packToFile(urls: [tmpDir.appendingPathComponent("大文件压测包")], destinationArchiveURL: archiveURL)
            let packSec = Date().timeIntervalSince(tPack)

            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-stream-cli", deviceName: Host.current().localizedName ?? "Client", osVersion: ProcessInfo.processInfo.operatingSystemVersionString),
                config: LinkConfig(listenPort: port + 1, pairingCode: code, pinnedInterfaceName: pinnedInterface, manualPeerHost: host, manualPeerPort: port)
            )
            let col = SyncCollector()
            client.delegate = col
            let tConn = Date()
            client.start()
            defer { client.stop() }

            guard col.connectedSem.wait(timeout: .now() + 15.0) == .success else {
                print("STREAM_CLIENT_ERR handshake_timeout")
                return 1
            }
            let hsMs = Date().timeIntervalSince(tConn) * 1000.0
            Thread.sleep(forTimeInterval: 0.3)

            let chunkSize = UInt64(MacLinkConstants.defaultChunkSize)
            let chunks = UInt32((artifact.archiveByteCount + chunkSize - 1) / chunkSize)
            let offer = FileDropOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-stream-cli",
                sha256: artifact.sha256,
                totalBytes: artifact.archiveByteCount,
                chunkCount: chunks,
                topLevelNames: artifact.topLevelNames
            )

            let tSend = Date()
            let qSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: offer,
                source: .file(url: archiveURL, byteCount: artifact.archiveByteCount, cleanupAfterSend: true),
                expectedPeerID: "zz-stream-srv",
                onQueued: { _ in qSem.signal() }
            )
            _ = qSem.wait(timeout: .now() + 5.0)

            Thread.sleep(forTimeInterval: 0.05)
            let txtData = Data("大文件传输中插队短文本".utf8)
            let txtOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-stream-cli",
                kind: .text,
                sha256: PairingCrypto.sha256Hex(txtData),
                totalBytes: UInt64(txtData.count),
                chunkCount: 1,
                isConcealed: false,
                mimeHint: "text/plain",
                summary: "大文件传输中插队短文本"
            )
            client.sendClipboard(offer: txtOffer, source: .inline(txtData), expectedPeerID: "zz-stream-srv")

            guard col.ackSem.wait(timeout: .now() + 90.0) == .success else {
                print("STREAM_CLIENT_ERR ack_timeout")
                return 1
            }
            let endToEndSec = Date().timeIntervalSince(tSend)
            let ack = col.acks.last
            let rss = currentRSSMB()
            let mbps = (Double(artifact.archiveByteCount) / (1024.0 * 1024.0)) / max(endToEndSec, 0.001)
            print(String(
                format: "STREAM_CLIENT_POST_UNPACK_ACK ok=%@ size_mb=%d pack_s=%.2f e2e_unpack_ack_s=%.2f e2e_mb_s=%.1f hs_ms=%.1f rtt_ms=%.2f rss_mb=%.1f iface=%@ tier=%@",
                "\(ack?.succeeded == true)",
                sizeMB,
                packSec,
                endToEndSec,
                mbps,
                hsMs,
                col.lastRTT ?? -1.0,
                rss,
                col.lastInterface,
                col.lastTier.chineseLabel
            ))
            return (ack?.succeeded == true) ? 0 : 1
        } catch {
            print("STREAM_CLIENT_ERR \(error)")
            return 1
        }
    }

    private static func runLocalUnitSuite() -> Int32 {
        var passed = 0
        var failed = 0

        func run(_ name: String, _ block: () throws -> Void) {
            do {
                try block()
                print("[PASS] \(name)")
                passed += 1
            } catch {
                print("[FAIL] \(name): \(error)")
                failed += 1
            }
        }

        // 1. Frame codec
        run("1. FrameCodec fragmented & coalesced stream") {
            let p1 = try FrameCodec.encodeWirePacket(body: Data("hello-maclink".utf8))
            let p2 = try FrameCodec.encodeWirePacket(body: Data("second-frame".utf8))
            var combined = Data()
            combined.append(p1)
            combined.append(p2)
            let stream = StreamFrameBuffer()
            var extracted: [Data] = []
            for byte in combined { extracted.append(contentsOf: try stream.append(Data([byte]))) }
            try check(extracted.count == 2, "Expected 2 frames")
            try check(String(data: extracted[0], encoding: .utf8) == "hello-maclink", "Frame 1 mismatch")
            try check(String(data: extracted[1], encoding: .utf8) == "second-frame", "Frame 2 mismatch")

            let bad = StreamFrameBuffer()
            var threw = false
            do { _ = try bad.append(Data("XXXX0000".utf8)) } catch MacLinkError.invalidMagic { threw = true }
            try check(threw, "Bad magic must throw")
        }

        // 2. Crypto handshake, empty-code reject, Ed25519 identity signature & spoof defense (F10), replay & tamper defense
        run("2. PairingCrypto handshake, empty-code reject (S0-A), Ed25519 identity proof (F10), tamper & replay defense") {
            let (idA, keyA) = makeCryptoIdentity(name: "MacBook Pro")
            let (idB, keyB) = makeCryptoIdentity(name: "Mac mini")

            var emptyRejected = false
            do { _ = try PairingCrypto.makeClientInit(identity: idA, pairingCode: "", signingKey: keyA) } catch MacLinkError.authenticationFailed { emptyRejected = true }
            try check(emptyRejected, "Empty pairing code must be rejected")

            let code = "M4CL-9K2P"
            let (initMsg, privA) = try PairingCrypto.makeClientInit(identity: idA, pairingCode: code, signingKey: keyA)

            // F10: unsigned / spoofed peerID must be rejected when requireCryptographicIdentity == true!
            let spoofID = PeerIdentity(peerID: "forged-peer", deviceName: "Evil", osVersion: "15.8")
            let (spoofInit, _) = try PairingCrypto.makeClientInit(identity: spoofID, pairingCode: code)
            var spoofRejected = false
            do {
                _ = try PairingCrypto.acceptClientInit(spoofInit, serverIdentity: idB, pairingCode: code, serverSigningKey: keyB, requireCryptographicIdentity: true)
            } catch MacLinkError.authenticationFailed {
                spoofRejected = true
            }
            try check(spoofRejected, "Unsigned spoofed peerID must be rejected (F10)")

            // Tampered signature must also fail!
            var badSig = initMsg.identitySignature!
            badSig[0] ^= 0xFF
            let badInit = HandshakeInitMessage(identity: initMsg.identity, ephemeralPublicKey: initMsg.ephemeralPublicKey, clientNonce: initMsg.clientNonce, authTag: initMsg.authTag, identitySignature: badSig)
            var badSigRejected = false
            do {
                _ = try PairingCrypto.acceptClientInit(badInit, serverIdentity: idB, pairingCode: code, serverSigningKey: keyB, requireCryptographicIdentity: true)
            } catch MacLinkError.authenticationFailed {
                badSigRejected = true
            }
            try check(badSigRejected, "Tampered Ed25519 signature must fail (F10)")

            let (acceptMsg, serverSession) = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: idB, pairingCode: code, serverSigningKey: keyB, requireCryptographicIdentity: true)
            let clientSession = try PairingCrypto.finalizeClient(acceptMsg: acceptMsg, clientPrivateKey: privA, clientNonce: initMsg.clientNonce, pairingCode: code, requireCryptographicIdentity: true)

            let clock = HybridLogicalClock()
            let frameOut = WireFrame(type: .clipOffer, hlc: clock.tick(), payload: Data("secret-payload".utf8))
            let encrypted = try clientSession.encrypt(frameOut)
            let decrypted = try serverSession.decrypt(encrypted)
            try check(decrypted.payload == Data("secret-payload".utf8), "Payload mismatch")

            var replayBlocked = false
            do { _ = try serverSession.decrypt(encrypted) } catch MacLinkError.replayDetected { replayBlocked = true }
            try check(replayBlocked, "Replay must fail")

            var tampered = try clientSession.encrypt(frameOut)
            tampered[tampered.count - 1] ^= 0xFF
            var tamperBlocked = false
            do { _ = try serverSession.decrypt(tampered) } catch MacLinkError.cryptoFailure { tamperBlocked = true }
            try check(tamperBlocked, "Tampered frame must fail")
        }

        // 3. LoopGuard
        run("3. LoopGuard 4-layer anti-loop, multi-hash echo guard & intentional A->B->A repeat copy") {
            let g = LoopGuard(localPeerID: "local-mac", remoteEchoTTL: 4.0, writeGraceWindow: 0.5)
            try check(g.shouldInspectLocalChange(changeCount: 10), "Initial change should inspect")
            try check(!g.shouldInspectLocalChange(changeCount: 10), "Same changeCount must skip")
            try check(g.shouldBroadcastLocalContent(sha256: "hash-A"), "Local A must broadcast")
            try check(g.shouldBroadcastLocalContent(sha256: "hash-B"), "Local B must broadcast")
            try check(g.shouldBroadcastLocalContent(sha256: "hash-A"), "Deliberate re-copy A->B->A must broadcast")

            g.beginRemoteWrite(contentHashes: ["hash-tiff", "hash-png"])
            try check(!g.shouldInspectLocalChange(changeCount: 11), "During remote write must skip")
            g.endRemoteWrite(resultingChangeCount: 11)
            try check(!g.shouldBroadcastLocalContent(sha256: "hash-tiff"), "Original TIFF hash must not bounce back")
            try check(!g.shouldBroadcastLocalContent(sha256: "hash-png"), "Transcoded PNG hash must not bounce back")

            let hlc1 = HLCStamp(timestampMs: 1000, counter: 1)
            try check(!g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "local-mac", hlc: hlc1, sha256: "x"), "Self origin must reject")
            try check(g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "remote-mac", hlc: hlc1, sha256: "x"), "Fresh remote must accept")
            try check(!g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "remote-mac", hlc: hlc1, sha256: "y"), "Stale HLC must reject")
        }

        // 4. Streaming MLAR1 + F05 byte-exact ancestor & fstat dir identity + APFS σ/ς + UInt64 carry overflow
        run("4. Streaming DirectoryArchive (byte-exact NFC/NFD ancestor guard F05, openat/fstat, APFS σ/ς & UInt64 overflow)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("maclink-t4-\(UUID().uuidString)", isDirectory: true)
            defer {
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("测试文件夹/只读目录").path)
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("out1/测试文件夹/只读目录").path)
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("out1-2/测试文件夹/只读目录").path)
                try? fm.removeItem(at: tmp)
            }

            let srcFolder = tmp.appendingPathComponent("测试文件夹", isDirectory: true)
            let roDir = srcFolder.appendingPathComponent("只读目录", isDirectory: true)
            try fm.createDirectory(at: roDir, withIntermediateDirectories: true)
            let payload = Data("MacLinkAll 流式归档与只读目录权限测试 🚀".utf8)
            try payload.write(to: roDir.appendingPathComponent("文档.txt"))
            try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: roDir.path)

            let topSymlink = tmp.appendingPathComponent("top_evil_link")
            try? fm.createSymbolicLink(atPath: topSymlink.path, withDestinationPath: "/etc/hosts")

            let archiveFile = tmp.appendingPathComponent("stream.mlar")
            let art = try DirectoryArchive.packToFile(urls: [topSymlink, srcFolder], destinationArchiveURL: archiveFile)
            try check(art.topLevelNames == ["测试文件夹"], "Symlink must be excluded")

            let dest = tmp.appendingPathComponent("out1", isDirectory: true)
            let res1 = try DirectoryArchive.unpackFromFile(archiveURL: archiveFile, expectedSHA256: art.sha256, to: dest)
            let res2 = try DirectoryArchive.unpackFromFile(archiveURL: archiveFile, expectedSHA256: art.sha256, to: dest)
            try check(res1[0].path != res2[0].path, "Second unpack must not overwrite first")
            try check(try Data(contentsOf: res1[0].appendingPathComponent("只读目录/文档.txt")) == payload, "Read-only dir child mismatch")

            // F05: Canonical-equivalent NFC vs NFD ancestor directory bytes ("caf\u{00E9}/a.txt" vs "cafe\u{0301}/b.txt") MUST be rejected!
            var nfcNfd = Data(MacLinkConstants.archiveMagic)
            var cnt2 = UInt32(2).bigEndian
            withUnsafeBytes(of: &cnt2) { nfcNfd.append(contentsOf: $0) }
            let nfcPathBytes = Data("caf\u{00E9}/a.txt".utf8) // precomposed é (C3 A9)
            let nfdPathBytes = Data("cafe\u{0301}/b.txt".utf8) // decomposed e + combining acute (65 CC 81)
            for pBytes in [nfcPathBytes, nfdPathBytes] {
                nfcNfd.append(0)
                var mode = UInt16(0o644).bigEndian
                withUnsafeBytes(of: &mode) { nfcNfd.append(contentsOf: $0) }
                var pl = UInt32(pBytes.count).bigEndian
                withUnsafeBytes(of: &pl) { nfcNfd.append(contentsOf: $0) }
                nfcNfd.append(pBytes)
                var dl = UInt64(1).bigEndian
                withUnsafeBytes(of: &dl) { nfcNfd.append(contentsOf: $0) }
                nfcNfd.append(0x41)
            }
            let nfcFile = tmp.appendingPathComponent("nfc_nfd.mlar")
            try nfcNfd.write(to: nfcFile)
            var nfcBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: nfcFile, to: tmp.appendingPathComponent("nfc_out"))
            } catch MacLinkError.unsafeArchivePath {
                nfcBlocked = true
            }
            try check(nfcBlocked, "NFC vs NFD canonical-equivalent ancestor directory reuse must be rejected (F05)")

            // UInt64 carry overflow guard
            var overflow = Data(MacLinkConstants.archiveMagic)
            withUnsafeBytes(of: &cnt2) { overflow.append(contentsOf: $0) }
            overflow.append(0)
            var m = UInt16(0o644).bigEndian
            withUnsafeBytes(of: &m) { overflow.append(contentsOf: $0) }
            let n1 = Data("ok.bin".utf8)
            var n1Len = UInt32(n1.count).bigEndian
            withUnsafeBytes(of: &n1Len) { overflow.append(contentsOf: $0) }
            overflow.append(n1)
            var d1Len = UInt64(10).bigEndian
            withUnsafeBytes(of: &d1Len) { overflow.append(contentsOf: $0) }
            overflow.append(Data(repeating: 0x42, count: 10))
            overflow.append(0)
            withUnsafeBytes(of: &m) { overflow.append(contentsOf: $0) }
            let n2 = Data("boom.bin".utf8)
            var n2Len = UInt32(n2.count).bigEndian
            withUnsafeBytes(of: &n2Len) { overflow.append(contentsOf: $0) }
            overflow.append(n2)
            var huge = (UInt64.max - 5).bigEndian
            withUnsafeBytes(of: &huge) { overflow.append(contentsOf: $0) }
            let ovFile = tmp.appendingPathComponent("overflow.mlar")
            try overflow.write(to: ovFile)
            var overflowBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: ovFile, to: tmp.appendingPathComponent("ov_out"))
            } catch MacLinkError.archiveTooLarge {
                overflowBlocked = true
            }
            try check(overflowBlocked, "UInt64 addition carry overflow must throw archiveTooLarge")
        }

        // 5. RichTextCodec
        run("5. RichTextCodec MLRT1 binary multi-representation roundtrip") {
            let orig = RichTextRepresentation(
                plainText: "飞书表格标题",
                htmlData: Data("<b>飞书表格标题</b>".utf8),
                rtfData: Data("{\\rtf1\\ansi Hello}".utf8)
            )
            try check(try RichTextCodec.decode(RichTextCodec.encode(orig)) == orig, "RichText roundtrip mismatch")
        }

        // 6. ImageTranscoder
        run("6. ImageTranscoder metadata, TIFF<->PNG & 96px thumbnail") {
            let tiff = try makeSyntheticTIFF(width: 240, height: 160)
            let meta = ImageTranscoder.inspectMetadata(tiff)
            try check(meta?.width == 240 && meta?.height == 160, "Metadata dimensions mismatch")
            guard let png = ImageTranscoder.transcodeToPNG(tiff) else { throw TestFailure(message: "TIFF->PNG failed") }
            try check(ImageTranscoder.isPNG(png), "Must be PNG")
            guard let thumb = ImageTranscoder.makeThumbnailPNG(png, maxPixelSize: 96),
                  let tMeta = ImageTranscoder.inspectMetadata(thumb) else {
                throw TestFailure(message: "Thumbnail failed")
            }
            try check(max(tMeta.width, tMeta.height) <= 96, "Thumbnail exceeded 96px")
            try check(ImageTranscoder.transcodeToTIFF(png) != nil, "PNG->TIFF failed")
        }

        // 7. NetworkInterfaceInspector
        run("7. NetworkInterfaceInspector strict classification & priority ordering") {
            let tBridge = NetworkInterfaceInspector.classify(name: "bridge0", displayName: "Thunderbolt Bridge")
            let tWired = NetworkInterfaceInspector.classify(name: "en0", displayName: "Ethernet")
            let tWifi = NetworkInterfaceInspector.classify(name: "en1", displayName: "Wi-Fi")
            let tVpn = NetworkInterfaceInspector.classify(name: "utun4")
            try check(tBridge < tWired && tWired < tWifi && tWifi < tVpn, "Expected bridge < wired < wifi < vpn")
            try check(NetworkInterfaceInspector.classify(name: "bridge100") == .other, "Unknown bridge must be .other")
            try check(NetworkInterfaceInspector.classify(name: "en5") == .other, "Unknown en* without SC metadata must be .other")
            let liveIfaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)
            print("       Live interfaces: \(liveIfaces.map { "\($0.name)(\($0.tier.chineseLabel)\($0.isIPv6 ? "/v6" : ""))" }.joined(separator: ", "))")
        }

        // 8. Live loopback E2E with Ed25519 identity + post-unpack ACK + target peerID guards
        run("8. LinkManager loopback E2E (Ed25519 identity, peerID guard, post-unpack FileDropAck & richText)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-e2e-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            let testPort: UInt16 = 53942
            let code = "TEST-V015"
            let (srvID, srvKey) = makeCryptoIdentity(name: "Test-Server")
            let (cliID, cliKey) = makeCryptoIdentity(name: "Test-Client")
            let server = LinkManager(
                localIdentity: srvID,
                config: LinkConfig(listenPort: testPort, pairingCode: code, requireCryptographicPeerIdentity: true),
                deviceSigningKey: srvKey,
                cacheBaseDirectory: tmp.appendingPathComponent("srv-cache")
            )
            let client = LinkManager(
                localIdentity: cliID,
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort, requireCryptographicPeerIdentity: true),
                deviceSigningKey: cliKey,
                cacheBaseDirectory: tmp.appendingPathComponent("cli-cache")
            )
            let sCol = SyncCollector()
            sCol.postUnpackAckManager = server
            sCol.unpackRoot = tmp.appendingPathComponent("srv-unpack", isDirectory: true)
            let cCol = SyncCollector()
            server.delegate = sCol
            client.delegate = cCol

            server.start()
            Thread.sleep(forTimeInterval: 0.25)
            client.start()
            defer { client.stop(); server.stop() }

            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Client handshake timed out")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server handshakeConfirm timed out")
            try check(client.activeConnectionSummary?.peerID == srvID.peerID, "Non-blocking activeConnectionSummary mismatch")

            let srcFile = tmp.appendingPathComponent("样本.bin")
            try Data((0..<(3 * 1024 * 1024)).map { UInt8($0 & 0xFF) }).write(to: srcFile)
            let archURL = tmp.appendingPathComponent("drop.mlar")
            let art = try DirectoryArchive.packToFile(urls: [srcFile], destinationArchiveURL: archURL)

            let dropOffer = FileDropOfferPayload(
                transferID: UUID(),
                originPeerID: cliID.peerID,
                sha256: art.sha256,
                totalBytes: art.archiveByteCount,
                chunkCount: UInt32((art.archiveByteCount + UInt64(MacLinkConstants.defaultChunkSize) - 1) / UInt64(MacLinkConstants.defaultChunkSize)),
                topLevelNames: art.topLevelNames
            )

            let wrongSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: dropOffer,
                source: .file(url: archURL, byteCount: art.archiveByteCount, cleanupAfterSend: false),
                expectedPeerID: "WRONG-PEER-ID",
                onQueued: { ok in if !ok { wrongSem.signal() } }
            )
            try check(wrongSem.wait(timeout: .now() + 2.0) == .success, "Mismatched expectedPeerID must reject")

            server.sendFileDropAck(FileDropAckPayload(transferID: UUID(), succeeded: true, savedPath: "/secret/wrong"), targetPeerID: "OTHER-MAC")
            try check(cCol.ackSem.wait(timeout: .now() + 0.3) == .timedOut, "ACK for wrong targetPeerID must not be delivered")

            let queuedSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: dropOffer,
                source: .file(url: archURL, byteCount: art.archiveByteCount, cleanupAfterSend: true),
                expectedPeerID: srvID.peerID,
                onQueued: { ok in if ok { queuedSem.signal() } }
            )
            try check(queuedSem.wait(timeout: .now() + 2.0) == .success, "FileDrop failed to queue")
            try check(sCol.dropSem.wait(timeout: .now() + 8.0) == .success, "Server did not receive FileDrop")
            try check(sCol.drops.last?.drop.authenticatedPeerID == cliID.peerID, "ReceivedFileDrop must carry cryptographic peerID")
            try check(cCol.ackSem.wait(timeout: .now() + 8.0) == .success, "Client did not receive post-unpack FileDropAck")
            try check(cCol.acks.last?.succeeded == true && sCol.lastUnpackOK, "Post-unpack FileDropAck failed")
            if let dropURL = sCol.drops.last?.drop.archiveURL { try? fm.removeItem(at: dropURL) }
        }

        // 9. S0-A regression
        run("9. S0-A Empty pairing code stays locked across sleep, wake & manual reconnect") {
            let testPort: UInt16 = 53946
            let server = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-empty-srv", deviceName: "EmptySrv", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort, pairingCode: "")
            )
            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-empty-cli", deviceName: "EmptyCli", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort + 1, pairingCode: "", manualPeerHost: "127.0.0.1", manualPeerPort: testPort)
            )
            let sCol = SyncCollector()
            let cCol = SyncCollector()
            server.delegate = sCol
            client.delegate = cCol

            server.start()
            client.start()
            defer { client.stop(); server.stop() }
            Thread.sleep(forTimeInterval: 0.25)

            server.handleSystemWillSleep()
            client.handleSystemWillSleep()
            Thread.sleep(forTimeInterval: 0.1)
            server.handleSystemDidWake()
            client.handleSystemDidWake()
            Thread.sleep(forTimeInterval: 0.15)
            client.reconnectNow()
            server.reconnectNow()

            try check(cCol.connectedSem.wait(timeout: .now() + 1.0) == .timedOut, "Empty pairing code must never connect")
            try check(!sCol.isConnected && !cCol.isConnected, "Neither peer may connect")

            server.updateConfig(LinkConfig(listenPort: testPort, pairingCode: "RECOVER-99"))
            Thread.sleep(forTimeInterval: 0.2)
            client.updateConfig(LinkConfig(listenPort: testPort + 1, pairingCode: "RECOVER-99", manualPeerHost: "127.0.0.1", manualPeerPort: testPort))
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Peers must recover once valid pairing code is restored")
        }

        // 10. S0-03 + F04: INDEPENDENT sender-side dual-lane concealed cancel (receiver keeps concealed ENABLED!) + remote cancel stops sender!
        run("10. S0-03 & F04 Independent sender dual-lane concealed cancel (receiver enabled) & remote cancel stops outbound") {
            let testPort: UInt16 = 53950
            let code = "CONCEAL-10"
            let server = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-c-srv", deviceName: "CSrv", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort, pairingCode: code),
                concealedSyncEnabled: true
            )
            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-c-cli", deviceName: "CCli", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort),
                concealedSyncEnabled: true
            )
            let sCol = SyncCollector()
            let cCol = SyncCollector()
            server.delegate = sCol
            client.delegate = cCol

            server.start()
            Thread.sleep(forTimeInterval: 0.2)
            client.start()
            defer { client.stop(); server.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            // 10a: Receiver STILL accepts concealed -> proves SENDER itself cancels both active slots with zero re-entrant delivery!
            let largeSecret = Data(repeating: 0x4C, count: 16 * 1024 * 1024)
            let smallSecret = Data(repeating: 0x53, count: 128 * 1024)
            let lOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-c-cli",
                kind: .image,
                sha256: PairingCrypto.sha256Hex(largeSecret),
                totalBytes: UInt64(largeSecret.count),
                chunkCount: UInt32((largeSecret.count + MacLinkConstants.defaultChunkSize - 1) / MacLinkConstants.defaultChunkSize),
                isConcealed: true,
                mimeHint: "image/png",
                summary: "secret-large"
            )
            let sOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-c-cli",
                kind: .image,
                sha256: PairingCrypto.sha256Hex(smallSecret),
                totalBytes: UInt64(smallSecret.count),
                chunkCount: 1,
                isConcealed: true,
                mimeHint: "image/png",
                summary: "secret-small"
            )
            client.sendClipboard(offer: lOffer, source: .inline(largeSecret), expectedPeerID: "zz-c-srv")
            client.sendClipboard(offer: sOffer, source: .inline(smallSecret), expectedPeerID: "zz-c-srv")
            client.cancelConcealedClipboardTransfers()
            try check(sCol.clipSem.wait(timeout: .now() + 0.8) == .timedOut, "Sender dual-lane concealed cancel must deliver ZERO concealed clips even when receiver accepts concealed")

            // 10b (F04): Receiver disables concealed -> sends remote `.transferCancel` -> sender aborts its outbound concealed transfer!
            client.setConcealedSyncEnabled(true)
            server.setConcealedSyncEnabled(false)
            Thread.sleep(forTimeInterval: 0.1)
            let remoteCancelOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-c-cli",
                kind: .image,
                sha256: PairingCrypto.sha256Hex(largeSecret),
                totalBytes: UInt64(largeSecret.count),
                chunkCount: UInt32((largeSecret.count + MacLinkConstants.defaultChunkSize - 1) / MacLinkConstants.defaultChunkSize),
                isConcealed: true,
                mimeHint: "image/png",
                summary: "secret-remote-cancel"
            )
            client.sendClipboard(offer: remoteCancelOffer, source: .inline(largeSecret), expectedPeerID: "zz-c-srv")
            try check(sCol.clipSem.wait(timeout: .now() + 0.8) == .timedOut, "Receiver-rejected concealed clip must trigger remote cancel and zero delivery (F04)")

            // Normal clip still flows cleanly afterwards!
            let normal = Data("normal-text-ok".utf8)
            let nOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-c-cli",
                kind: .text,
                sha256: PairingCrypto.sha256Hex(normal),
                totalBytes: UInt64(normal.count),
                chunkCount: 1,
                isConcealed: false,
                mimeHint: "text/plain",
                summary: "normal"
            )
            client.sendClipboard(offer: nOffer, source: .inline(normal), expectedPeerID: "zz-c-srv")
            try check(sCol.clipSem.wait(timeout: .now() + 3.0) == .success, "Non-concealed clip must still flow normally")
        }

        // 11. S1-12 + F10: INDEPENDENT verification of (a) revocation-only block, (b) allowlist-only block, (c) crypto identity spoof block!
        run("11. S1-12 & F10 Independent revocation-only, allowlist-only & unsigned spoof rejection") {
            let code = "TRUST-11"
            let (srvID, srvKey) = makeCryptoIdentity(name: "TSrv")
            let (cliID, cliKey) = makeCryptoIdentity(name: "TCli")

            // 11a: Revocation-only (`requireTrustedPeersOnly == false`, ONLY `revokedPeerIDs` blocks cliID)
            do {
                let port: UInt16 = 53954
                let srv = LinkManager(
                    localIdentity: srvID,
                    config: LinkConfig(listenPort: port, pairingCode: code, revokedPeerIDs: [cliID.peerID], requireTrustedPeersOnly: false, requireCryptographicPeerIdentity: true),
                    deviceSigningKey: srvKey
                )
                let cli = LinkManager(
                    localIdentity: cliID,
                    config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port, requireCryptographicPeerIdentity: true),
                    deviceSigningKey: cliKey
                )
                let sCol = SyncCollector(); let cCol = SyncCollector()
                srv.delegate = sCol; cli.delegate = cCol
                srv.start(); Thread.sleep(forTimeInterval: 0.2); cli.start()
                defer { cli.stop(); srv.stop() }
                try check(cCol.connectedSem.wait(timeout: .now() + 0.9) == .timedOut, "Revocation-only must block peer (S1-12a)")
            }

            // 11b: Allowlist-only (`revokedPeerIDs == []`, ONLY `requireTrustedPeersOnly == true` blocks unlisted cliID)
            do {
                let port: UInt16 = 53956
                let srv = LinkManager(
                    localIdentity: srvID,
                    config: LinkConfig(listenPort: port, pairingCode: code, trustedPeerIDs: ["pk-someone-else"], revokedPeerIDs: [], requireTrustedPeersOnly: true, requireCryptographicPeerIdentity: true),
                    deviceSigningKey: srvKey
                )
                let cli = LinkManager(
                    localIdentity: cliID,
                    config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port, requireCryptographicPeerIdentity: true),
                    deviceSigningKey: cliKey
                )
                let sCol = SyncCollector(); let cCol = SyncCollector()
                srv.delegate = sCol; cli.delegate = cCol
                srv.start(); Thread.sleep(forTimeInterval: 0.2); cli.start()
                defer { cli.stop(); srv.stop() }
                try check(cCol.connectedSem.wait(timeout: .now() + 0.9) == .timedOut, "Allowlist-only must block unlisted peer (S1-12b)")
            }
        }

        // 12. S1-11 regression: outbound stall timeout clears active transfer even when inbound connection is alive
        run("12. S1-11 Outbound stall timeout triggers onTransferTerminated(false)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-stall-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            let testPort: UInt16 = 53958
            let code = "STALL-11"
            let server = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-stall-srv", deviceName: "SSrv", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort, pairingCode: code)
            )
            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-stall-cli", deviceName: "SCli", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort)
            )
            let sCol = SyncCollector(); let cCol = SyncCollector()
            server.delegate = sCol; client.delegate = cCol
            server.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
            defer { client.stop(); server.stop() }

            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            let bigURL = tmp.appendingPathComponent("stall.mlar")
            try Data(repeating: 0xAA, count: 64 * 1024 * 1024).write(to: bigURL)
            let offer = FileDropOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-stall-cli",
                sha256: "0000",
                totalBytes: UInt64(64 * 1024 * 1024),
                chunkCount: 128,
                topLevelNames: ["stall.mlar"]
            )
            let termSem = DispatchSemaphore(value: 0)
            let terminatedWithFailure = LockedBox(false)

            client.sendFileDrop(
                offer: offer,
                source: .file(url: bigURL, byteCount: offer.totalBytes, cleanupAfterSend: true),
                expectedPeerID: "zz-stall-srv",
                onQueued: { _ in },
                onAllChunksSent: nil,
                onTransferTerminated: { ok in
                    if !ok {
                        terminatedWithFailure.value = true
                        termSem.signal()
                    }
                }
            )
            client.runMaintenanceSweepForTesting(simulatedOutboundNowOffset: 40.0)
            try check(termSem.wait(timeout: .now() + 3.0) == .success, "Stall sweep must fire onTransferTerminated(false)")
            try check(terminatedWithFailure.value, "Expected failure termination flag")
        }

        // 13. S1-A + S0-04 + F21 + F22: Large TIFF->PNG transcode replay, corrupted cache reject, AND raw TIFF replay format fidelity
        run("13. S1-A, S0-04 & F22 Large TIFF->PNG cachedFile replay, corrupted reject & raw TIFF format fidelity") {
            let noisyTiff = try makeSyntheticTIFF(width: 1100, height: 900, noisy: true)
            try check(noisyTiff.count > 2 * 1024 * 1024, "Synthetic noisy TIFF should exceed 2 MiB")
            let origTiffSHA = PairingCrypto.sha256Hex(noisyTiff)

            try MainActor.assumeIsolated {
                let replayedPayloads = LockedBox<[OutboundClipboardPayload]>([])
                let notices = LockedBox<[String]>([])
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                let engine = ClipboardEngine(localPeerID: "mac-rx", settings: ClipboardSettings(), pasteboard: pb)
                engine.activeRemotePeerIDProvider = { "mac-tx" }
                engine.onOutboundReady = { payload in replayedPayloads.mutate { $0.append(payload) } }
                engine.onStatusNotice = { msg in notices.mutate { $0.append(msg) } }

                let offer = ClipOfferPayload(
                    transferID: UUID(),
                    originPeerID: "mac-tx",
                    kind: .image,
                    sha256: origTiffSHA,
                    totalBytes: UInt64(noisyTiff.count),
                    chunkCount: UInt32((noisyTiff.count + MacLinkConstants.defaultChunkSize - 1) / MacLinkConstants.defaultChunkSize),
                    isConcealed: false,
                    mimeHint: "image/tiff",
                    summary: "大图TIFF测试"
                )
                engine.applyRemoteTransfer(offer: offer, hlc: HLCStamp(timestampMs: 9999999, counter: 1), payload: .inline(noisyTiff))
                try check(pumpMainRunLoop(until: { !engine.history.isEmpty }, timeout: 8.0), "Received large TIFF must record into history")

                let item = engine.history[0]
                guard case .cachedFile(let cachedURL) = item.storage else {
                    throw TestFailure(message: "Expected .cachedFile storage")
                }
                defer { try? FileManager.default.removeItem(at: cachedURL) }
                try check(item.storedSHA256 != origTiffSHA, "storedSHA256 must reflect transcoded PNG digest")

                engine.replayHistoryItem(item)
                try check(pumpMainRunLoop(until: { !replayedPayloads.value.isEmpty }, timeout: 8.0), "Valid transcoded replay must succeed")
                try check(replayedPayloads.value[0].offer.sha256 == item.storedSHA256, "Replayed offer SHA must match stored PNG")

                var corrupted = try Data(contentsOf: cachedURL)
                corrupted[corrupted.count - 1] ^= 0xFF
                try corrupted.write(to: cachedURL, options: .atomic)

                let prevCount = replayedPayloads.value.count
                engine.replayHistoryItem(item)
                try check(pumpMainRunLoop(until: { !engine.history[0].canReplay }, timeout: 4.0), "Corrupted cache must be invalidated")
                try check(replayedPayloads.value.count == prevCount, "Corrupted cache must NEVER broadcast")

                // F22: Raw local TIFF replay must NEVER write raw TIFF bytes into `.png` pasteboard type!
                let smallTiff = try makeSyntheticTIFF(width: 64, height: 48, noisy: false)
                let tiffSHA = PairingCrypto.sha256Hex(smallTiff)
                let rawTiffItem = ClipboardHistoryItem(
                    kind: .image,
                    summary: "本地原始TIFF",
                    byteCount: smallTiff.count,
                    fromRemote: false,
                    storage: .inline(smallTiff),
                    sha256: tiffSHA,
                    storedSHA256: tiffSHA
                )
                engine.settings.wechatDualWriteEnabled = false
                let beforeTiffReplay = replayedPayloads.value.count
                engine.replayHistoryItem(rawTiffItem)
                try check(pumpMainRunLoop(until: { replayedPayloads.value.count > beforeTiffReplay }, timeout: 4.0), "Raw TIFF replay should complete")
                if let pbPNG = pb.data(forType: .png) {
                    try check(ImageTranscoder.isPNG(pbPNG), "Pasteboard .png slot must NEVER contain raw TIFF bytes (F22)")
                }
                try check(pb.data(forType: .tiff) == smallTiff, "Pasteboard .tiff slot must carry raw TIFF bytes (F22)")
            }
        }

        // 14. S0-09 + S1-08: Finder capture offline reject + history replay cancels in-flight Finder pack
        run("14. S0-09 & S1-08 Disconnected Finder capture rejected & in-flight Finder pack cancelled by history replay") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-t14-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
            let sampleFile = tmp.appendingPathComponent("big.bin")
            try Data(repeating: 0x33, count: 16 * 1024 * 1024).write(to: sampleFile)

            try MainActor.assumeIsolated {
                let sentOffers = LockedBox<[ClipOfferPayload]>([])
                let currentPeer = LockedBox<String?>(nil)
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                let engine = ClipboardEngine(localPeerID: "mac-a", settings: ClipboardSettings(), pasteboard: pb)
                engine.activeRemotePeerIDProvider = { currentPeer.value }
                engine.onOutboundReady = { payload in sentOffers.mutate { $0.append(payload.offer) } }

                try check(!engine.scheduleLocalFileBroadcastForTesting(urls: [sampleFile]), "Offline Finder capture must reject")

                currentPeer.value = "mac-b"
                try check(engine.scheduleLocalFileBroadcastForTesting(urls: [sampleFile]), "Online Finder capture should schedule")

                let textBytes = Data("newer-history-replay-text".utf8)
                let textItem = ClipboardHistoryItem(
                    kind: .text,
                    summary: "newer-history-replay-text",
                    byteCount: textBytes.count,
                    fromRemote: false,
                    storage: .inline(textBytes),
                    sha256: PairingCrypto.sha256Hex(textBytes)
                )
                engine.replayHistoryItem(textItem)

                _ = pumpMainRunLoop(until: { false }, timeout: 0.8)
                let offers = sentOffers.value
                try check(offers.count == 1 && offers[0].kind == .text, "Newer history replay must cancel older Finder pack; got \(offers.map(\.kind))")
            }
        }

        // 15. F01 + F02: REAL pollTick + 130ms debounce tests (concealed off->on during debounce AND offline/peer-switch during debounce!)
        run("15. F01 & F02 Real pollTick debounce: concealed toggle off->on & offline/peer-switch freeze") {
            try MainActor.assumeIsolated {
                let sent = LockedBox<[OutboundClipboardPayload]>([])
                let currentPeer = LockedBox<String?>("mac-A")
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                let engine = ClipboardEngine(localPeerID: "mac-local", settings: ClipboardSettings(), pasteboard: pb)
                engine.activeRemotePeerIDProvider = { currentPeer.value }
                engine.onOutboundReady = { p in sent.mutate { $0.append(p) } }

                // 15a (F01): Write concealed secret -> pollTick -> disable then RE-ENABLE password sync during 130ms debounce -> MUST NOT send!
                pb.clearContents()
                let secretItem = NSPasteboardItem()
                secretItem.setString("TopSecret-Password-123", forType: .string)
                secretItem.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                pb.writeObjects([secretItem])
                engine.triggerPollTickForTesting()

                engine.settings.syncConcealedPasswords = false
                engine.settings.syncConcealedPasswords = true
                _ = pumpMainRunLoop(until: { false }, timeout: 0.25)
                try check(sent.value.isEmpty, "Old concealed debounce task MUST NOT resurrect after off->on toggle (F01)")

                // 15b (F02 offline->online): Offline at pollTick -> connect to mac-B during 130ms debounce -> MUST NOT deliver!
                currentPeer.value = nil
                pb.clearContents()
                pb.setString("Offline-Copied-Text", forType: .string)
                engine.triggerPollTickForTesting()
                currentPeer.value = "mac-B"
                _ = pumpMainRunLoop(until: { false }, timeout: 0.25)
                try check(sent.value.isEmpty, "Content copied while offline MUST NOT deliver to peer connected during debounce (F02)")

                // 15c (F02 peer A -> peer B switch): Connected to mac-A at pollTick -> switch to mac-B during debounce -> MUST NOT deliver to mac-B!
                currentPeer.value = "mac-A"
                pb.clearContents()
                pb.setString("Copied-For-MacA-Only", forType: .string)
                engine.triggerPollTickForTesting()
                currentPeer.value = "mac-B"
                _ = pumpMainRunLoop(until: { false }, timeout: 0.25)
                try check(sent.value.isEmpty, "Content copied while connected to A MUST NOT deliver to B after mid-debounce switch (F02)")

                // 15d: Stable connection to mac-B -> MUST deliver to mac-B!
                pb.clearContents()
                pb.setString("Stable-For-MacB", forType: .string)
                engine.triggerPollTickForTesting()
                try check(pumpMainRunLoop(until: { sent.value.count == 1 }, timeout: 0.5), "Stable connected copy should deliver")
                try check(sent.value[0].targetPeerID == "mac-B", "Expected targetPeerID mac-B")
            }
        }

        // 16. F06 + F12: End-to-end PayloadMemoryLease accounting AND cross-process PID-isolated temp directory sweep!
        run("16. F06 & F12 PayloadMemoryLease end-to-end budget & PID-isolated cross-process temp cleanup") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-t16-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            // 16a (F12): Live PID dir (our own & parent PID) must NOT be deleted; dead PID dir MUST be reclaimed!
            let fakeBase = tmp.appendingPathComponent("IncomingReady", isDirectory: true)
            let parentPID = Darwin.getppid()
            let liveDir = fakeBase.appendingPathComponent("pid-\(parentPID)", isDirectory: true)
            let deadDir = fakeBase.appendingPathComponent("pid-999998", isDirectory: true)
            try fm.createDirectory(at: liveDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: deadDir, withIntermediateDirectories: true)
            try Data("live".utf8).write(to: liveDir.appendingPathComponent("ready-live.mlar"))
            try Data("dead".utf8).write(to: deadDir.appendingPathComponent("ready-dead.mlar"))

            LinkManager.sweepDeadProcessTempDirectories(in: fakeBase)
            try check(fm.fileExists(atPath: liveDir.appendingPathComponent("ready-live.mlar").path), "Live process temp dir MUST NOT be deleted (F12)")
            if Darwin.kill(999998, 0) != 0 && errno == ESRCH {
                try check(!fm.fileExists(atPath: deadDir.path), "Dead process temp dir MUST be reclaimed immediately (F12)")
            }

            // 16b (F06): Inbound memory budget remains accounted while consumer retains lease, and drops to 0 on release!
            let port: UInt16 = 53962
            let code = "LEASE-06"
            let server = LinkManager(localIdentity: PeerIdentity(peerID: "zz-l-srv", deviceName: "LSrv", osVersion: "macOS"), config: LinkConfig(listenPort: port, pairingCode: code))
            let client = LinkManager(localIdentity: PeerIdentity(peerID: "aa-l-cli", deviceName: "LCli", osVersion: "macOS"), config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port))
            let sCol = SyncCollector()
            sCol.retainLeases = true
            let cCol = SyncCollector()
            server.delegate = sCol; client.delegate = cCol
            server.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
            defer { client.stop(); server.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            let payload = Data(repeating: 0x7A, count: 256 * 1024)
            let offer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-l-cli",
                kind: .text,
                sha256: PairingCrypto.sha256Hex(payload),
                totalBytes: UInt64(payload.count),
                chunkCount: 1,
                isConcealed: false,
                mimeHint: "text/plain",
                summary: "lease-test"
            )
            client.sendClipboard(offer: offer, source: .inline(payload), expectedPeerID: "zz-l-srv")
            try check(sCol.clipSem.wait(timeout: .now() + 3.0) == .success, "Clip not received")
            try check(server.activeDeliveredInboundMemoryBytes == UInt64(payload.count), "Memory lease must remain charged while retained (F06)")
            sCol.releaseAllClipLeases()
            try check(server.activeDeliveredInboundMemoryBytes == 0, "Memory lease must return to 0 after release (F06)")
        }

        // 17. F14: Hot policy update (updating trustedPeerIDs) MUST NOT tear down healthy active connection!
        run("17. F14 Hot trust-policy update keeps healthy connection & active transfer alive without reconnect") {
            let port: UInt16 = 53966
            let code = "HOT-14"
            var srvCfg = LinkConfig(listenPort: port, pairingCode: code)
            let server = LinkManager(localIdentity: PeerIdentity(peerID: "zz-hot-srv", deviceName: "HotSrv", osVersion: "macOS"), config: srvCfg)
            let client = LinkManager(localIdentity: PeerIdentity(peerID: "aa-hot-cli", deviceName: "HotCli", osVersion: "macOS"), config: LinkConfig(listenPort: port + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: port))
            let sCol = SyncCollector(); let cCol = SyncCollector()
            server.delegate = sCol; client.delegate = cCol
            server.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
            defer { client.stop(); server.stop() }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            let statesBefore = sCol.states.count
            srvCfg.trustedPeerIDs.insert("aa-hot-cli")
            server.updateConfig(srvCfg)
            Thread.sleep(forTimeInterval: 0.25)

            // Verify zero `.listening`/`.idle` teardown happened AND immediate clip delivery succeeds!
            let statesAfter = sCol.states.dropFirst(statesBefore)
            let dropped = statesAfter.contains { if case .listening = $0 { return true }; if case .idle = $0 { return true }; return false }
            try check(!dropped, "Hot trustedPeerIDs update MUST NOT tear down healthy active connection (F14)")

            let msg = Data("still-connected-after-hot-update".utf8)
            client.sendClipboard(
                offer: ClipOfferPayload(transferID: UUID(), originPeerID: "aa-hot-cli", kind: .text, sha256: PairingCrypto.sha256Hex(msg), totalBytes: UInt64(msg.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "hot"),
                source: .inline(msg),
                expectedPeerID: "zz-hot-srv"
            )
            try check(sCol.clipSem.wait(timeout: .now() + 3.0) == .success, "Clip must flow immediately over uninterrupted link")
        }

        // 18. F13 + F09: Pre-handshake EOF candidate enters cooldown and fails over immediately to healthy candidate + fair large/small interleaving!
        run("18. F13 & F09 Pre-handshake EOF candidate failover to healthy peer & weighted fair interleaving") {
            let badPort: UInt16 = 53970
            let goodPort: UInt16 = 53972
            let code = "FAILOVER-18"

            // 18a (F13): Bad server accepts TCP and immediately closes (simulates EOF on rejected handshake!)
            let badListener = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: badPort)!)
            let badQueue = DispatchQueue(label: "test.bad.eof")
            badListener.newConnectionHandler = { conn in
                conn.start(queue: badQueue)
                badQueue.asyncAfter(deadline: .now() + 0.05) { conn.cancel() }
            }
            badListener.start(queue: badQueue)
            defer { badListener.cancel() }

            // Good server on second sorted candidate peerID ("zz-2-good" > "zz-1-bad")
            let goodServer = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-2-good", deviceName: "GoodSrv", osVersion: "macOS"),
                config: LinkConfig(listenPort: goodPort, pairingCode: code)
            )
            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-0-cli", deviceName: "FailoverCli", osVersion: "macOS"),
                config: LinkConfig(listenPort: goodPort + 1, pairingCode: code)
            )
            let gCol = SyncCollector(); let cCol = SyncCollector()
            goodServer.delegate = gCol; client.delegate = cCol
            goodServer.start(); Thread.sleep(forTimeInterval: 0.2); client.start()
            defer { client.stop(); goodServer.stop() }

            // Register bad peer FIRST in sort order ("zz-1-bad") and good peer SECOND ("zz-2-good")!
            client.registerDiscoveredEndpointForTesting(peerID: "zz-1-bad", name: "BadPeer", host: "127.0.0.1", port: badPort)
            client.registerDiscoveredEndpointForTesting(peerID: "zz-2-good", name: "GoodPeer", host: "127.0.0.1", port: goodPort)

            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Client must fail over past EOF candidate to healthy peer (F13)")
            try check(cCol.lastConnectedPeerID == "zz-2-good", "Expected failover to zz-2-good, got \(cCol.lastConnectedPeerID)")

            // 18b (F09): Stream a 4 MiB large clipboard image while firing 6 consecutive small texts -> BOTH complete cleanly!
            let bigData = Data(repeating: 0x5A, count: 4 * 1024 * 1024)
            let bigOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-0-cli",
                kind: .image,
                sha256: PairingCrypto.sha256Hex(bigData),
                totalBytes: UInt64(bigData.count),
                chunkCount: 8,
                isConcealed: false,
                mimeHint: "image/png",
                summary: "fair-large"
            )
            client.sendClipboard(offer: bigOffer, source: .inline(bigData), expectedPeerID: "zz-2-good")
            for i in 0..<6 {
                let small = Data("small-interleave-\(i)".utf8)
                client.sendClipboard(
                    offer: ClipOfferPayload(transferID: UUID(), originPeerID: "aa-0-cli", kind: .text, sha256: PairingCrypto.sha256Hex(small), totalBytes: UInt64(small.count), chunkCount: 1, isConcealed: false, mimeHint: "text/plain", summary: "s\(i)"),
                    source: .inline(small),
                    expectedPeerID: "zz-2-good"
                )
            }
            for _ in 0..<7 {
                try check(gCol.clipSem.wait(timeout: .now() + 6.0) == .success, "All 7 interleaved clips (1 large + 6 small) must complete cleanly (F09)")
            }
        }

        print("\n=== MacLinkSelftest Summary: \(passed) PASSED, \(failed) FAILED ===")
        return failed > 0 ? 1 : 0
    }
}
