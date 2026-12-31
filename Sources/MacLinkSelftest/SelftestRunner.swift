// MacLinkAll - Zero-Dependency Self-Test & Real Cross-Mac Streaming Benchmark Suite (v0.1.4)
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import CoreGraphics
import Darwin
import Foundation
import ImageIO
import MacLinkClipboard
import MacLinkContinuity
import MacLinkNetwork
import MacLinkProtocol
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
    private var _lastRTT: Double?
    private var _lastInterface = ""
    private var _lastTier: LinkTier = .other
    /// If true, sends ACK only AFTER full SHA-256 + streaming disk unpack (matches production AppController!)
    var postUnpackAckManager: LinkManager?
    var unpackRoot: URL?
    var lastUnpackOK: Bool { lock.withLock { _lastUnpackOK } }
    private var _lastUnpackOK = false

    var clips: [(transfer: ReceivedClipboardTransfer, receivedAt: Date)] { lock.withLock { _clips } }
    var drops: [(drop: ReceivedFileDrop, receivedAt: Date)] { lock.withLock { _drops } }
    var acks: [FileDropAckPayload] { lock.withLock { _acks } }
    var states: [ConnectionState] { lock.withLock { _states } }
    var isConnected: Bool { lock.withLock { _connected } }
    var lastRTT: Double? { lock.withLock { _lastRTT } }
    var lastInterface: String { lock.withLock { _lastInterface } }
    var lastTier: LinkTier { lock.withLock { _lastTier } }

    func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState) {
        lock.withLock { _states.append(state) }
        if case .connected(_, _, let iface, let tier, let rtt) = state {
            let signal = lock.withLock { () -> Bool in
                let was = _connected
                _connected = true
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
        // Pseudo-random pixels so PNG output exceeds 2 MiB when large dimensions are used (exercises .cachedFile!)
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
        // S2 fix: single exit point AFTER all `defer` blocks in helper functions have cleaned up temp dirs!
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

    private static func runStreamBenchClient(host: String, port: UInt16, code: String, sizeMB: Int, pinnedInterface: String?) -> Int32 {
        let fm = FileManager.default
        let tmpDir = fm.temporaryDirectory.appendingPathComponent("mla-stream-src-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tmpDir) }
        try! fm.createDirectory(at: tmpDir.appendingPathComponent("大文件压测包/空目录"), withIntermediateDirectories: true)

        let bigFile = tmpDir.appendingPathComponent("大文件压测包/payload-\(sizeMB)MB.bin")
        fm.createFile(atPath: bigFile.path, contents: nil)
        let fh = try! FileHandle(forWritingTo: bigFile)
        var oneMB = Data(count: 1024 * 1024)
        oneMB.withUnsafeMutableBytes { buf in
            let p = buf.bindMemory(to: UInt8.self)
            for i in 0..<(1024 * 1024) { p[i] = UInt8((i &* 13 &+ 7) & 0xFF) }
        }
        for _ in 0..<sizeMB {
            autoreleasepool { try! fh.write(contentsOf: oneMB) }
        }
        try! fh.close()

        let archiveURL = tmpDir.appendingPathComponent("packed.mlar")
        let tPack = Date()
        let artifact = try! DirectoryArchive.packToFile(urls: [tmpDir.appendingPathComponent("大文件压测包")], destinationArchiveURL: archiveURL)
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

        // Fire concurrent short text AFTER large file starts streaming to prove true chunk-boundary interleaving!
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

        // 2. Crypto handshake, empty-code reject (S0-A), wrong-code reject, tamper & replay defense
        run("2. PairingCrypto handshake, empty-code reject (S0-A), wrong-code reject, tamper & replay defense") {
            let idA = PeerIdentity(peerID: "peer-A", deviceName: "MacBook Pro", osVersion: "15.8.1")
            let idB = PeerIdentity(peerID: "peer-B", deviceName: "Mac mini", osVersion: "27.3.1")

            var emptyRejected = false
            do { _ = try PairingCrypto.makeClientInit(identity: idA, pairingCode: "") } catch MacLinkError.authenticationFailed { emptyRejected = true }
            try check(emptyRejected, "Empty pairing code must be rejected by makeClientInit (S0-A)")

            var whitespaceRejected = false
            do { _ = try PairingCrypto.makeClientInit(identity: idA, pairingCode: "   \t\n") } catch MacLinkError.authenticationFailed { whitespaceRejected = true }
            try check(whitespaceRejected, "Whitespace-only pairing code must be rejected (S0-A)")

            let code = "M4CL-9K2P"
            let (initMsg, privA) = try PairingCrypto.makeClientInit(identity: idA, pairingCode: code)

            var serverEmptyRejected = false
            do { _ = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: idB, pairingCode: "") } catch MacLinkError.authenticationFailed { serverEmptyRejected = true }
            try check(serverEmptyRejected, "Empty pairing code must be rejected by acceptClientInit (S0-A)")

            var wrongRejected = false
            do { _ = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: idB, pairingCode: "WRONG") } catch MacLinkError.authenticationFailed { wrongRejected = true }
            try check(wrongRejected, "Wrong pairing code must fail")

            let (acceptMsg, serverSession) = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: idB, pairingCode: code)
            let clientSession = try PairingCrypto.finalizeClient(acceptMsg: acceptMsg, clientPrivateKey: privA, clientNonce: initMsg.clientNonce, pairingCode: code)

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

        // 3. LoopGuard: anti-loop + intentional local A->B->A repeat copy + multi-hash echo guard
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
            try check(!g.shouldInspectLocalChange(changeCount: 11), "Expected changeCount after remote write must skip")
            try check(!g.shouldBroadcastLocalContent(sha256: "hash-tiff"), "Original TIFF hash must not bounce back")
            try check(!g.shouldBroadcastLocalContent(sha256: "hash-png"), "Transcoded PNG hash must not bounce back")

            let hlc1 = HLCStamp(timestampMs: 1000, counter: 1)
            try check(!g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "local-mac", hlc: hlc1, sha256: "x"), "Self origin must reject")
            try check(g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "remote-mac", hlc: hlc1, sha256: "x"), "Fresh remote must accept")
            try check(!g.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "remote-mac", hlc: hlc1, sha256: "y"), "Stale HLC must reject")
        }

        // 4. Streaming MLAR1: nested Unicode, read-only dir, file & directory Unicode/case collision (openat/mkdirat), UInt64 overflow
        run("4. Streaming DirectoryArchive (openat/mkdirat file+dir collision guard, read-only dir & UInt64 carry overflow)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("maclink-t4-\(UUID().uuidString)", isDirectory: true)
            defer {
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("测试文件夹/只读目录").path)
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("out1/测试文件夹/只读目录").path)
                try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmp.appendingPathComponent("out1-2/测试文件夹/只读目录").path)
                try? fm.removeItem(at: tmp)
            }

            let srcFolder = tmp.appendingPathComponent("测试文件夹", isDirectory: true)
            let emptyDir = srcFolder.appendingPathComponent("空子目录", isDirectory: true)
            let roDir = srcFolder.appendingPathComponent("只读目录", isDirectory: true)
            try fm.createDirectory(at: emptyDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: roDir, withIntermediateDirectories: true)

            let payload = Data("MacLinkAll 流式归档与只读目录权限测试 🚀".utf8)
            try payload.write(to: roDir.appendingPathComponent("文档.txt"))
            try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: roDir.path)

            let topSymlink = tmp.appendingPathComponent("top_evil_link")
            try? fm.createSymbolicLink(atPath: topSymlink.path, withDestinationPath: "/etc/hosts")

            let archiveFile = tmp.appendingPathComponent("stream.mlar")
            let art = try DirectoryArchive.packToFile(urls: [topSymlink, srcFolder], destinationArchiveURL: archiveFile)
            try check(art.topLevelNames == ["测试文件夹"], "Symlink must be excluded from topLevelNames")

            let dest = tmp.appendingPathComponent("out1", isDirectory: true)
            let res1 = try DirectoryArchive.unpackFromFile(archiveURL: archiveFile, expectedSHA256: art.sha256, to: dest)
            let res2 = try DirectoryArchive.unpackFromFile(archiveURL: archiveFile, expectedSHA256: art.sha256, to: dest)
            try check(res1[0].path != res2[0].path, "Second unpack must not overwrite first")
            try check(try Data(contentsOf: res1[0].appendingPathComponent("只读目录/文档.txt")) == payload, "Read-only dir child mismatch")

            // Test S0-08 (file collision): craft malicious archive with case-colliding entries "Readme.md" and "readme.md"
            var collide = Data(MacLinkConstants.archiveMagic)
            var cnt2 = UInt32(2).bigEndian
            withUnsafeBytes(of: &cnt2) { collide.append(contentsOf: $0) }
            for name in ["Readme.md", "readme.md"] {
                collide.append(0)
                var mode = UInt16(0o644).bigEndian
                withUnsafeBytes(of: &mode) { collide.append(contentsOf: $0) }
                let pb = Data(name.utf8)
                var pl = UInt32(pb.count).bigEndian
                withUnsafeBytes(of: &pl) { collide.append(contentsOf: $0) }
                collide.append(pb)
                var dl = UInt64(1).bigEndian
                withUnsafeBytes(of: &dl) { collide.append(contentsOf: $0) }
                collide.append(0x41)
            }
            let colFile = tmp.appendingPathComponent("collide.mlar")
            try collide.write(to: colFile)
            var caseBlocked = false
            do {
                _ = try DirectoryArchive.unpackFromFile(archiveURL: colFile, to: tmp.appendingPathComponent("col_out"))
            } catch MacLinkError.unsafeArchivePath {
                caseBlocked = true
            }
            try check(caseBlocked, "Case-colliding archive file entries must be rejected (S0-08)")

            // Test S0-08 (APFS Unicode case-folding directory collision: σ vs ς — passes Swift lowercased(), caught by kernel mkdirat EEXIST!)
            var dirCollide = Data(MacLinkConstants.archiveMagic)
            withUnsafeBytes(of: &cnt2) { dirCollide.append(contentsOf: $0) }
            for dirName in ["dir_\u{03C3}", "dir_\u{03C2}"] {
                dirCollide.append(1) // directory
                var mode = UInt16(0o755).bigEndian
                withUnsafeBytes(of: &mode) { dirCollide.append(contentsOf: $0) }
                let pb = Data(dirName.utf8)
                var pl = UInt32(pb.count).bigEndian
                withUnsafeBytes(of: &pl) { dirCollide.append(contentsOf: $0) }
                dirCollide.append(pb)
                var dl = UInt64(0).bigEndian
                withUnsafeBytes(of: &dl) { dirCollide.append(contentsOf: $0) }
            }
            let dirColFile = tmp.appendingPathComponent("dir_collide.mlar")
            try dirCollide.write(to: dirColFile)
            // Probe whether host APFS volume folds σ and ς; if yes, kernel mkdirat MUST reject!
            let probeDir = tmp.appendingPathComponent("apfs_probe", isDirectory: true)
            try fm.createDirectory(at: probeDir, withIntermediateDirectories: true)
            let p1 = Darwin.mkdir(probeDir.appendingPathComponent("p_\u{03C3}").path, 0o755)
            let p2 = Darwin.mkdir(probeDir.appendingPathComponent("p_\u{03C2}").path, 0o755)
            let apfsFoldsSigma = (p1 == 0 && p2 != 0 && errno == EEXIST)
            if apfsFoldsSigma {
                var dirBlocked = false
                do {
                    _ = try DirectoryArchive.unpackFromFile(archiveURL: dirColFile, to: tmp.appendingPathComponent("dir_col_out"))
                } catch MacLinkError.unsafeArchivePath {
                    dirBlocked = true
                }
                try check(dirBlocked, "APFS Unicode case-folding directory collision (σ/ς) must be rejected by mkdirat (S0-08)")
            }

            // Test S0-07: craft 2-entry archive causing true UInt64 addition carry overflow (10 + UInt64.max - 5)
            var overflow = Data(MacLinkConstants.archiveMagic)
            var cnt2ov = UInt32(2).bigEndian
            withUnsafeBytes(of: &cnt2ov) { overflow.append(contentsOf: $0) }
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
            try check(overflowBlocked, "UInt64 addition carry overflow must throw archiveTooLarge without crashing (S0-07)")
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
            let tUnknownBridge = NetworkInterfaceInspector.classify(name: "bridge100")
            let tUnknownEn = NetworkInterfaceInspector.classify(name: "en5")
            try check(tBridge < tWired && tWired < tWifi && tWifi < tVpn, "Expected bridge < wired < wifi < vpn")
            try check(tUnknownBridge == .other && tUnknownEn == .other, "Unknown bridge/en without SC metadata must classify as .other")
            let liveIfaces = NetworkInterfaceInspector.activeInterfaces(includeIPv6: true)
            print("       Live interfaces: \(liveIfaces.map { "\($0.name)(\($0.tier.chineseLabel)\($0.isIPv6 ? "/v6" : ""))" }.joined(separator: ", "))")
        }

        // 8. Live loopback E2E: handshakeConfirm, wrong expectedPeerID rejection, post-unpack FileDropAck, rich text
        run("8. LinkManager loopback E2E (v2 handshakeConfirm, peerID guard, post-unpack FileDropAck & richText)") {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("mla-e2e-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmp) }
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)

            let testPort: UInt16 = 53942
            let code = "TEST-V014"
            let server = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-server", deviceName: "Test-Server", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort, pairingCode: code)
            )
            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-client", deviceName: "Test-Client", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort)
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
            defer {
                client.stop()
                server.stop()
            }

            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Client handshake timed out")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server handshakeConfirm timed out")
            try check(client.activeConnectionSummary?.peerID == "zz-server", "Non-blocking activeConnectionSummary mismatch")

            let srcFile = tmp.appendingPathComponent("样本.bin")
            try Data((0..<(3 * 1024 * 1024)).map { UInt8($0 & 0xFF) }).write(to: srcFile)
            let archURL = tmp.appendingPathComponent("drop.mlar")
            let art = try DirectoryArchive.packToFile(urls: [srcFile], destinationArchiveURL: archURL)

            let dropOffer = FileDropOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-client",
                sha256: art.sha256,
                totalBytes: art.archiveByteCount,
                chunkCount: UInt32((art.archiveByteCount + UInt64(MacLinkConstants.defaultChunkSize) - 1) / UInt64(MacLinkConstants.defaultChunkSize)),
                topLevelNames: art.topLevelNames
            )

            // Verify target peerID guard rejects wrong peer!
            let wrongSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: dropOffer,
                source: .file(url: archURL, byteCount: art.archiveByteCount, cleanupAfterSend: false),
                expectedPeerID: "WRONG-PEER-ID",
                onQueued: { ok in if !ok { wrongSem.signal() } }
            )
            try check(wrongSem.wait(timeout: .now() + 2.0) == .success, "Mismatched expectedPeerID must reject FileDrop")

            // Verify mismatched ACK targetPeerID is NEVER delivered!
            server.sendFileDropAck(FileDropAckPayload(transferID: UUID(), succeeded: true, savedPath: "/secret/wrong"), targetPeerID: "OTHER-MAC")
            try check(cCol.ackSem.wait(timeout: .now() + 0.3) == .timedOut, "ACK for wrong targetPeerID must not be delivered (S0-09)")

            // Now send with exact expectedPeerID and verify post-unpack ACK bound to authenticatedPeerID!
            let queuedSem = DispatchSemaphore(value: 0)
            client.sendFileDrop(
                offer: dropOffer,
                source: .file(url: archURL, byteCount: art.archiveByteCount, cleanupAfterSend: true),
                expectedPeerID: "zz-server",
                onQueued: { ok in if ok { queuedSem.signal() } }
            )
            try check(queuedSem.wait(timeout: .now() + 2.0) == .success, "FileDrop failed to queue")
            try check(sCol.dropSem.wait(timeout: .now() + 8.0) == .success, "Server did not receive FileDrop")
            try check(sCol.drops.last?.drop.authenticatedPeerID == "aa-client", "ReceivedFileDrop must carry authenticatedPeerID")
            try check(cCol.ackSem.wait(timeout: .now() + 8.0) == .success, "Client did not receive post-unpack FileDropAck")
            try check(cCol.acks.last?.succeeded == true && sCol.lastUnpackOK, "Post-unpack FileDropAck failed")
            if let dropURL = sCol.drops.last?.drop.archiveURL { try? fm.removeItem(at: dropURL) }

            let richBytes = RichTextCodec.encode(RichTextRepresentation(plainText: "Hello", htmlData: Data("<b>Hello</b>".utf8)))
            let clipOffer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-client",
                kind: .richText,
                sha256: PairingCrypto.sha256Hex(richBytes),
                totalBytes: UInt64(richBytes.count),
                chunkCount: 1,
                isConcealed: false,
                mimeHint: "application/x-maclink-richtext",
                summary: "Hello [富文本]"
            )
            client.sendClipboard(offer: clipOffer, source: .inline(richBytes), expectedPeerID: "zz-server")
            try check(sCol.clipSem.wait(timeout: .now() + 5.0) == .success, "Server did not receive richText clip")
            if case .inline(let rxData) = sCol.clips.last?.transfer.payload {
                try check(rxData == richBytes, "RichText payload mismatch")
            } else {
                throw TestFailure(message: "Expected inline richText payload")
            }
        }

        // 9. S0-A regression: empty pairing code stays locked across sleep -> wake -> manual reconnect!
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
            defer {
                client.stop()
                server.stop()
            }
            Thread.sleep(forTimeInterval: 0.25)

            // Trigger full sleep -> wake -> manual reconnect cycle on BOTH sides!
            server.handleSystemWillSleep()
            client.handleSystemWillSleep()
            Thread.sleep(forTimeInterval: 0.1)
            server.handleSystemDidWake()
            client.handleSystemDidWake()
            Thread.sleep(forTimeInterval: 0.15)
            client.reconnectNow()
            server.reconnectNow()

            try check(cCol.connectedSem.wait(timeout: .now() + 1.0) == .timedOut, "Empty pairing code MUST NEVER connect after wake/reconnect (S0-A)")
            try check(!sCol.isConnected && !cCol.isConnected, "Neither peer may be connected with empty pairing code")
            let hasError = cCol.states.contains { if case .error = $0 { return true }; return false }
            try check(hasError, "Client must report persistent error state when pairing code is empty")

            // Now apply valid pairing code via updateConfig and verify recovery works!
            server.updateConfig(LinkConfig(listenPort: testPort, pairingCode: "RECOVER-99"))
            Thread.sleep(forTimeInterval: 0.2)
            client.updateConfig(LinkConfig(listenPort: testPort + 1, pairingCode: "RECOVER-99", manualPeerHost: "127.0.0.1", manualPeerPort: testPort))
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Peers must recover once valid pairing code is restored")
        }

        // 10. S0-03 regression: dual-lane concealed cancellation (small + large active simultaneously) + receive-side rejection
        run("10. S0-03 Dual-lane concealed cancel (no re-entrant send) & receive-side revocation") {
            let testPort: UInt16 = 53950
            let code = "CONCEAL-03"
            let server = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-c-srv", deviceName: "CSrv", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort, pairingCode: code)
            )
            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-c-cli", deviceName: "CCli", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort)
            )
            let sCol = SyncCollector()
            let cCol = SyncCollector()
            server.delegate = sCol
            client.delegate = cCol

            server.start()
            Thread.sleep(forTimeInterval: 0.2)
            client.start()
            defer {
                client.stop()
                server.stop()
            }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            // Disable concealed sync on receiver -> incoming concealed clip MUST be dropped at network layer!
            server.setConcealedSyncEnabled(false)
            Thread.sleep(forTimeInterval: 0.1)

            let smallSecret = Data(repeating: 0x53, count: 128 * 1024)
            let largeSecret = Data(repeating: 0x4C, count: 6 * 1024 * 1024)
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
            client.sendClipboard(offer: lOffer, source: .inline(largeSecret), expectedPeerID: "zz-c-srv")
            client.sendClipboard(offer: sOffer, source: .inline(smallSecret), expectedPeerID: "zz-c-srv")
            client.cancelConcealedClipboardTransfers()

            try check(sCol.clipSem.wait(timeout: .now() + 0.8) == .timedOut, "Cancelled / disabled concealed transfers must NEVER be delivered")
            try check(sCol.clips.isEmpty, "Zero concealed clips should arrive after cancellation")

            // Normal (non-concealed) clip must STILL succeed after concealed cancellation!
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

        // 11. S1-12 regression: revoked peer & requireTrustedPeersOnly block reconnection at handshake!
        run("11. S1-12 Revoked peer & trusted-only allowlist block unauthorized peers at handshake") {
            let testPort: UInt16 = 53954
            let code = "TRUST-12"
            let server = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-trust-srv", deviceName: "TSrv", osVersion: "macOS"),
                config: LinkConfig(
                    listenPort: testPort,
                    pairingCode: code,
                    trustedPeerIDs: ["allowed-peer"],
                    revokedPeerIDs: ["aa-revoked-cli"],
                    requireTrustedPeersOnly: true
                )
            )
            let revokedClient = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-revoked-cli", deviceName: "RevokedCli", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort)
            )
            let sCol = SyncCollector()
            let rCol = SyncCollector()
            server.delegate = sCol
            revokedClient.delegate = rCol

            server.start()
            Thread.sleep(forTimeInterval: 0.2)
            revokedClient.start()
            defer {
                revokedClient.stop()
                server.stop()
            }

            try check(rCol.connectedSem.wait(timeout: .now() + 1.0) == .timedOut, "Revoked peer MUST be rejected even with matching pairingCode (S1-12)")
            try check(!sCol.isConnected && !rCol.isConnected, "Neither side may become connected for revoked peer")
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
            let sCol = SyncCollector()
            let cCol = SyncCollector()
            server.delegate = sCol
            client.delegate = cCol

            server.start()
            Thread.sleep(forTimeInterval: 0.2)
            client.start()
            defer {
                client.stop()
                server.stop()
            }
            try check(cCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Handshake failed")
            try check(sCol.connectedSem.wait(timeout: .now() + 5.0) == .success, "Server confirm failed")

            // Enqueue a large multi-chunk drop, then deterministically simulate 40s outbound stall while inbound heartbeat is fresh!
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

        // 13. S1-A + S0-04 regression: receiver TIFF->PNG transcoding + >2MiB cachedFile replay succeeds; corrupted cache rejected!
        run("13. S1-A & S0-04 Large TIFF->PNG transcode cachedFile replay succeeds & corrupted cache rejected") {
            let noisyTiff = try makeSyntheticTIFF(width: 1100, height: 900, noisy: true)
            try check(noisyTiff.count > 2 * 1024 * 1024, "Synthetic noisy TIFF should exceed 2 MiB")
            let origTiffSHA = PairingCrypto.sha256Hex(noisyTiff)

            try MainActor.assumeIsolated {
                let replayedPayloads = LockedBox<[OutboundClipboardPayload]>([])
                let pb = NSPasteboard.withUniqueName()
                defer { pb.releaseGlobally() }

                let engine = ClipboardEngine(localPeerID: "mac-rx", settings: ClipboardSettings(), pasteboard: pb)
                engine.activeRemotePeerIDProvider = { "mac-tx" }
                engine.onOutboundReady = { payload in
                    replayedPayloads.mutate { $0.append(payload) }
                }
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

                let recorded = pumpMainRunLoop(until: { !engine.history.isEmpty }, timeout: 8.0)
                try check(recorded, "Received large TIFF must be transcoded & recorded into history")

                let item = engine.history[0]
                guard case .cachedFile(let cachedURL) = item.storage else {
                    throw TestFailure(message: "Expected >2 MiB transcoded PNG to be stored as .cachedFile (got \(item.storage))")
                }
                defer { try? FileManager.default.removeItem(at: cachedURL) }
                try check(item.sha256 == origTiffSHA, "Original offer sha256 should remain recorded")
                try check(item.storedSHA256 != origTiffSHA, "storedSHA256 must reflect transcoded PNG digest, distinct from raw TIFF")

                // 13a. Valid replay must SUCCEED (fixes S1-A!)
                engine.replayHistoryItem(item)
                let replayed = pumpMainRunLoop(until: { !replayedPayloads.value.isEmpty }, timeout: 8.0)
                try check(replayed, "Replay of valid transcoded >2 MiB cachedFile PNG must succeed (S1-A)")
                let firstReplay = replayedPayloads.value[0]
                try check(firstReplay.offer.sha256 == item.storedSHA256, "Replayed offer SHA-256 must match actual PNG payload")
                try check(firstReplay.targetPeerID == "mac-tx", "Replayed image must bind explicit targetPeerID (S0-09)")

                // 13b. Corrupt the tail of the cached PNG (keeping valid PNG header!) -> replay MUST reject (S0-04)!
                var corrupted = try Data(contentsOf: cachedURL)
                corrupted[corrupted.count - 1] ^= 0xFF
                try corrupted.write(to: cachedURL, options: .atomic)

                let prevCount = replayedPayloads.value.count
                engine.replayHistoryItem(item)
                let invalidated = pumpMainRunLoop(until: { !engine.history[0].canReplay }, timeout: 4.0)
                try check(invalidated, "Corrupted cached PNG with intact header must be marked unavailable (S0-04)")
                try check(replayedPayloads.value.count == prevCount, "Corrupted cache must NEVER broadcast")
            }
        }

        // 14. S0-09 + S1-08 regression: Finder capture blocked when disconnected (nil peer) AND cancelled by newer history replay!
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
                engine.onOutboundReady = { payload in
                    sentOffers.mutate { $0.append(payload.offer) }
                }

                // 14a. Disconnected (nil targetPeerID) must refuse to start Finder background packing (S0-09!)
                let acceptedWhileOffline = engine.scheduleLocalFileBroadcastForTesting(urls: [sampleFile])
                try check(!acceptedWhileOffline, "Finder file capture MUST NOT start packing when disconnected (S0-09)")

                // 14b. Connected: start Finder background pack, then immediately replay a history text item -> old file pack MUST be cancelled (S1-08!)
                currentPeer.value = "mac-b"
                let startedOnline = engine.scheduleLocalFileBroadcastForTesting(urls: [sampleFile])
                try check(startedOnline, "Connected Finder file capture should schedule")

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
                try check(offers.count == 1 && offers[0].kind == .text, "Newer history text replay must cancel older in-flight Finder pack (S1-08); got \(offers.map(\.kind))")
            }
        }

        print("\n=== MacLinkSelftest Summary: \(passed) PASSED, \(failed) FAILED ===")
        return failed > 0 ? 1 : 0
    }
}
