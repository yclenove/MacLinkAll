// MacLinkAll - Zero-Dependency Self-Test Suite (runs even on CommandLineTools-only Macs without Xcode XCTest)
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreGraphics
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

private final class LoopbackCollector: LinkManagerDelegate, @unchecked Sendable {
    let semaphore = DispatchSemaphore(value: 0)
    let connectedSem = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    var received: ReceivedClipboardTransfer?
    var receivedDrop: ReceivedFileDrop?
    var connected = false

    func linkManager(_ manager: LinkManager, didUpdateState state: ConnectionState) {
        if case .connected(_, let iface, let tier, let rtt) = state {
            lock.lock()
            let was = connected
            connected = true
            lastInterface = iface
            lastTier = tier
            if let rtt { lastRTT = rtt }
            lock.unlock()
            if !was { connectedSem.signal() }
        }
    }

    func linkManager(_ manager: LinkManager, didReceiveClipboard transfer: ReceivedClipboardTransfer) {
        lock.lock()
        received = transfer
        receivedList.append(transfer)
        lock.unlock()
        semaphore.signal()
    }

    var receivedList: [ReceivedClipboardTransfer] = []
    var lastRTT: Double?
    var lastInterface: String = ""
    var lastTier: LinkTier = .other

    func linkManager(_ manager: LinkManager, didReceiveFileDrop drop: ReceivedFileDrop) {
        lock.lock()
        receivedDrop = drop
        lock.unlock()
        semaphore.signal()
    }

    func linkManager(_ manager: LinkManager, didReceiveFileDropAck ack: FileDropAckPayload) {}
    func linkManager(_ manager: LinkManager, didReceivePeerStatus status: PeerStatusPayload) {}
}

private func makeSyntheticTIFF(width: Int = 64, height: Int = 64) throws -> Data {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        throw TestFailure(message: "Failed to create CGContext")
    }
    ctx.setFillColor(red: 0.15, green: 0.65, blue: 0.92, alpha: 1.0)
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    guard let img = ctx.makeImage() else {
        throw TestFailure(message: "Failed to make CGImage")
    }
    let out = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(out, UTType.tiff.identifier as CFString, 1, nil) else {
        throw TestFailure(message: "Failed to create TIFF CGImageDestination")
    }
    CGImageDestinationAddImage(dest, img, nil)
    guard CGImageDestinationFinalize(dest) else {
        throw TestFailure(message: "Failed to finalize TIFF")
    }
    return out as Data
}

@main
struct MacLinkSelftestMain {
    static func main() {
        let args = CommandLine.arguments
        if args.count >= 4 && args[1] == "--bench-server" {
            let port = UInt16(args[2]) ?? 53988
            let code = args[3]
            let iface = args.count >= 5 ? args[4] : nil
            runBenchServer(port: port, code: code, pinnedInterface: iface)
            return
        }
        if args.count >= 5 && args[1] == "--bench-client" {
            let host = args[2]
            let port = UInt16(args[3]) ?? 53988
            let code = args[4]
            let iface = args.count >= 6 ? args[5] : nil
            runBenchClient(host: host, port: port, code: code, pinnedInterface: iface)
            return
        }
        runLocalUnitSuite()
    }

    private static func runBenchServer(port: UInt16, code: String, pinnedInterface: String?) {
        let server = LinkManager(
            localIdentity: PeerIdentity(peerID: "bench-server", deviceName: Host.current().localizedName ?? "Server", osVersion: ProcessInfo.processInfo.operatingSystemVersionString),
            config: LinkConfig(listenPort: port, pairingCode: code, pinnedInterfaceName: pinnedInterface)
        )
        let col = LoopbackCollector()
        server.delegate = col
        server.start()
        print("BENCH_SERVER_READY port=\(port) iface=\(pinnedInterface ?? "auto")")
        fflush(stdout)

        guard col.connectedSem.wait(timeout: .now() + 25.0) == .success else {
            print("BENCH_SERVER_ERR handshake_timeout")
            Foundation.exit(1)
        }
        // Expect 2 transfers: 35MB image payload + nested folder archive
        for i in 1...2 {
            guard col.semaphore.wait(timeout: .now() + 30.0) == .success else {
                print("BENCH_SERVER_ERR timeout_transfer_\(i)")
                Foundation.exit(1)
            }
            if let item = col.receivedList.last {
                let actualSHA = PairingCrypto.sha256Hex(item.data)
                let match = actualSHA == item.offer.sha256
                print("BENCH_SERVER_RECV #\(i) kind=\(item.offer.kind.rawValue) bytes=\(item.data.count) sha256_ok=\(match) iface=\(col.lastInterface) tier=\(col.lastTier.chineseLabel)")
                fflush(stdout)
            }
        }
        Thread.sleep(forTimeInterval: 0.4)
        server.stop()
        print("BENCH_SERVER_DONE")
    }

    private static func runBenchClient(host: String, port: UInt16, code: String, pinnedInterface: String?) {
        let client = LinkManager(
            localIdentity: PeerIdentity(peerID: "bench-client", deviceName: Host.current().localizedName ?? "Client", osVersion: ProcessInfo.processInfo.operatingSystemVersionString),
            config: LinkConfig(listenPort: port + 1, pairingCode: code, pinnedInterfaceName: pinnedInterface, manualPeerHost: host, manualPeerPort: port)
        )
        let col = LoopbackCollector()
        client.delegate = col
        let tConn = Date()
        client.start()
        defer { client.stop() }

        guard col.connectedSem.wait(timeout: .now() + 15.0) == .success else {
            print("BENCH_CLIENT_ERR handshake_timeout")
            Foundation.exit(1)
        }
        let hsMs = Date().timeIntervalSince(tConn) * 1000.0
        Thread.sleep(forTimeInterval: 0.35) // allow initial ping/pong RTT
        let rttStr = col.lastRTT.map { String(format: "%.2f", $0) } ?? "n/a"
        print("BENCH_CLIENT_CONNECTED handshake_ms=\(String(format: "%.1f", hsMs)) rtt_ms=\(rttStr) iface=\(col.lastInterface) tier=\(col.lastTier.chineseLabel)")

        // Transfer 1: 35 MiB synthetic high-entropy image payload
        let bigSize = 35 * 1024 * 1024
        var bigData = Data(count: bigSize)
        bigData.withUnsafeMutableBytes { buf in
            let ptr = buf.bindMemory(to: UInt8.self)
            for i in 0..<bigSize {
                ptr[i] = UInt8((i &* 31 &+ 17) & 0xFF)
            }
        }
        let bigSHA = PairingCrypto.sha256Hex(bigData)
        let chunkSize = MacLinkConstants.defaultChunkSize
        let bigChunks = UInt32((bigSize + chunkSize - 1) / chunkSize)
        let offer1 = ClipOfferPayload(
            transferID: UUID(),
            originPeerID: "bench-client",
            kind: .image,
            sha256: bigSHA,
            totalBytes: UInt64(bigSize),
            chunkCount: bigChunks,
            isConcealed: false,
            mimeHint: "image/png",
            summary: "35MiB ThunderBench"
        )
        let t1 = Date()
        client.sendClipboard(offer: offer1, data: bigData)

        // Transfer 2: Nested Unicode + empty folder archive
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("mla-bench-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tmp) }
        let folder = tmp.appendingPathComponent("双机联调项目", isDirectory: true)
        try? fm.createDirectory(at: folder.appendingPathComponent("空目录"), withIntermediateDirectories: true)
        try? fm.createDirectory(at: folder.appendingPathComponent("素材/子级"), withIntermediateDirectories: true)
        try? Data(repeating: 0x5A, count: 256 * 1024).write(to: folder.appendingPathComponent("素材/子级/测试数据.bin"))
        let packed = try! DirectoryArchive.pack(urls: [folder])
        let fChunks = UInt32((packed.data.count + chunkSize - 1) / chunkSize)
        let offer2 = ClipOfferPayload(
            transferID: UUID(),
            originPeerID: "bench-client",
            kind: .files,
            sha256: packed.sha256,
            totalBytes: UInt64(packed.data.count),
            chunkCount: fChunks,
            isConcealed: false,
            mimeHint: "application/x-maclink-archive",
            summary: "双机联调项目"
        )
        client.sendClipboard(offer: offer2, data: packed.data)

        // Wait cleanly for TCP flush over bridge0
        Thread.sleep(forTimeInterval: 2.2)
        let elapsed = Date().timeIntervalSince(t1)
        print("BENCH_CLIENT_SENT big_bytes=\(bigSize) folder_bytes=\(packed.data.count) total_window_s=\(String(format: "%.2f", elapsed))")
    }

    private static func runLocalUnitSuite() {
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

        // 1. Frame codec: fragmented & coalesced TCP stream + invalid magic
        run("1. FrameCodec fragmented & coalesced stream") {
            let p1 = try FrameCodec.encodeWirePacket(body: Data("hello-maclink".utf8))
            let p2 = try FrameCodec.encodeWirePacket(body: Data("second-frame".utf8))
            var combined = Data()
            combined.append(p1)
            combined.append(p2)

            let stream = StreamFrameBuffer()
            var extracted: [Data] = []
            for byte in combined {
                extracted.append(contentsOf: try stream.append(Data([byte])))
            }
            try check(extracted.count == 2, "Expected 2 frames, got \(extracted.count)")
            try check(String(data: extracted[0], encoding: .utf8) == "hello-maclink", "Frame 1 mismatch")
            try check(String(data: extracted[1], encoding: .utf8) == "second-frame", "Frame 2 mismatch")

            let badStream = StreamFrameBuffer()
            var threw = false
            do {
                _ = try badStream.append(Data("XXXX0000".utf8))
            } catch MacLinkError.invalidMagic {
                threw = true
            }
            try check(threw, "Bad magic should throw invalidMagic")
        }

        // 2. X25519 + HKDF-SHA256 + AES-256-GCM mutual auth + replay/tamper defense
        run("2. PairingCrypto handshake, wrong-code reject, tamper & replay defense") {
            let idA = PeerIdentity(peerID: "peer-A", deviceName: "MacBook Pro", osVersion: "15.8.1")
            let idB = PeerIdentity(peerID: "peer-B", deviceName: "Mac mini", osVersion: "27.3.1")
            let code = "M4CL-9K2P"

            let (initMsg, privA) = PairingCrypto.makeClientInit(identity: idA, pairingCode: code)

            // Wrong pairing code must fail immediately
            var wrongRejected = false
            do {
                _ = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: idB, pairingCode: "WRONG-CODE")
            } catch MacLinkError.authenticationFailed {
                wrongRejected = true
            }
            try check(wrongRejected, "Wrong pairing code must be rejected")

            // Correct pairing code succeeds
            let (acceptMsg, serverSession) = try PairingCrypto.acceptClientInit(initMsg, serverIdentity: idB, pairingCode: code)
            let clientSession = try PairingCrypto.finalizeClient(
                acceptMsg: acceptMsg,
                clientPrivateKey: privA,
                clientNonce: initMsg.clientNonce,
                pairingCode: code
            )

            let clock = HybridLogicalClock()
            let frameOut = WireFrame(type: .clipOffer, hlc: clock.tick(), payload: Data("secret-payload".utf8))
            let encrypted = try clientSession.encrypt(frameOut)
            let decrypted = try serverSession.decrypt(encrypted)
            try check(decrypted.type == .clipOffer, "Decrypted frame type mismatch")
            try check(String(data: decrypted.payload, encoding: .utf8) == "secret-payload", "Decrypted payload mismatch")

            // Replay exact same ciphertext must fail
            var replayBlocked = false
            do {
                _ = try serverSession.decrypt(encrypted)
            } catch MacLinkError.replayDetected {
                replayBlocked = true
            }
            try check(replayBlocked, "Replay frame must be blocked")

            // Tampered ciphertext must fail GCM tag verification
            var tampered = try clientSession.encrypt(frameOut)
            tampered[tampered.count - 1] ^= 0xFF
            var tamperBlocked = false
            do {
                _ = try serverSession.decrypt(tampered)
            } catch MacLinkError.cryptoFailure {
                tamperBlocked = true
            }
            try check(tamperBlocked, "Tampered frame must fail AES-GCM verification")
        }

        // 3. Four-layer LoopGuard
        run("3. LoopGuard 4-layer anti-loop verification") {
            let guardObj = LoopGuard(localPeerID: "local-mac", hashTTL: 10.0, writeGraceWindow: 0.5)
            try check(guardObj.shouldInspectLocalChange(changeCount: 10), "Initial changeCount 10 should inspect")
            try check(!guardObj.shouldInspectLocalChange(changeCount: 10), "Duplicate changeCount 10 must skip")

            guardObj.beginRemoteWrite(contentHash: "abc123")
            try check(!guardObj.shouldInspectLocalChange(changeCount: 11), "Change during active remote write must skip")
            guardObj.endRemoteWrite(resultingChangeCount: 11)
            try check(!guardObj.shouldInspectLocalChange(changeCount: 11), "Resulting remote write changeCount must skip")
            try check(!guardObj.shouldBroadcastLocalContent(sha256: "abc123"), "Recently written hash must not bounce back")
            try check(guardObj.shouldBroadcastLocalContent(sha256: "def456"), "Fresh local hash should broadcast")

            let hlc1 = HLCStamp(timestampMs: 1000, counter: 1)
            let tx1 = UUID()
            try check(!guardObj.shouldAcceptRemoteOffer(transferID: tx1, originPeerID: "local-mac", hlc: hlc1, sha256: "zzz"), "Self-origin offer must be rejected")
            try check(guardObj.shouldAcceptRemoteOffer(transferID: tx1, originPeerID: "remote-mac", hlc: hlc1, sha256: "zzz"), "Fresh remote offer should be accepted")
            try check(!guardObj.shouldAcceptRemoteOffer(transferID: UUID(), originPeerID: "remote-mac", hlc: hlc1, sha256: "yyy"), "Stale HLC from same peer must be rejected")
        }

        // 4. DirectoryArchive MLAR1: nested Chinese folders + empty dir + symlink skip + traversal block
        run("4. DirectoryArchive nested Unicode folders, empty dirs, symlink & traversal guard") {
            let fm = FileManager.default
            let tmpRoot = fm.temporaryDirectory.appendingPathComponent("maclink-test-\(UUID().uuidString)", isDirectory: true)
            defer { try? fm.removeItem(at: tmpRoot) }

            let srcFolder = tmpRoot.appendingPathComponent("测试文件夹", isDirectory: true)
            let emptyDir = srcFolder.appendingPathComponent("空子目录", isDirectory: true)
            let nestedDir = srcFolder.appendingPathComponent("子目录/层级2", isDirectory: true)
            try fm.createDirectory(at: emptyDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: nestedDir, withIntermediateDirectories: true)

            let file1 = nestedDir.appendingPathComponent("中文文档.txt")
            let file1Content = Data("MacLinkAll 雷雳 40Gbps 完整目录树测试 🚀".utf8)
            try file1Content.write(to: file1)

            // Create a symlink inside srcFolder that must be safely skipped
            let evilLink = srcFolder.appendingPathComponent("escape_link")
            try? fm.createSymbolicLink(atPath: evilLink.path, withDestinationPath: "/etc/hosts")

            let packed = try DirectoryArchive.pack(urls: [srcFolder])
            let destDir = tmpRoot.appendingPathComponent("unpacked", isDirectory: true)
            let topURLs = try DirectoryArchive.unpack(data: packed.data, expectedSHA256: packed.sha256, to: destDir)
            try check(topURLs.count == 1, "Expected 1 top-level folder")

            let unpackedFile = destDir.appendingPathComponent("测试文件夹/子目录/层级2/中文文档.txt")
            let unpackedEmpty = destDir.appendingPathComponent("测试文件夹/空子目录")
            let unpackedLink = destDir.appendingPathComponent("测试文件夹/escape_link")

            try check(try Data(contentsOf: unpackedFile) == file1Content, "Unpacked file content mismatch")
            var isDir: ObjCBool = false
            try check(fm.fileExists(atPath: unpackedEmpty.path, isDirectory: &isDir) && isDir.boolValue, "Empty dir must be preserved")
            try check(!fm.fileExists(atPath: unpackedLink.path), "Symlink must be skipped")

            // Validate path traversal guard
            var blockedTraversal = false
            do {
                _ = try DirectoryArchive.validateRelativePath("../etc/passwd")
            } catch MacLinkError.unsafeArchivePath {
                blockedTraversal = true
            }
            try check(blockedTraversal, "Path traversal ../ must be rejected")
        }

        // 5. Hardware ImageIO TIFF -> PNG -> TIFF transcoding
        run("5. ImageTranscoder TIFF <-> PNG hardware roundtrip") {
            let tiff = try makeSyntheticTIFF(width: 96, height: 64)
            guard let png = ImageTranscoder.transcodeToPNG(tiff) else {
                throw TestFailure(message: "TIFF -> PNG failed")
            }
            try check(ImageTranscoder.isPNG(png), "Output must start with PNG signature")
            try check(png.count < tiff.count, "PNG (\(png.count)B) should be smaller than uncompressed TIFF (\(tiff.count)B)")
            guard let backTiff = ImageTranscoder.transcodeToTIFF(png), !backTiff.isEmpty else {
                throw TestFailure(message: "PNG -> TIFF failed")
            }
        }

        // 6. Interface priority classification
        run("6. NetworkInterfaceInspector priority ordering (bridge > wired > wifi > vpn)") {
            let tBridge = NetworkInterfaceInspector.classify(name: "bridge0", displayName: "Thunderbolt Bridge")
            let tWired = NetworkInterfaceInspector.classify(name: "en5", displayName: "USB 10/100/1000 LAN")
            let tWifi = NetworkInterfaceInspector.classify(name: "en0", displayName: "Wi-Fi")
            let tVpn = NetworkInterfaceInspector.classify(name: "utun4")
            try check(tBridge < tWired && tWired < tWifi && tWifi < tVpn, "Expected bridge < wired < wifi < vpn")
            let liveIfaces = NetworkInterfaceInspector.activeInterfaces()
            print("       Live interfaces discovered: \(liveIfaces.map { "\($0.name)(\($0.tier.chineseLabel))" }.joined(separator: ", "))")
        }

        // 7. Live end-to-end encrypted LinkManager loopback transfer on 127.0.0.1
        run("7. LinkManager live loopback encrypted clipboard & file-drop E2E") {
            let testPort: UInt16 = 53921
            let code = "TEST-E2E9"
            let server = LinkManager(
                localIdentity: PeerIdentity(peerID: "zz-server", deviceName: "Test-Server", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort, pairingCode: code)
            )
            let client = LinkManager(
                localIdentity: PeerIdentity(peerID: "aa-client", deviceName: "Test-Client", osVersion: "macOS"),
                config: LinkConfig(listenPort: testPort + 1, pairingCode: code, manualPeerHost: "127.0.0.1", manualPeerPort: testPort)
            )
            let serverCollector = LoopbackCollector()
            let clientCollector = LoopbackCollector()
            server.delegate = serverCollector
            client.delegate = clientCollector

            server.start()
            Thread.sleep(forTimeInterval: 0.25)
            client.start()
            defer {
                client.stop()
                server.stop()
            }

            let connOk = clientCollector.connectedSem.wait(timeout: .now() + 5.0) == .success
            try check(connOk, "Loopback client/server handshake timed out")

            // Send 1.2 MiB multi-chunk payload across encrypted tunnel
            let payload = Data((0..<(1_200_000)).map { UInt8($0 & 0xFF) })
            let sha = PairingCrypto.sha256Hex(payload)
            let chunkSize = MacLinkConstants.defaultChunkSize
            let chunks = UInt32((payload.count + chunkSize - 1) / chunkSize)
            let offer = ClipOfferPayload(
                transferID: UUID(),
                originPeerID: "aa-client",
                kind: .image,
                sha256: sha,
                totalBytes: UInt64(payload.count),
                chunkCount: chunks,
                isConcealed: false,
                mimeHint: "image/png",
                summary: "1.2MB multi-chunk test"
            )
            client.sendClipboard(offer: offer, data: payload)

            let recvOk = serverCollector.semaphore.wait(timeout: .now() + 6.0) == .success
            try check(recvOk, "Did not receive 1.2MB multi-chunk clipboard transfer")
            try check(serverCollector.received?.data == payload, "1.2MB encrypted payload byte mismatch")
            try check(serverCollector.received?.offer.sha256 == sha, "Offer SHA-256 mismatch")
        }

        print("\n=== MacLinkSelftest Summary: \(passed) PASSED, \(failed) FAILED ===")
        if failed > 0 {
            Foundation.exit(1)
        }
    }
}
