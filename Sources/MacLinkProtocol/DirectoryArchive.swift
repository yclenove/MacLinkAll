// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Darwin
import Foundation

/// Q04 fix: Returns BOTH the actual atomic published root directory (including `-2`/`-3` suffix on collision)
/// and the extracted top-level item URLs so callers never report or protect a stale un-suffixed path!
public struct UnpackedArchiveResult: Sendable {
    public let publishedDirectory: URL
    public let topLevelItems: [URL]
}

/// True disk-backed streaming `MLAR1` directory & file archive.
/// - Zero whole-file RAM buffers: streams in 256 KiB slices via `FileHandle`
/// - Separates raw payload budget (default 2 GiB) from archive metadata overhead
/// - Skips symlinks BEFORE registering top-level names; validates depth, length, entry count
/// - Unpacks into private same-volume staging, restores dir permissions bottom-up after file writes,
///   then atomically moves into destination with zero same-second collisions.
public enum DirectoryArchive {
    private static let entryTypeFile: UInt8 = 0
    private static let entryTypeDirectory: UInt8 = 1

    public static func validateRelativePath(_ rawPath: String) throws -> String {
        guard !rawPath.isEmpty, rawPath.utf8.count <= MacLinkConstants.maxArchivePathLength else {
            throw MacLinkError.unsafeArchivePath(rawPath.isEmpty ? "<empty>" : "<path-too-long>")
        }
        guard !rawPath.utf8.contains(0) else {
            throw MacLinkError.unsafeArchivePath(rawPath)
        }
        guard !rawPath.hasPrefix("/"), !rawPath.hasPrefix("\\"), !rawPath.contains("\\") else {
            throw MacLinkError.unsafeArchivePath(rawPath)
        }
        let components = rawPath.utf8.split(separator: 0x2F, omittingEmptySubsequences: false)
        guard components.count <= MacLinkConstants.maxArchiveDirectoryDepth else {
            throw MacLinkError.unsafeArchivePath(rawPath)
        }
        for comp in components {
            let s = String(decoding: comp, as: UTF8.self)
            if comp.isEmpty || s == "." || s == ".." {
                throw MacLinkError.unsafeArchivePath(rawPath)
            }
            if s.contains(":") && components.count == 1 && s.count == 2 {
                throw MacLinkError.unsafeArchivePath(rawPath)
            }
        }
        return rawPath
    }

    /// Streams `urls` directly into an `MLAR1` archive file on disk without holding file payloads in RAM.
    public static func packToFile(
        urls: [URL],
        destinationArchiveURL: URL,
        maxPayloadBytes: UInt64 = MacLinkConstants.defaultMaxArchivePayloadBytes,
        shouldCancel: (@Sendable () -> Bool)? = nil
    ) throws -> ArchiveArtifact {
        let fm = FileManager.default
        let parentDir = destinationArchiveURL.deletingLastPathComponent()
        try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)

        if fm.fileExists(atPath: destinationArchiveURL.path) {
            try fm.removeItem(at: destinationArchiveURL)
        }
        guard fm.createFile(atPath: destinationArchiveURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw MacLinkError.ioFailure("Unable to create staging archive at \(destinationArchiveURL.path)")
        }

        let outHandle = try FileHandle(forUpdating: destinationArchiveURL)
        var succeeded = false
        defer {
            try? outHandle.close()
            if !succeeded {
                try? fm.removeItem(at: destinationArchiveURL)
            }
        }

        // Write 9-byte MLAR1 header with 0 placeholder for entryCount (backfilled at end)
        var header = Data(capacity: 9)
        header.append(contentsOf: MacLinkConstants.archiveMagic)
        FrameCodec.appendUInt32BE(0, to: &header)
        try outHandle.write(contentsOf: header)

        var entryCount = 0
        var totalPayloadBytes: UInt64 = 0
        var topLevelNames: [String] = []
        var usedTopNames: Set<String> = []

        func ensureNotCancelled() throws {
            if shouldCancel?() == true {
                throw MacLinkError.cancelled
            }
        }

        func writeDirectoryEntry(relPath: String, mode: UInt16) throws {
            entryCount += 1
            guard entryCount <= MacLinkConstants.maxArchiveEntries else {
                throw MacLinkError.archiveTooLarge(totalPayloadBytes)
            }
            let pathBytes = Data(relPath.utf8)
            var record = Data(capacity: 15 + pathBytes.count)
            record.append(entryTypeDirectory)
            FrameCodec.appendUInt16BE(mode, to: &record)
            FrameCodec.appendUInt32BE(UInt32(pathBytes.count), to: &record)
            record.append(pathBytes)
            FrameCodec.appendUInt64BE(0, to: &record)
            try outHandle.write(contentsOf: record)
        }

        func streamFileEntry(fileURL: URL, relPath: String, mode: UInt16) throws {
            try ensureNotCancelled()
            entryCount += 1
            guard entryCount <= MacLinkConstants.maxArchiveEntries else {
                throw MacLinkError.archiveTooLarge(totalPayloadBytes)
            }
            let attrs = try fm.attributesOfItem(atPath: fileURL.path)
            let expectedSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
            let (nextTotal, overflow) = totalPayloadBytes.addingReportingOverflow(expectedSize)
            guard !overflow, nextTotal <= maxPayloadBytes else {
                throw MacLinkError.archiveTooLarge(overflow ? UInt64.max : nextTotal)
            }
            totalPayloadBytes = nextTotal

            let pathBytes = Data(relPath.utf8)
            var record = Data(capacity: 15 + pathBytes.count)
            record.append(entryTypeFile)
            FrameCodec.appendUInt16BE(mode, to: &record)
            FrameCodec.appendUInt32BE(UInt32(pathBytes.count), to: &record)
            record.append(pathBytes)
            FrameCodec.appendUInt64BE(expectedSize, to: &record)
            try outHandle.write(contentsOf: record)

            if expectedSize > 0 {
                let inHandle = try FileHandle(forReadingFrom: fileURL)
                defer { try? inHandle.close() }
                var copied: UInt64 = 0
                while copied < expectedSize {
                    try ensureNotCancelled()
                    let written: UInt64 = try autoreleasepool {
                        let toRead = Int(min(UInt64(MacLinkConstants.streamingBufferSize), expectedSize - copied))
                        guard let chunk = try inHandle.read(upToCount: toRead), !chunk.isEmpty else {
                            throw MacLinkError.sourceFileChanged(relPath)
                        }
                        try outHandle.write(contentsOf: chunk)
                        return UInt64(chunk.count)
                    }
                    copied += written
                }
                // Verify file did not grow unexpectedly
                let grew: Bool = try autoreleasepool {
                    if let extra = try inHandle.read(upToCount: 1), !extra.isEmpty {
                        return true
                    }
                    return false
                }
                if grew {
                    throw MacLinkError.sourceFileChanged(relPath)
                }
            }
        }

        for rawURL in urls {
            try ensureNotCancelled()
            let resolvedURL = (rawURL as NSURL).filePathURL ?? rawURL
            let standardized = resolvedURL.standardizedFileURL

            let resourceValues = try standardized.resourceValues(forKeys: [
                .isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey,
            ])
            // Filter symlinks & special nodes BEFORE adding to topLevelNames (fixes S1-13)
            if resourceValues.isSymbolicLink == true {
                continue
            }
            guard resourceValues.isDirectory == true || resourceValues.isRegularFile == true else {
                continue
            }

            let baseName = uniqueTopName(standardized.lastPathComponent, used: &usedTopNames)
            let safeBase = try validateRelativePath(baseName)
            topLevelNames.append(safeBase)

            if resourceValues.isDirectory == true {
                try writeDirectoryEntry(relPath: safeBase, mode: posixPermissions(of: standardized))

                var queue: [(dirURL: URL, relPrefix: String)] = [(standardized, safeBase)]
                while !queue.isEmpty {
                    try ensureNotCancelled()
                    let (currentDir, relPrefix) = queue.removeFirst()
                    let children = try fm.contentsOfDirectory(
                        at: currentDir,
                        includingPropertiesForKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey],
                        options: []
                    ).sorted { $0.lastPathComponent < $1.lastPathComponent }

                    for child in children {
                        let childValues = try child.resourceValues(forKeys: [
                            .isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey,
                        ])
                        if childValues.isSymbolicLink == true {
                            continue
                        }
                        let fullRel = try validateRelativePath("\(relPrefix)/\(child.lastPathComponent)")
                        let mode = posixPermissions(of: child)

                        if childValues.isDirectory == true {
                            try writeDirectoryEntry(relPath: fullRel, mode: mode)
                            queue.append((child, fullRel))
                        } else if childValues.isRegularFile == true {
                            try streamFileEntry(fileURL: child, relPath: fullRel, mode: mode)
                        }
                    }
                }
            } else {
                try streamFileEntry(fileURL: standardized, relPath: safeBase, mode: posixPermissions(of: standardized))
            }
        }

        guard entryCount > 0 else {
            throw MacLinkError.invalidPayload("No regular files or directories to pack")
        }

        // Backfill exact entryCount at byte offset 5
        try outHandle.seek(toOffset: 5)
        var countBE = UInt32(entryCount).bigEndian
        let countData = withUnsafeBytes(of: &countBE) { Data($0) }
        try outHandle.write(contentsOf: countData)
        try outHandle.synchronize()

        // Stream archive sequentially to compute exact byte count and SHA-256 (autoreleasepool per slice!)
        try outHandle.seek(toOffset: 0)
        var hasher = SHA256()
        var archiveByteCount: UInt64 = 0
        while true {
            try ensureNotCancelled()
            let readCount: UInt64 = try autoreleasepool {
                guard let chunk = try outHandle.read(upToCount: MacLinkConstants.streamingBufferSize), !chunk.isEmpty else {
                    return 0
                }
                hasher.update(data: chunk)
                return UInt64(chunk.count)
            }
            if readCount == 0 { break }
            archiveByteCount += readCount
        }
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()

        succeeded = true
        return ArchiveArtifact(
            fileURL: destinationArchiveURL,
            archiveByteCount: archiveByteCount,
            payloadByteCount: totalPayloadBytes,
            sha256: digest,
            entryCount: entryCount,
            topLevelNames: topLevelNames
        )
    }

    /// Streams `archiveURL` into a private staging directory on the same volume, verifies SHA-256,
    /// restores directory permissions bottom-up AFTER file writes, and atomically publishes to `destinationRoot`.
    /// Convenience wrapper returning only the extracted top-level item URLs.
    public static func unpackFromFile(
        archiveURL: URL,
        expectedSHA256: String? = nil,
        to destinationRoot: URL,
        maxPayloadBytes: UInt64 = MacLinkConstants.defaultMaxArchivePayloadBytes
    ) throws -> [URL] {
        try unpackFromFileWithRoot(
            archiveURL: archiveURL,
            expectedSHA256: expectedSHA256,
            to: destinationRoot,
            maxPayloadBytes: maxPayloadBytes
        ).topLevelItems
    }

    /// H01 + Q04 + F05 + R01: Full FD-anchored streaming unpack returning BOTH the actual published root directory
    /// (including any `-2`/`-3` collision suffix) and the extracted top-level item URLs.
    public static func unpackFromFileWithRoot(
        archiveURL: URL,
        expectedSHA256: String? = nil,
        to destinationRoot: URL,
        maxPayloadBytes: UInt64 = MacLinkConstants.defaultMaxArchivePayloadBytes,
        maxArchiveEntries: Int = MacLinkConstants.maxArchiveEntries
    ) throws -> UnpackedArchiveResult {
        let fm = FileManager.default
        let archiveAttrs = try fm.attributesOfItem(atPath: archiveURL.path)
        let archiveSize = (archiveAttrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard archiveSize >= 9 else {
            throw MacLinkError.truncatedFrame
        }
        guard archiveSize <= maxPayloadBytes + MacLinkConstants.archiveHeaderOverheadAllowance else {
            throw MacLinkError.archiveTooLarge(archiveSize)
        }

        // Check available volume space on destination parent (need archiveSize + 32 MiB margin)
        let destParent = destinationRoot.deletingLastPathComponent()
        try fm.createDirectory(at: destParent, withIntermediateDirectories: true)
        if let avail = availableVolumeBytes(at: destParent) {
            let needed = archiveSize + (32 * 1024 * 1024)
            if avail < needed {
                throw MacLinkError.insufficientDiskSpace(required: needed, available: avail)
            }
        }

        // Pass 1 (if expectedSHA256 given): verify whole-archive SHA-256 before writing anything to target
        if let expected = expectedSHA256 {
            let actual = try sha256OfFile(archiveURL)
            guard actual.lowercased() == expected.lowercased() else {
                throw MacLinkError.checksumMismatch(expected: expected, actual: actual)
            }
        }

        // Create isolated private staging directory on the SAME volume anchored to `destParentFD` (H01)
        let canonicalDestParent = destParent.resolvingSymlinksInPath().standardizedFileURL
        let destParentFD = Darwin.open(canonicalDestParent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard destParentFD >= 0 else {
            throw MacLinkError.ioFailure("Failed to open destination parent directory (errno \(errno))")
        }
        defer { Darwin.close(destParentFD) }

        struct DirIdentity: Hashable {
            let dev: dev_t
            let ino: ino_t
        }

        func statIdentity(of fd: Int32, pathLabel: String) throws -> DirIdentity {
            var st = Darwin.stat()
            guard Darwin.fstat(fd, &st) == 0 else {
                throw MacLinkError.ioFailure("fstat failed for \(pathLabel) (errno \(errno))")
            }
            guard (st.st_mode & S_IFMT) == S_IFDIR else {
                throw MacLinkError.unsafeArchivePath("Non-directory inode for \(pathLabel)")
            }
            return DirIdentity(dev: st.st_dev, ino: st.st_ino)
        }

        func livePath(of fd: Int32) -> String? {
            var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
            guard Darwin.fcntl(fd, F_GETPATH, &buf) == 0 else { return nil }
            return buf.withUnsafeBufferPointer { ptr in
                guard let base = ptr.baseAddress else { return nil }
                return String(cString: base)
            }
        }

        func lstatDirectoryIdentity(at path: String) -> DirIdentity? {
            var st = Darwin.stat()
            guard Darwin.lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { return nil }
            return DirIdentity(dev: st.st_dev, ino: st.st_ino)
        }

        func verifyFreshlyCreatedDirectory(fd: Int32, pathLabel: String, allowGroupOtherBits: Bool = false) throws -> DirIdentity {
            var st = Darwin.stat()
            guard Darwin.fstat(fd, &st) == 0 else {
                throw MacLinkError.ioFailure("fstat failed for \(pathLabel) (errno \(errno))")
            }
            guard (st.st_mode & S_IFMT) == S_IFDIR else {
                throw MacLinkError.unsafeArchivePath("Non-directory inode for \(pathLabel)")
            }
            // H01 hardening: Freshly created private staging dirs MUST belong to our EUID and contain zero unexpected entries/modes!
            guard st.st_uid == Darwin.geteuid(),
                  (allowGroupOtherBits || (st.st_mode & 0o077) == 0),
                  st.st_nlink == 2 else {
                throw MacLinkError.unsafeArchivePath("Created directory ownership/mode/link-count check failed for \(pathLabel)")
            }
            return DirIdentity(dev: st.st_dev, ino: st.st_ino)
        }

        /// Declared ahead of cleanup defer so identity-verified recursive cleanup can strictly verify every child subdir AND file `(dev, ino)` (H01).
        var dirIdentityByPathBytes: [[UInt8]: DirIdentity] = [:]
        var fileIdentityByPathBytes: [[UInt8]: DirIdentity] = [:]

        /// H01 fix: Pure FD-anchored, per-subdir `(dev, ino)`-verified recursive cleanup!
        /// Refuses to modify permissions, descend into, or delete any directory not recorded as created by this unpack,
        /// and performs ALL permission changes strictly via `fchmod(verifiedFD, 0o700)` AFTER identity verification!
        /// Because restrictive modes lacking `0o700` are deferred until post-publish, `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`
        /// always succeeds during staging/rollback without any name-based `fchmodat` or `O_EVTONLY` workarounds.
        func emptyDirectoryAnchored(dirFD: Int32, dirPathBytes: [UInt8]) {
            _ = Darwin.fchmod(dirFD, 0o700)
            let scanFD = Darwin.dup(dirFD)
            guard scanFD >= 0 else { return }
            guard let dirPtr = Darwin.fdopendir(scanFD) else {
                Darwin.close(scanFD)
                return
            }
            defer { Darwin.closedir(dirPtr) }
            while let entryPtr = Darwin.readdir(dirPtr) {
                var nameBuf = entryPtr.pointee.d_name
                let nameBufCap = MemoryLayout.size(ofValue: nameBuf)
                let entryName = withUnsafePointer(to: &nameBuf) { ptr in
                    ptr.withMemoryRebound(to: CChar.self, capacity: nameBufCap) {
                        String(cString: $0)
                    }
                }
                if entryName == "." || entryName == ".." { continue }
                let childPathBytes = dirPathBytes.isEmpty
                    ? Array(entryName.utf8)
                    : (dirPathBytes + [0x2F] + Array(entryName.utf8))
                // H01 hardening: Only unlink non-directory files whose `(dev, ino)` matches a file we atomically created (`O_CREAT | O_EXCL`)!
                if let expectedFileIdent = fileIdentityByPathBytes[childPathBytes] {
                    var fst = Darwin.stat()
                    if Darwin.fstatat(dirFD, entryName, &fst, AT_SYMLINK_NOFOLLOW) == 0,
                       (fst.st_mode & S_IFMT) == S_IFREG,
                       DirIdentity(dev: fst.st_dev, ino: fst.st_ino) == expectedFileIdent {
                        _ = Darwin.unlinkat(dirFD, entryName, 0)
                    }
                    continue
                }
                guard let expectedChildIdent = dirIdentityByPathBytes[childPathBytes] else {
                    continue
                }
                var st = Darwin.stat()
                guard Darwin.fstatat(dirFD, entryName, &st, AT_SYMLINK_NOFOLLOW) == 0,
                      (st.st_mode & S_IFMT) == S_IFDIR,
                      DirIdentity(dev: st.st_dev, ino: st.st_ino) == expectedChildIdent else {
                    continue
                }
                let childFD = Darwin.openat(dirFD, entryName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                guard childFD >= 0 else { continue }
                guard (try? statIdentity(of: childFD, pathLabel: entryName)) == expectedChildIdent else {
                    Darwin.close(childFD)
                    continue
                }
                emptyDirectoryAnchored(dirFD: childFD, dirPathBytes: childPathBytes)
                // Re-verify name still maps to the verified inode while `childFD` keeps it pinned before rmdir
                var stPost = Darwin.stat()
                let sameBeforeRmdir = Darwin.fstatat(dirFD, entryName, &stPost, AT_SYMLINK_NOFOLLOW) == 0
                    && (stPost.st_mode & S_IFMT) == S_IFDIR
                    && DirIdentity(dev: stPost.st_dev, ino: stPost.st_ino) == expectedChildIdent
                Darwin.close(childFD)
                if sameBeforeRmdir {
                    _ = Darwin.unlinkat(dirFD, entryName, AT_REMOVEDIR)
                }
            }
        }

        func removeStagingAnchored(parentFD: Int32, name: String, expectedIdentity: DirIdentity?) {
            // H01 fix: If staging root identity was never verified (early open/fstat failure), touch NOTHING by name!
            guard let expected = expectedIdentity else {
                return
            }
            let checkFD = Darwin.openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            guard checkFD >= 0 else { return }
            guard (try? statIdentity(of: checkFD, pathLabel: "<staging-root>")) == expected else {
                Darwin.close(checkFD)
                return
            }
            emptyDirectoryAnchored(dirFD: checkFD, dirPathBytes: [])
            var stPost = Darwin.stat()
            let sameBeforeRmdir = Darwin.fstatat(parentFD, name, &stPost, AT_SYMLINK_NOFOLLOW) == 0
                && (stPost.st_mode & S_IFMT) == S_IFDIR
                && DirIdentity(dev: stPost.st_dev, ino: stPost.st_ino) == expected
            Darwin.close(checkFD)
            if sameBeforeRmdir {
                _ = Darwin.unlinkat(parentFD, name, AT_REMOVEDIR)
            }
        }

        guard let initialParentLivePath = livePath(of: destParentFD) else {
            throw MacLinkError.ioFailure("F_GETPATH failed on destination parent directory (errno \(errno))")
        }
        let initialParentIdentity = try statIdentity(of: destParentFD, pathLabel: "<dest-parent>")

        let stagingName = ".maclink-stage-\(UUID().uuidString)"
        guard Darwin.mkdirat(destParentFD, stagingName, 0o700) == 0 else {
            throw MacLinkError.ioFailure("Failed to create staging directory (errno \(errno))")
        }
        // H01 + E03 fix: Register `close(stagingFD)` OUTERMOST so LIFO defer executes identity-verified cleanup BEFORE
        // closing `stagingFD` (keeping root `(dev, ino)` pinned throughout cleanup!), and track `activeCleanupName`
        // across rename so post-rename failures roll back our verified directory cleanly!
        var stagingFD: Int32 = -1
        defer {
            if stagingFD >= 0 { Darwin.close(stagingFD) }
        }
        var activeCleanupName: String? = stagingName
        var stagingRootIdentityOpt: DirIdentity? = nil
        defer {
            if let cleanupName = activeCleanupName {
                removeStagingAnchored(parentFD: destParentFD, name: cleanupName, expectedIdentity: stagingRootIdentityOpt)
            }
        }

        stagingFD = Darwin.openat(destParentFD, stagingName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard stagingFD >= 0 else {
            throw MacLinkError.ioFailure("Failed to open staging directory (errno \(errno))")
        }

        let stagingRootIdentity = try verifyFreshlyCreatedDirectory(fd: stagingFD, pathLabel: "<staging-root>")
        stagingRootIdentityOpt = stagingRootIdentity
        let canonicalStaging = canonicalDestParent.appendingPathComponent(stagingName, isDirectory: true).standardizedFileURL

        let inHandle = try FileHandle(forReadingFrom: archiveURL)
        defer { try? inHandle.close() }

        func readExact(_ count: Int) throws -> Data {
            var out = Data(capacity: count)
            while out.count < count {
                guard let piece = try inHandle.read(upToCount: count - out.count), !piece.isEmpty else {
                    throw MacLinkError.truncatedFrame
                }
                out.append(piece)
            }
            return out
        }

        let headerBytes = [UInt8](try readExact(9))
        for i in 0..<5 {
            guard headerBytes[i] == MacLinkConstants.archiveMagic[i] else {
                throw MacLinkError.invalidMagic
            }
        }
        let entryCount = Int(FrameCodec.readUInt32BE(headerBytes, offset: 5))
        guard entryCount > 0, entryCount <= maxArchiveEntries else {
            throw MacLinkError.archiveTooLarge(archiveSize)
        }

        var extractedPayloadBytes: UInt64 = 0
        var topLevelOrder: [String] = []
        var seenTop: Set<String> = []
        var seenNormalizedPaths: Set<String> = []
        /// F05 + R01 fix: Exact raw UTF-8 byte-keyed registries + compact tree structure for O(N) post-order DFS verification!
        var explicitDirectoryPathBytes: Set<[UInt8]> = []
        var implicitDirectoryPathBytes: Set<[UInt8]> = []
        var seenDirInodes: Set<DirIdentity> = []
        var dirChildrenByParentBytes: [[UInt8]: [(leaf: String, pathBytes: [UInt8], expectedIdentity: DirIdentity)]] = [:]
        var explicitDirModeByPathBytes: [[UInt8]: mode_t] = [:]
        var totalCreatedDirCount = 0

        /// J04 fix: Check directory budget strictly BEFORE calling `mkdirat` so an over-budget directory is never created unregistered!
        func ensureDirectoryBudgetAvailable() throws {
            guard totalCreatedDirCount < maxArchiveEntries else {
                throw MacLinkError.archiveTooLarge(extractedPayloadBytes)
            }
        }

        func registerCreatedDirectory(parentBytes: [UInt8], leafName: String, pathBytes: [UInt8], identity: DirIdentity, explicit: Bool) {
            totalCreatedDirCount += 1
            seenDirInodes.insert(identity)
            dirIdentityByPathBytes[pathBytes] = identity
            dirChildrenByParentBytes[parentBytes, default: []].append((leafName, pathBytes, identity))
            if explicit {
                explicitDirectoryPathBytes.insert(pathBytes)
            } else {
                implicitDirectoryPathBytes.insert(pathBytes)
            }
        }

        /// Opens/creates ancestor directory chain strictly via `openat(O_DIRECTORY | O_NOFOLLOW)` + `mkdirat` + `fstat(dev, ino)`,
        /// guaranteeing ZERO canonical-equivalence path reuse, ZERO symlink traversal, ZERO silent re-creation (F05), and ZERO FD leaks (N04).
        func openParentDirectoryFD(for ancestors: [String]) throws -> Int32 {
            var currentFD = Darwin.dup(stagingFD)
            guard currentFD >= 0 else {
                throw MacLinkError.ioFailure("dup stagingFD failed (errno \(errno))")
            }
            defer {
                if currentFD >= 0 { Darwin.close(currentFD) }
            }
            var prefixBytes: [UInt8] = []
            for comp in ancestors {
                let parentBytes = prefixBytes
                if !prefixBytes.isEmpty { prefixBytes.append(0x2F) } // '/'
                prefixBytes.append(contentsOf: comp.utf8)
                let label = String(decoding: prefixBytes, as: UTF8.self)

                // J04 fix: Check budget strictly before `mkdirat` if this path is not yet registered
                if dirIdentityByPathBytes[prefixBytes] == nil {
                    try ensureDirectoryBudgetAvailable()
                }
                let mkRes = Darwin.mkdirat(currentFD, comp, 0o700)
                if mkRes == 0 {
                    // F05 fix: If this exact path was previously registered, it vanished and was recreated -> reject immediately!
                    guard dirIdentityByPathBytes[prefixBytes] == nil,
                          !explicitDirectoryPathBytes.contains(prefixBytes),
                          !implicitDirectoryPathBytes.contains(prefixBytes) else {
                        throw MacLinkError.unsafeArchivePath("Directory vanished and was recreated during unpack: \(label)")
                    }
                    let nextFD = Darwin.openat(currentFD, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                    Darwin.close(currentFD)
                    currentFD = -1
                    guard nextFD >= 0 else {
                        if errno == ELOOP || errno == ENOTDIR {
                            throw MacLinkError.unsafeArchivePath("Non-directory or symlink component in path: \(label)")
                        }
                        throw MacLinkError.ioFailure("openat failed for \(label) (errno \(errno))")
                    }
                    // N04 + H01 fix: guarantee `nextFD` closes if verification throws!
                    let ident: DirIdentity
                    do {
                        ident = try verifyFreshlyCreatedDirectory(fd: nextFD, pathLabel: label)
                    } catch {
                        Darwin.close(nextFD)
                        throw error
                    }
                    guard !seenDirInodes.contains(ident) else {
                        Darwin.close(nextFD)
                        throw MacLinkError.unsafeArchivePath("Duplicate directory inode detected for \(label)")
                    }
                    registerCreatedDirectory(parentBytes: parentBytes, leafName: comp, pathBytes: prefixBytes, identity: ident, explicit: false)
                    currentFD = nextFD
                } else if errno == EEXIST {
                    // Strictly require EXACT raw UTF-8 byte match (rejects NFC vs NFD & Unicode case-folding aliases!)
                    guard let recordedIdent = dirIdentityByPathBytes[prefixBytes],
                          (explicitDirectoryPathBytes.contains(prefixBytes) || implicitDirectoryPathBytes.contains(prefixBytes)) else {
                        throw MacLinkError.unsafeArchivePath("File system directory collision on ancestor: \(label)")
                    }
                    let nextFD = Darwin.openat(currentFD, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                    Darwin.close(currentFD)
                    currentFD = -1
                    guard nextFD >= 0 else {
                        if errno == ELOOP || errno == ENOTDIR {
                            throw MacLinkError.unsafeArchivePath("Non-directory or symlink component in path: \(label)")
                        }
                        throw MacLinkError.ioFailure("openat failed for \(label) (errno \(errno))")
                    }
                    // N04 fix: guarantee `nextFD` closes if `statIdentity` throws!
                    let actualIdent: DirIdentity
                    do {
                        actualIdent = try statIdentity(of: nextFD, pathLabel: label)
                    } catch {
                        Darwin.close(nextFD)
                        throw error
                    }
                    guard actualIdent == recordedIdent else {
                        Darwin.close(nextFD)
                        throw MacLinkError.unsafeArchivePath("Directory identity changed during unpack for \(label)")
                    }
                    currentFD = nextFD
                } else {
                    throw MacLinkError.ioFailure("mkdirat failed for \(label) (errno \(errno))")
                }
            }
            let resultFD = currentFD
            currentFD = -1
            return resultFD
        }

        for _ in 0..<entryCount {
            let meta = [UInt8](try readExact(7))
            let typeByte = meta[0]
            let mode = mode_t(FrameCodec.readUInt16BE(meta, offset: 1) & 0o777)
            let pathLen = Int(FrameCodec.readUInt32BE(meta, offset: 3))
            guard pathLen > 0, pathLen <= MacLinkConstants.maxArchivePathLength else {
                throw MacLinkError.unsafeArchivePath("<invalid-length>")
            }
            let pathData = try readExact(pathLen)
            guard let rawPath = String(data: pathData, encoding: .utf8) else {
                throw MacLinkError.invalidPayload("Non-UTF8 path inside archive")
            }
            let safePath = try validateRelativePath(rawPath)
            let exactPathBytes = [UInt8](pathData)
            // S0-08: reject duplicate or case-colliding paths on case-insensitive APFS
            let normalizedPath = safePath.precomposedStringWithCanonicalMapping.lowercased()
            guard !seenNormalizedPaths.contains(normalizedPath) else {
                throw MacLinkError.unsafeArchivePath("Duplicate or case-colliding archive entry: \(safePath)")
            }
            seenNormalizedPaths.insert(normalizedPath)

            let lenBytes = [UInt8](try readExact(8))
            let dataLen = FrameCodec.readUInt64BE(lenBytes, offset: 0)
            let (nextExtracted, overflow) = extractedPayloadBytes.addingReportingOverflow(dataLen)
            guard !overflow, nextExtracted <= maxPayloadBytes else {
                throw MacLinkError.archiveTooLarge(overflow ? UInt64.max : nextExtracted)
            }
            extractedPayloadBytes = nextExtracted

            let targetURL = canonicalStaging.appendingPathComponent(safePath).standardizedFileURL
            guard targetURL.path.hasPrefix(canonicalStaging.path + "/") else {
                throw MacLinkError.unsafeArchivePath(safePath)
            }

            let componentByteSlices = pathData.split(separator: 0x2F, omittingEmptySubsequences: false)
            let components = componentByteSlices.map { String(decoding: $0, as: UTF8.self) }
            guard let leafName = components.last else {
                throw MacLinkError.unsafeArchivePath(safePath)
            }
            let ancestors = Array(components.dropLast())

            if let firstComp = components.first, !seenTop.contains(firstComp) {
                seenTop.insert(firstComp)
                topLevelOrder.append(firstComp)
            }

            if typeByte == entryTypeDirectory {
                guard dataLen == 0 else {
                    throw MacLinkError.invalidPayload("Directory entry has non-zero payload")
                }
                let parentFD = try openParentDirectoryFD(for: ancestors)
                defer { Darwin.close(parentFD) }

                let parentPathBytes: [UInt8] = ancestors.isEmpty ? [] : Array(ancestors.joined(separator: "/").utf8)
                // J04 fix: Check budget strictly before `mkdirat` if this path is not yet registered
                if dirIdentityByPathBytes[exactPathBytes] == nil {
                    try ensureDirectoryBudgetAvailable()
                }
                let mkRes = Darwin.mkdirat(parentFD, leafName, 0o700)
                if mkRes == 0 {
                    // F05 fix: Refuse silent recreation if this exact directory path was already registered!
                    guard dirIdentityByPathBytes[exactPathBytes] == nil,
                          !implicitDirectoryPathBytes.contains(exactPathBytes),
                          !explicitDirectoryPathBytes.contains(exactPathBytes) else {
                        throw MacLinkError.unsafeArchivePath("Directory vanished and was recreated during unpack: \(safePath)")
                    }
                    let verifyFD = Darwin.openat(parentFD, leafName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                    guard verifyFD >= 0 else {
                        throw MacLinkError.ioFailure("openat failed after mkdirat for \(safePath) (errno \(errno))")
                    }
                    defer { Darwin.close(verifyFD) }
                    let dirIdent = try verifyFreshlyCreatedDirectory(fd: verifyFD, pathLabel: safePath)
                    guard !seenDirInodes.contains(dirIdent) else {
                        throw MacLinkError.unsafeArchivePath("Duplicate directory inode on path: \(safePath)")
                    }
                    registerCreatedDirectory(parentBytes: parentPathBytes, leafName: leafName, pathBytes: exactPathBytes, identity: dirIdent, explicit: true)
                } else if errno == EEXIST {
                    // Only permit reusing if this EXACT raw UTF-8 path was previously created implicitly for an earlier child entry
                    guard let recordedIdent = dirIdentityByPathBytes[exactPathBytes],
                          implicitDirectoryPathBytes.contains(exactPathBytes),
                          !explicitDirectoryPathBytes.contains(exactPathBytes) else {
                        throw MacLinkError.unsafeArchivePath("File system collision on directory path: \(safePath)")
                    }
                    let verifyFD = Darwin.openat(parentFD, leafName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                    guard verifyFD >= 0 else {
                        throw MacLinkError.unsafeArchivePath("Directory collision with non-directory: \(safePath)")
                    }
                    defer { Darwin.close(verifyFD) }
                    let actualIdent = try statIdentity(of: verifyFD, pathLabel: safePath)
                    guard actualIdent == recordedIdent else {
                        throw MacLinkError.unsafeArchivePath("Directory identity changed before explicit entry: \(safePath)")
                    }
                    explicitDirectoryPathBytes.insert(exactPathBytes)
                } else {
                    throw MacLinkError.ioFailure("Failed to create directory \(safePath) (errno \(errno))")
                }
                explicitDirModeByPathBytes[exactPathBytes] = mode
            } else if typeByte == entryTypeFile {
                let parentFD = try openParentDirectoryFD(for: ancestors)
                defer { Darwin.close(parentFD) }

                let fd = Darwin.openat(parentFD, leafName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o644)
                guard fd >= 0 else {
                    if errno == EEXIST || errno == ELOOP || errno == EISDIR {
                        throw MacLinkError.unsafeArchivePath("File system collision on path: \(safePath)")
                    }
                    throw MacLinkError.ioFailure("Failed to create file \(safePath) (errno \(errno))")
                }
                let outFile = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                var fSt = Darwin.stat()
                guard Darwin.fstat(fd, &fSt) == 0 else {
                    throw MacLinkError.ioFailure("fstat failed for file \(safePath) (errno \(errno))")
                }
                guard (fSt.st_mode & S_IFMT) == S_IFREG else {
                    throw MacLinkError.unsafeArchivePath("Non-regular file created for \(safePath)")
                }
                fileIdentityByPathBytes[exactPathBytes] = DirIdentity(dev: fSt.st_dev, ino: fSt.st_ino)
                var remaining = dataLen
                while remaining > 0 {
                    let copied: UInt64 = try autoreleasepool {
                        let sliceSize = Int(min(UInt64(MacLinkConstants.streamingBufferSize), remaining))
                        let chunk = try readExact(sliceSize)
                        try outFile.write(contentsOf: chunk)
                        return UInt64(chunk.count)
                    }
                    remaining -= copied
                }
                guard Darwin.fchmod(fd, mode) == 0 else {
                    throw MacLinkError.ioFailure("fchmod failed for file \(safePath) (errno \(errno))")
                }
                try outFile.close()
            } else {
                throw MacLinkError.invalidPayload("Unknown archive entry type \(typeByte)")
            }
        }

        // F05 + R01 + N04 + H01 + K01 fix: Single O(N) post-order DFS verifies EVERY implicit & explicit directory node
        // with exact `(dev, ino)` identity bottom-up (depth <= 64 open FDs). Keep owner `0o700` rwx bits during staging
        // so rollback always works via `O_RDONLY`, AND hold open verified FDs strictly for restrictive directories
        // (`(explicitMode & 0o700) != 0o700`, capped at 64) so post-publish permission application is 100% atomic/rollbackable!
        let maxRestrictiveDirs = 64
        var heldRestrictiveDirs: [(fd: Int32, rollbackMode: mode_t, targetMode: mode_t)] = []
        var restrictiveCommitted = false
        defer {
            for item in heldRestrictiveDirs {
                if !restrictiveCommitted {
                    _ = Darwin.fchmod(item.fd, item.rollbackMode)
                }
                Darwin.close(item.fd)
            }
        }
        func verifyAndRestoreSubtree(parentFD: Int32, parentPathBytes: [UInt8]) throws {
            guard let children = dirChildrenByParentBytes[parentPathBytes] else { return }
            for child in children {
                let label = String(decoding: child.pathBytes, as: UTF8.self)
                let childFD = Darwin.openat(parentFD, child.leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                guard childFD >= 0 else {
                    throw MacLinkError.unsafeArchivePath("Directory vanished or became non-directory before publish: \(label)")
                }
                var transferredFD = false
                defer { if !transferredFD { Darwin.close(childFD) } }
                let ident = try statIdentity(of: childFD, pathLabel: label)
                guard ident == child.expectedIdentity else {
                    throw MacLinkError.unsafeArchivePath("Directory identity mismatch before publish: \(label)")
                }
                try verifyAndRestoreSubtree(parentFD: childFD, parentPathBytes: child.pathBytes)
                if let explicitMode = explicitDirModeByPathBytes[child.pathBytes] {
                    if (explicitMode & 0o700) != 0o700 {
                        guard heldRestrictiveDirs.count < maxRestrictiveDirs else {
                            throw MacLinkError.unsafeArchivePath("Archive exceeds limit of \(maxRestrictiveDirs) restrictive directories")
                        }
                        let stagingMode = explicitMode | 0o700
                        guard Darwin.fchmod(childFD, stagingMode) == 0 else {
                            throw MacLinkError.ioFailure("fchmod failed for directory \(label) (errno \(errno))")
                        }
                        // Hold verified FD open in post-order so post-publish restrictive chmod + rollback never need name lookups!
                        heldRestrictiveDirs.append((fd: childFD, rollbackMode: stagingMode, targetMode: explicitMode))
                        transferredFD = true
                    } else {
                        guard Darwin.fchmod(childFD, explicitMode) == 0 else {
                            throw MacLinkError.ioFailure("fchmod failed for directory \(label) (errno \(errno))")
                        }
                    }
                }
            }
        }
        try verifyAndRestoreSubtree(parentFD: stagingFD, parentPathBytes: [])

        // H01 + E03 fix: Pin `stagingFD` open across the ENTIRE publish loop (and cleanup!), re-verify `stagingName`
        // before EVERY `renameatx_np(RENAME_EXCL)` attempt, verify `postFD == stagingRootIdentity` immediately after
        // rename, roll back `finalName` on post-rename error, AND verify live kernel paths via `F_GETPATH` + `lstat`!
        let baseName = destinationRoot.lastPathComponent
        var finalName = baseName
        var suffix = 2
        let finalPublishedRoot: URL
        while true {
            let preFD = Darwin.openat(destParentFD, stagingName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            guard preFD >= 0 else {
                throw MacLinkError.unsafeArchivePath("Staging root vanished before publish (errno \(errno))")
            }
            let preIdent: DirIdentity
            do {
                preIdent = try statIdentity(of: preFD, pathLabel: "<staging-root>")
            } catch {
                Darwin.close(preFD)
                throw error
            }
            Darwin.close(preFD)
            guard preIdent == stagingRootIdentity else {
                throw MacLinkError.unsafeArchivePath("Staging root identity changed before publish")
            }

            if Darwin.renameatx_np(destParentFD, stagingName, destParentFD, finalName, UInt32(RENAME_EXCL)) == 0 {
                activeCleanupName = finalName
                let postFD = Darwin.openat(destParentFD, finalName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                guard postFD >= 0 else {
                    // E03 fix: Preserve `activeCleanupName` so defer attempts identity-verified rollback
                    // (`removeStagingAnchored` verifies `(dev, ino) == stagingRootIdentity` before touching anything).
                    throw MacLinkError.unsafeArchivePath("Published directory vanished or could not be reopened after publish (errno \(errno))")
                }
                defer { Darwin.close(postFD) }
                let publishedIdent = try statIdentity(of: postFD, pathLabel: finalName)
                guard publishedIdent == stagingRootIdentity else {
                    activeCleanupName = nil
                    throw MacLinkError.unsafeArchivePath("Published directory identity mismatch (staging root replaced during publish)")
                }
                guard Darwin.fchmod(postFD, 0o755) == 0 else {
                    throw MacLinkError.ioFailure("fchmod failed on published directory (errno \(errno))")
                }
                guard let parentLivePath = livePath(of: destParentFD),
                      let publishedLivePath = livePath(of: postFD),
                      parentLivePath == initialParentLivePath,
                      lstatDirectoryIdentity(at: parentLivePath) == initialParentIdentity,
                      URL(fileURLWithPath: publishedLivePath).deletingLastPathComponent().path == parentLivePath,
                      lstatDirectoryIdentity(at: publishedLivePath) == stagingRootIdentity else {
                    throw MacLinkError.unsafeArchivePath("Published directory or parent path changed concurrently during publish")
                }
                // K01 fix: Apply restrictive modes strictly via pre-verified open FDs (atomic rollback to `0o700` on ANY error!),
                // re-verify live kernel paths AFTER applying modes, and ONLY clear `activeCleanupName` once everything succeeds!
                for item in heldRestrictiveDirs {
                    guard Darwin.fchmod(item.fd, item.targetMode) == 0 else {
                        throw MacLinkError.ioFailure("Final restrictive fchmod failed on published directory (errno \(errno))")
                    }
                }
                guard let finalParentLivePath = livePath(of: destParentFD),
                      let finalPublishedLivePath = livePath(of: postFD),
                      finalParentLivePath == initialParentLivePath,
                      lstatDirectoryIdentity(at: finalParentLivePath) == initialParentIdentity,
                      URL(fileURLWithPath: finalPublishedLivePath).deletingLastPathComponent().path == finalParentLivePath,
                      lstatDirectoryIdentity(at: finalPublishedLivePath) == stagingRootIdentity else {
                    throw MacLinkError.unsafeArchivePath("Published directory or parent path changed concurrently during final permission restore")
                }
                finalPublishedRoot = URL(fileURLWithPath: finalPublishedLivePath, isDirectory: true)
                restrictiveCommitted = true
                activeCleanupName = nil
                break
            }
            if errno == EEXIST {
                finalName = "\(baseName)-\(suffix)"
                suffix += 1
                continue
            }
            throw MacLinkError.ioFailure("Atomic publish renameatx_np failed (errno \(errno))")
        }

        return UnpackedArchiveResult(
            publishedDirectory: finalPublishedRoot,
            topLevelItems: topLevelOrder.map { finalPublishedRoot.appendingPathComponent($0) }
        )
    }

    public static func sha256OfFile(_ fileURL: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let count: Int = try autoreleasepool {
                guard let chunk = try handle.read(upToCount: MacLinkConstants.streamingBufferSize), !chunk.isEmpty else {
                    return 0
                }
                hasher.update(data: chunk)
                return chunk.count
            }
            if count == 0 { break }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    public static func availableVolumeBytes(at dirURL: URL) -> UInt64? {
        guard let vals = try? dirURL.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey, .volumeAvailableCapacityKey]) else {
            return nil
        }
        if let important = vals.volumeAvailableCapacityForImportantUsage, important > 0 {
            return UInt64(important)
        }
        if let basic = vals.volumeAvailableCapacity, basic > 0 {
            return UInt64(basic)
        }
        return nil
    }

    // MARK: - Small-item convenience wrappers (for unit tests)

    public static func pack(urls: [URL], maxBytes: UInt64 = MacLinkConstants.defaultMaxArchivePayloadBytes) throws -> (data: Data, sha256: String, entryCount: Int, topLevelNames: [String]) {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("mlar-\(UUID().uuidString).part")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let art = try packToFile(urls: urls, destinationArchiveURL: tmp, maxPayloadBytes: maxBytes)
        let data = try Data(contentsOf: tmp)
        return (data, art.sha256, art.entryCount, art.topLevelNames)
    }

    public static func unpack(data: Data, expectedSHA256: String? = nil, to destinationRoot: URL, maxBytes: UInt64 = MacLinkConstants.defaultMaxArchivePayloadBytes) throws -> [URL] {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("mlar-in-\(UUID().uuidString).part")
        defer { try? FileManager.default.removeItem(at: tmp) }
        try data.write(to: tmp, options: .atomic)
        return try unpackFromFile(archiveURL: tmp, expectedSHA256: expectedSHA256, to: destinationRoot, maxPayloadBytes: maxBytes)
    }

    private static func posixPermissions(of url: URL) -> UInt16 {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let perm = attrs[.posixPermissions] as? NSNumber else {
            return 0o644
        }
        return UInt16(perm.uint16Value & 0o777)
    }

    private static func uniqueTopName(_ name: String, used: inout Set<String>) -> String {
        let base = name.isEmpty ? "item" : name
        let normBase = base.precomposedStringWithCanonicalMapping.lowercased()
        if !used.contains(normBase) {
            used.insert(normBase)
            return base
        }
        var suffix = 2
        while used.contains("\(normBase)-\(suffix)") {
            suffix += 1
        }
        let unique = "\(base)-\(suffix)"
        used.insert("\(normBase)-\(suffix)")
        return unique
    }
}
