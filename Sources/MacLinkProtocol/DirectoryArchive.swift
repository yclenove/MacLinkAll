// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CryptoKit
import Foundation

public struct ArchiveSummary: Sendable {
    public let data: Data
    public let sha256: String
    public let entryCount: Int
    public let topLevelNames: [String]
}

/// Deterministic, dependency-free directory & file tree archive (`MLAR1`)
/// with strict path-traversal, symlink rejection, empty-directory preservation,
/// Unicode filename support, and whole-archive SHA-256 verification.
public enum DirectoryArchive {
    private static let entryTypeFile: UInt8 = 0
    private static let entryTypeDirectory: UInt8 = 1

    public static func validateRelativePath(_ rawPath: String) throws -> String {
        guard !rawPath.isEmpty else {
            throw MacLinkError.unsafeArchivePath("<empty>")
        }
        guard !rawPath.utf8.contains(0) else {
            throw MacLinkError.unsafeArchivePath(rawPath)
        }
        guard !rawPath.hasPrefix("/"), !rawPath.hasPrefix("\\"), !rawPath.contains("\\") else {
            throw MacLinkError.unsafeArchivePath(rawPath)
        }
        let components = rawPath.split(separator: "/", omittingEmptySubsequences: false)
        for comp in components {
            if comp.isEmpty || comp == "." || comp == ".." {
                throw MacLinkError.unsafeArchivePath(rawPath)
            }
            if comp.contains(":") && components.count == 1 && comp.count == 2 {
                throw MacLinkError.unsafeArchivePath(rawPath)
            }
        }
        return rawPath
    }

    public static func pack(
        urls: [URL],
        maxBytes: UInt64 = MacLinkConstants.defaultMaxArchiveBytes
    ) throws -> ArchiveSummary {
        let fm = FileManager.default
        var entries: [(isDir: Bool, mode: UInt16, relPath: String, data: Data)] = []
        var totalPayloadBytes: UInt64 = 0
        var topLevelNames: [String] = []
        var usedTopNames: Set<String> = []

        for rawURL in urls {
            let resolvedURL = (rawURL as NSURL).filePathURL ?? rawURL
            let standardized = resolvedURL.standardizedFileURL
            let baseName = uniqueTopName(standardized.lastPathComponent, used: &usedTopNames)
            let safeBase = try validateRelativePath(baseName)
            topLevelNames.append(safeBase)

            let resourceValues = try standardized.resourceValues(forKeys: [
                .isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey,
            ])
            if resourceValues.isSymbolicLink == true {
                continue
            }

            if resourceValues.isDirectory == true {
                let dirMode = posixPermissions(of: standardized)
                entries.append((true, dirMode, safeBase, Data()))

                var queue: [(dirURL: URL, relPrefix: String)] = [(standardized, safeBase)]
                while !queue.isEmpty {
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
                            entries.append((true, mode, fullRel, Data()))
                            queue.append((child, fullRel))
                        } else if childValues.isRegularFile == true {
                            let fileData = try Data(contentsOf: child, options: .mappedIfSafe)
                            totalPayloadBytes += UInt64(fileData.count)
                            if totalPayloadBytes > maxBytes {
                                throw MacLinkError.archiveTooLarge(totalPayloadBytes)
                            }
                            entries.append((false, mode, fullRel, fileData))
                        }
                        if entries.count > MacLinkConstants.maxArchiveEntries {
                            throw MacLinkError.archiveTooLarge(totalPayloadBytes)
                        }
                    }
                }
            } else if resourceValues.isRegularFile == true {
                let fileData = try Data(contentsOf: standardized, options: .mappedIfSafe)
                totalPayloadBytes += UInt64(fileData.count)
                if totalPayloadBytes > maxBytes {
                    throw MacLinkError.archiveTooLarge(totalPayloadBytes)
                }
                let mode = posixPermissions(of: standardized)
                entries.append((false, mode, safeBase, fileData))
            }
        }

        var archive = Data()
        archive.append(contentsOf: MacLinkConstants.archiveMagic)
        FrameCodec.appendUInt32BE(UInt32(entries.count), to: &archive)

        for entry in entries {
            archive.append(entry.isDir ? entryTypeDirectory : entryTypeFile)
            FrameCodec.appendUInt16BE(entry.mode, to: &archive)
            let pathBytes = Data(entry.relPath.utf8)
            FrameCodec.appendUInt32BE(UInt32(pathBytes.count), to: &archive)
            archive.append(pathBytes)
            FrameCodec.appendUInt64BE(UInt64(entry.data.count), to: &archive)
            if !entry.data.isEmpty {
                archive.append(entry.data)
            }
        }

        let digest = PairingCrypto.sha256Hex(archive)
        return ArchiveSummary(
            data: archive,
            sha256: digest,
            entryCount: entries.count,
            topLevelNames: topLevelNames
        )
    }

    public static func unpack(
        data: Data,
        expectedSHA256: String? = nil,
        to destinationRoot: URL,
        maxBytes: UInt64 = MacLinkConstants.defaultMaxArchiveBytes
    ) throws -> [URL] {
        if let expected = expectedSHA256 {
            let actual = PairingCrypto.sha256Hex(data)
            guard actual.lowercased() == expected.lowercased() else {
                throw MacLinkError.checksumMismatch(expected: expected, actual: actual)
            }
        }

        guard data.count >= 9 else {
            throw MacLinkError.truncatedFrame
        }
        let headerBytes = [UInt8](data.prefix(9))
        for i in 0..<5 {
            guard headerBytes[i] == MacLinkConstants.archiveMagic[i] else {
                throw MacLinkError.invalidMagic
            }
        }

        let entryCount = Int(FrameCodec.readUInt32BE(headerBytes, offset: 5))
        guard entryCount <= MacLinkConstants.maxArchiveEntries else {
            throw MacLinkError.archiveTooLarge(UInt64(data.count))
        }

        let fm = FileManager.default
        try fm.createDirectory(at: destinationRoot, withIntermediateDirectories: true)
        let canonicalDest = destinationRoot.resolvingSymlinksInPath().standardizedFileURL

        var cursor = 9
        var extractedBytes: UInt64 = 0
        var topLevelSet: [String] = []
        var seenTop: Set<String> = []

        for _ in 0..<entryCount {
            guard cursor + 15 <= data.count else {
                throw MacLinkError.truncatedFrame
            }
            let meta = [UInt8](data.subdata(in: cursor..<(cursor + 7)))
            let typeByte = meta[0]
            let mode = FrameCodec.readUInt16BE(meta, offset: 1)
            let pathLen = Int(FrameCodec.readUInt32BE(meta, offset: 3))
            cursor += 7

            guard cursor + pathLen + 8 <= data.count else {
                throw MacLinkError.truncatedFrame
            }
            let pathData = data.subdata(in: cursor..<(cursor + pathLen))
            cursor += pathLen

            guard let rawPath = String(data: pathData, encoding: .utf8) else {
                throw MacLinkError.invalidPayload("Non-UTF8 path inside archive")
            }
            let safePath = try validateRelativePath(rawPath)

            let lenBytes = [UInt8](data.subdata(in: cursor..<(cursor + 8)))
            let dataLen = FrameCodec.readUInt64BE(lenBytes, offset: 0)
            cursor += 8
            guard dataLen <= UInt64(data.count - cursor) else {
                throw MacLinkError.truncatedFrame
            }
            extractedBytes += dataLen
            guard extractedBytes <= maxBytes else {
                throw MacLinkError.archiveTooLarge(extractedBytes)
            }

            let targetURL = canonicalDest.appendingPathComponent(safePath).standardizedFileURL
            guard targetURL.path.hasPrefix(canonicalDest.path + "/") else {
                throw MacLinkError.unsafeArchivePath(safePath)
            }

            if let firstComp = safePath.split(separator: "/").first.map(String.init),
               !seenTop.contains(firstComp) {
                seenTop.insert(firstComp)
                topLevelSet.append(firstComp)
            }

            if typeByte == entryTypeDirectory {
                try fm.createDirectory(at: targetURL, withIntermediateDirectories: true)
                try? fm.setAttributes([.posixPermissions: Int(mode & 0o777)], ofItemAtPath: targetURL.path)
            } else if typeByte == entryTypeFile {
                let parent = targetURL.deletingLastPathComponent()
                try fm.createDirectory(at: parent, withIntermediateDirectories: true)
                let fileSlice = data.subdata(in: cursor..<(cursor + Int(dataLen)))
                try fileSlice.write(to: targetURL, options: .atomic)
                try? fm.setAttributes([.posixPermissions: Int(mode & 0o777)], ofItemAtPath: targetURL.path)
            } else {
                throw MacLinkError.invalidPayload("Unknown archive entry type \(typeByte)")
            }

            cursor += Int(dataLen)
        }

        return topLevelSet.map { canonicalDest.appendingPathComponent($0) }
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
        if !used.contains(base) {
            used.insert(base)
            return base
        }
        var suffix = 2
        while used.contains("\(base)-\(suffix)") {
            suffix += 1
        }
        let unique = "\(base)-\(suffix)"
        used.insert(unique)
        return unique
    }
}
