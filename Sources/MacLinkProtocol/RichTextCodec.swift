// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation

public struct RichTextRepresentation: Equatable, Sendable {
    public let plainText: String
    public let htmlData: Data?
    public let rtfData: Data?

    public init(plainText: String, htmlData: Data? = nil, rtfData: Data? = nil) {
        self.plainText = plainText
        self.htmlData = htmlData
        self.rtfData = rtfData
    }
}

/// Binary length-prefixed multi-representation rich text envelope (`MLRT1`)
/// preserving raw HTML + RTF + UTF-8 plain text with zero JSON/Base64 bloat.
public enum RichTextCodec {
    private static let tagPlain: UInt8 = 0x01
    private static let tagHTML: UInt8 = 0x02
    private static let tagRTF: UInt8 = 0x03

    public static func encode(_ rep: RichTextRepresentation) -> Data {
        var out = Data()
        out.append(contentsOf: MacLinkConstants.richTextMagic)

        let plainData = Data(rep.plainText.utf8)
        appendPart(tag: tagPlain, data: plainData, to: &out)
        if let html = rep.htmlData, !html.isEmpty {
            appendPart(tag: tagHTML, data: html, to: &out)
        }
        if let rtf = rep.rtfData, !rtf.isEmpty {
            appendPart(tag: tagRTF, data: rtf, to: &out)
        }
        return out
    }

    public static func decode(_ data: Data) throws -> RichTextRepresentation {
        guard data.count >= 5 else {
            throw MacLinkError.truncatedFrame
        }
        let magic = [UInt8](data.prefix(5))
        guard magic == MacLinkConstants.richTextMagic else {
            throw MacLinkError.invalidMagic
        }

        var cursor = 5
        var plainText = ""
        var htmlData: Data?
        var rtfData: Data?

        while cursor < data.count {
            guard cursor + 5 <= data.count else {
                throw MacLinkError.truncatedFrame
            }
            let header = [UInt8](data.subdata(in: cursor..<(cursor + 5)))
            let tag = header[0]
            let len = Int(FrameCodec.readUInt32BE(header, offset: 1))
            cursor += 5
            guard cursor + len <= data.count else {
                throw MacLinkError.truncatedFrame
            }
            let slice = data.subdata(in: cursor..<(cursor + len))
            cursor += len

            switch tag {
            case tagPlain:
                plainText = String(data: slice, encoding: .utf8) ?? ""
            case tagHTML:
                htmlData = slice
            case tagRTF:
                rtfData = slice
            default:
                // Forward-compatible: ignore unknown optional representations
                break
            }
        }
        return RichTextRepresentation(plainText: plainText, htmlData: htmlData, rtfData: rtfData)
    }

    private static func appendPart(tag: UInt8, data: Data, to out: inout Data) {
        out.append(tag)
        FrameCodec.appendUInt32BE(UInt32(data.count), to: &out)
        out.append(data)
    }
}
