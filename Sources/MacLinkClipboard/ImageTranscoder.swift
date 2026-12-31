// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

public struct ImageMetadata: Sendable {
    public let width: Int
    public let height: Int
    public var pixelCount: Int { width * height }
}

public enum ImageTranscoder {
    /// Maximum decoded pixel budget before refusing in-memory TIFF re-encoding (prevents 8K+ RGBA spikes).
    public static let maxTIFFTranscodePixels: Int = 36_000_000 // ~6000x6000

    /// Reads image dimensions from header WITHOUT decoding pixel data into RAM.
    public static func inspectMetadata(_ rawData: Data) -> ImageMetadata? {
        guard let source = CGImageSourceCreateWithData(rawData as CFData, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let w = props[kCGImagePropertyPixelWidth] as? Int,
              let h = props[kCGImagePropertyPixelHeight] as? Int,
              w > 0, h > 0 else {
            return nil
        }
        return ImageMetadata(width: w, height: h)
    }

    /// Hardware-accelerated lossless conversion of arbitrary image bytes (TIFF/BMP/HEIC/PNG) to PNG.
    public static func transcodeToPNG(_ rawData: Data) -> Data? {
        guard let source = CGImageSourceCreateWithData(rawData as CFData, nil),
              let cgImage = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
            return nil
        }
        let mutableData = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(
            mutableData,
            UTType.png.identifier as CFString,
            1,
            nil
        ) else {
            return nil
        }
        CGImageDestinationAddImage(dest, cgImage, nil)
        guard CGImageDestinationFinalize(dest) else {
            return nil
        }
        return mutableData as Data
    }

    /// Generates an LZW lossless TIFF representation alongside PNG for WeChat/QQ/AppKit paste compatibility,
    /// guarded by pixel budget so giant images do not spike memory.
    public static func transcodeToTIFF(_ pngData: Data) -> Data? {
        if let meta = inspectMetadata(pngData), meta.pixelCount > maxTIFFTranscodePixels {
            return nil
        }
        guard let source = CGImageSourceCreateWithData(pngData as CFData, nil),
              let cgImage = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
            return nil
        }
        let mutableData = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(
            mutableData,
            UTType.tiff.identifier as CFString,
            1,
            nil
        ) else {
            return nil
        }
        let options: [CFString: Any] = [
            kCGImagePropertyTIFFDictionary: [
                kCGImagePropertyTIFFCompression: 5 // LZW lossless
            ]
        ]
        CGImageDestinationAddImage(dest, cgImage, options as CFDictionary)
        guard CGImageDestinationFinalize(dest) else {
            return nil
        }
        return mutableData as Data
    }

    /// Downscales an image directly from compressed bytes using `CGImageSourceCreateThumbnailAtIndex`
    /// without decoding the full bitmap (ideal for popover 40x40pt @2x thumbnails).
    public static func makeThumbnailPNG(_ imageData: Data, maxPixelSize: Int = 96) -> Data? {
        guard let source = CGImageSourceCreateWithData(imageData as CFData, nil) else { return nil }
        let thumbOpts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
            kCGImageSourceShouldCacheImmediately: true,
        ]
        guard let cgThumb = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbOpts as CFDictionary) else {
            return nil
        }
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.png.identifier as CFString, 1, nil) else {
            return nil
        }
        CGImageDestinationAddImage(dest, cgThumb, nil)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return out as Data
    }

    public static func isPNG(_ data: Data) -> Bool {
        let sig: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
        guard data.count >= sig.count else { return false }
        return [UInt8](data.prefix(sig.count)) == sig
    }

    /// N09: Detects actual container format from image header bytes rather than trusting declared pasteboard UTI.
    public static func detectFormat(_ data: Data) -> (mime: String, fileExtension: String)? {
        if isPNG(data) {
            return ("image/png", "png")
        }
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let typeID = CGImageSourceGetType(source) as String?,
              let ut = UTType(typeID) else {
            return nil
        }
        let mime = ut.preferredMIMEType ?? "application/octet-stream"
        let ext = ut.preferredFilenameExtension ?? "img"
        return (mime, ext)
    }
}
