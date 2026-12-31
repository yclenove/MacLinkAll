// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation

public enum FrameCodec {
    public static func encodeWirePacket(body: Data) throws -> Data {
        guard body.count <= MacLinkConstants.maxFrameBodySize else {
            throw MacLinkError.frameTooLarge(body.count)
        }
        var packet = Data(capacity: 8 + body.count)
        packet.append(contentsOf: MacLinkConstants.frameMagic)
        var lengthBE = UInt32(body.count).bigEndian
        withUnsafeBytes(of: &lengthBE) { packet.append(contentsOf: $0) }
        packet.append(body)
        return packet
    }

    public static func encodeEnvelope(_ frame: WireFrame) -> Data {
        var data = Data(capacity: 14 + frame.payload.count)
        data.append(frame.type.rawValue)
        data.append(frame.flags)
        var tsBE = frame.hlc.timestampMs.bigEndian
        withUnsafeBytes(of: &tsBE) { data.append(contentsOf: $0) }
        var cntBE = frame.hlc.counter.bigEndian
        withUnsafeBytes(of: &cntBE) { data.append(contentsOf: $0) }
        data.append(frame.payload)
        return data
    }

    public static func decodeEnvelope(_ data: Data) throws -> WireFrame {
        guard data.count >= 14 else {
            throw MacLinkError.truncatedFrame
        }
        let bytes = [UInt8](data.prefix(14))
        guard let type = FrameType(rawValue: bytes[0]) else {
            throw MacLinkError.unknownFrameType(bytes[0])
        }
        let flags = bytes[1]
        let ts = readUInt64BE(bytes, offset: 2)
        let cnt = readUInt32BE(bytes, offset: 10)
        let payload = data.subdata(in: 14..<data.count)
        return WireFrame(
            type: type,
            flags: flags,
            hlc: HLCStamp(timestampMs: ts, counter: cnt),
            payload: payload
        )
    }

    public static func encodeChunkPayload(transferID: UUID, chunkIndex: UInt32, data: Data) -> Data {
        var out = Data(capacity: 20 + data.count)
        withUnsafeBytes(of: transferID.uuid) { out.append(contentsOf: $0) }
        var idxBE = chunkIndex.bigEndian
        withUnsafeBytes(of: &idxBE) { out.append(contentsOf: $0) }
        out.append(data)
        return out
    }

    public static func decodeChunkPayload(_ payload: Data) throws -> (transferID: UUID, chunkIndex: UInt32, data: Data) {
        guard payload.count >= 20 else {
            throw MacLinkError.truncatedFrame
        }
        let header = [UInt8](payload.prefix(20))
        let uuidBytes: uuid_t = (
            header[0], header[1], header[2], header[3],
            header[4], header[5], header[6], header[7],
            header[8], header[9], header[10], header[11],
            header[12], header[13], header[14], header[15]
        )
        let transferID = UUID(uuid: uuidBytes)
        let chunkIndex = readUInt32BE(header, offset: 16)
        let chunkData = payload.subdata(in: 20..<payload.count)
        return (transferID, chunkIndex, chunkData)
    }

    static func readUInt16BE(_ bytes: [UInt8], offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    static func readUInt32BE(_ bytes: [UInt8], offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    static func readUInt64BE(_ bytes: [UInt8], offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 {
            value = (value << 8) | UInt64(bytes[offset + i])
        }
        return value
    }

    static func appendUInt16BE(_ value: UInt16, to data: inout Data) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    static func appendUInt32BE(_ value: UInt32, to data: inout Data) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }

    static func appendUInt64BE(_ value: UInt64, to data: inout Data) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
    }
}

/// Incremental TCP stream framing decoder for `"MLA1" + length + body`.
public final class StreamFrameBuffer: @unchecked Sendable {
    private var buffer = Data()
    private let lock = NSLock()

    public init() {}

    public func append(_ incoming: Data) throws -> [Data] {
        lock.lock()
        defer { lock.unlock() }

        buffer.append(incoming)
        var bodies: [Data] = []

        while buffer.count >= 8 {
            let header = [UInt8](buffer.prefix(8))
            guard header[0] == MacLinkConstants.frameMagic[0],
                  header[1] == MacLinkConstants.frameMagic[1],
                  header[2] == MacLinkConstants.frameMagic[2],
                  header[3] == MacLinkConstants.frameMagic[3] else {
                buffer.removeAll(keepingCapacity: false)
                throw MacLinkError.invalidMagic
            }
            let bodyLength = Int(FrameCodec.readUInt32BE(header, offset: 4))
            guard bodyLength <= MacLinkConstants.maxFrameBodySize else {
                buffer.removeAll(keepingCapacity: false)
                throw MacLinkError.frameTooLarge(bodyLength)
            }
            let totalNeeded = 8 + bodyLength
            guard buffer.count >= totalNeeded else {
                break
            }
            let body = buffer.subdata(in: 8..<totalNeeded)
            buffer.removeSubrange(0..<totalNeeded)
            bodies.append(body)
        }
        return bodies
    }

    public func reset() {
        lock.lock()
        defer { lock.unlock() }
        buffer.removeAll(keepingCapacity: false)
    }
}
