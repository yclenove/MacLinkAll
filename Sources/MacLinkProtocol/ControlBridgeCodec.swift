// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Foundation

public enum ScreenEdge: String, Codable, CaseIterable, Sendable {
    case left
    case right
    case top
    case bottom

    public var rawByte: UInt8 {
        switch self {
        case .left: return 0
        case .right: return 1
        case .top: return 2
        case .bottom: return 3
        }
    }

    public init?(rawByte: UInt8) {
        switch rawByte {
        case 0: self = .left
        case 1: self = .right
        case 2: self = .top
        case 3: self = .bottom
        default: return nil
        }
    }

    public var opposite: ScreenEdge {
        switch self {
        case .left: return .right
        case .right: return .left
        case .top: return .bottom
        case .bottom: return .top
        }
    }

    public var chineseLabel: String {
        switch self {
        case .left: return "左边缘"
        case .right: return "右边缘"
        case .top: return "上边缘"
        case .bottom: return "下边缘"
        }
    }
}

public struct ControlBridgeCapability: Codable, Equatable, Sendable {
    public let supported: Bool
    public let hardwareBridgeReady: Bool
    public let multitouchReady: Bool
    public let keyboardReady: Bool
    public let firmwareVersion: String

    public init(
        supported: Bool,
        hardwareBridgeReady: Bool,
        multitouchReady: Bool,
        keyboardReady: Bool,
        firmwareVersion: String = ""
    ) {
        self.supported = supported
        self.hardwareBridgeReady = hardwareBridgeReady
        self.multitouchReady = multitouchReady
        self.keyboardReady = keyboardReady
        self.firmwareVersion = firmwareVersion
    }
}

public struct BridgeTouchPoint: Equatable, Sendable {
    public static let minX: Int16 = -3678
    public static let maxX: Int16 = 3934
    public static let minY: Int16 = -2587
    public static let maxY: Int16 = 2478

    public let id: UInt8
    public let state: UInt8
    public let fingerType: UInt8
    public let x: Int16
    public let y: Int16
    public let major: UInt8
    public let minor: UInt8
    public let pressure: UInt8

    public init(
        id: UInt8,
        state: UInt8,
        fingerType: UInt8 = 2,
        x: Int16,
        y: Int16,
        major: UInt8 = 0x66,
        minor: UInt8 = 0x58,
        pressure: UInt8 = 0x25
    ) {
        self.id = id & 0x0F
        self.state = state & 0x07
        self.fingerType = min(fingerType, 6)
        self.x = min(max(x, Self.minX), Self.maxX)
        self.y = min(max(y, Self.minY), Self.maxY)
        self.major = major
        self.minor = minor
        self.pressure = pressure
    }
}

public enum ControlBridgeMessage: Equatable, Sendable {
    case keepalive
    case sessionEnter(edge: ScreenEdge, normalizedPos: UInt16)
    case sessionExit
    case emergencyReleaseAll
    case mouse(buttons: UInt8, dx: Int16, dy: Int16, wheelV: Int8)
    case multiTouch(buttons: UInt8, flags: UInt8, fingers: [BridgeTouchPoint])
    case keyboard(modifiers: UInt8, keycodes: [UInt8])
    case consumerKey(usage: UInt16)
    case edgeReturn(edge: ScreenEdge, normalizedPos: UInt16)

    /// Critical lifecycle, release, multi-touch lift/stop, and key-up/down transitions must never be dropped under burst load.
    public var isDroppable: Bool {
        switch self {
        case .keepalive, .mouse:
            return true
        case .multiTouch(_, let flags, let fingers):
            return (flags & 0x01) == 0 && !fingers.isEmpty && !fingers.contains { $0.state == 7 }
        case .sessionEnter, .sessionExit, .emergencyReleaseAll, .keyboard, .consumerKey, .edgeReturn:
            return false
        }
    }
}

public enum ControlBridgeCodec {
    public static let codecVersion: UInt8 = 0x01
    public static let maxFingers: Int = 5
    public static let maxKeycodes: Int = 6
    public static let maxNormalizedPos: UInt16 = 10_000
    public static let allowedConsumerUsages: Set<UInt16> = [
        0x0000, 0x00E9, 0x00EA, 0x006F, 0x0070, 0x00E2, 0x00CD, 0x00B5, 0x00B6, 0x00B3, 0x00B4,
    ]

    private enum Opcode: UInt8 {
        case keepalive = 0x00
        case sessionEnter = 0x01
        case sessionExit = 0x02
        case emergencyReleaseAll = 0x03
        case mouse = 0x10
        case multiTouch = 0x11
        case keyboard = 0x12
        case consumerKey = 0x13
        case edgeReturn = 0x20
    }

    public static func encode(_ message: ControlBridgeMessage) -> Data {
        var out = Data()
        out.reserveCapacity(64)
        out.append(codecVersion)

        switch message {
        case .keepalive:
            out.append(Opcode.keepalive.rawValue)

        case .sessionEnter(let edge, let normalizedPos):
            out.append(Opcode.sessionEnter.rawValue)
            out.append(edge.rawByte)
            appendUInt16LE(min(normalizedPos, maxNormalizedPos), to: &out)

        case .sessionExit:
            out.append(Opcode.sessionExit.rawValue)

        case .emergencyReleaseAll:
            out.append(Opcode.emergencyReleaseAll.rawValue)

        case .mouse(let buttons, let dx, let dy, let wheelV):
            out.append(Opcode.mouse.rawValue)
            out.append(buttons & 0x07)
            appendInt16LE(dx, to: &out)
            appendInt16LE(dy, to: &out)
            out.append(UInt8(bitPattern: wheelV))

        case .multiTouch(let buttons, let flags, let fingers):
            var uniqueFingers: [BridgeTouchPoint] = []
            uniqueFingers.reserveCapacity(min(fingers.count, maxFingers))
            var seenIDs = Set<UInt8>()
            for f in fingers {
                let fid = f.id & 0x0F
                if seenIDs.insert(fid).inserted {
                    let normState: UInt8 = (f.state == 3 || f.state == 4 || f.state == 7) ? f.state : 4
                    let normType = min(max(f.fingerType, 1), 6)
                    uniqueFingers.append(BridgeTouchPoint(
                        id: fid,
                        state: normState,
                        fingerType: normType,
                        x: f.x,
                        y: f.y,
                        major: f.major,
                        minor: f.minor,
                        pressure: f.pressure
                    ))
                    if uniqueFingers.count >= maxFingers { break }
                }
            }
            out.append(Opcode.multiTouch.rawValue)
            out.append(buttons & 0x07)
            out.append(flags & 0x01)
            out.append(UInt8(uniqueFingers.count))
            for f in uniqueFingers {
                appendInt16LE(min(max(f.x, BridgeTouchPoint.minX), BridgeTouchPoint.maxX), to: &out)
                appendInt16LE(min(max(f.y, BridgeTouchPoint.minY), BridgeTouchPoint.maxY), to: &out)
                out.append(f.id)
                out.append(f.state)
                out.append(f.fingerType)
                out.append(f.major)
                out.append(f.minor)
                out.append(f.pressure)
            }

        case .keyboard(let modifiers, let keycodes):
            var cleanKeys: [UInt8] = []
            cleanKeys.reserveCapacity(min(keycodes.count, maxKeycodes))
            for kc in keycodes where kc >= 0x04 && kc <= 0xE7 {
                if !cleanKeys.contains(kc) {
                    cleanKeys.append(kc)
                    if cleanKeys.count >= maxKeycodes { break }
                }
            }
            out.append(Opcode.keyboard.rawValue)
            out.append(modifiers)
            out.append(UInt8(cleanKeys.count))
            for kc in cleanKeys {
                out.append(kc)
            }

        case .consumerKey(let usage):
            out.append(Opcode.consumerKey.rawValue)
            appendUInt16LE(Self.allowedConsumerUsages.contains(usage) ? usage : 0x0000, to: &out)

        case .edgeReturn(let edge, let normalizedPos):
            out.append(Opcode.edgeReturn.rawValue)
            out.append(edge.rawByte)
            appendUInt16LE(min(normalizedPos, maxNormalizedPos), to: &out)
        }

        return out
    }

    public static func decode(_ data: Data) throws -> ControlBridgeMessage {
        guard data.count >= 2, data.count <= MacLinkConstants.maxControlBridgePayloadBytes else {
            throw MacLinkError.invalidPayload("Control bridge payload size out of range: \(data.count)")
        }
        let bytes = Array(data)
        guard bytes[0] == codecVersion else {
            throw MacLinkError.invalidPayload("Unsupported control bridge codec version \(bytes[0])")
        }
        guard let op = Opcode(rawValue: bytes[1]) else {
            throw MacLinkError.invalidPayload("Unknown control bridge opcode 0x\(String(bytes[1], radix: 16))")
        }
        var offset = 2

        let msg: ControlBridgeMessage
        switch op {
        case .keepalive:
            msg = .keepalive

        case .sessionEnter:
            guard offset + 3 <= bytes.count, let edge = ScreenEdge(rawByte: bytes[offset]) else {
                throw MacLinkError.invalidPayload("Invalid sessionEnter payload")
            }
            let pos = readUInt16LE(bytes, offset: offset + 1)
            guard pos <= maxNormalizedPos else {
                throw MacLinkError.invalidPayload("sessionEnter normalizedPos out of range")
            }
            offset += 3
            msg = .sessionEnter(edge: edge, normalizedPos: pos)

        case .sessionExit:
            msg = .sessionExit

        case .emergencyReleaseAll:
            msg = .emergencyReleaseAll

        case .mouse:
            guard offset + 6 <= bytes.count else {
                throw MacLinkError.invalidPayload("Truncated mouse payload")
            }
            let rawButtons = bytes[offset]
            guard (rawButtons & ~0x07) == 0 else {
                throw MacLinkError.invalidPayload("Unsupported mouse button bits 0x\(String(rawButtons, radix: 16))")
            }
            let buttons = rawButtons
            let dx = readInt16LE(bytes, offset: offset + 1)
            let dy = readInt16LE(bytes, offset: offset + 3)
            let wheelV = Int8(bitPattern: bytes[offset + 5])
            offset += 6
            msg = .mouse(buttons: buttons, dx: dx, dy: dy, wheelV: wheelV)

        case .multiTouch:
            guard offset + 3 <= bytes.count else {
                throw MacLinkError.invalidPayload("Truncated multiTouch header")
            }
            let rawButtons = bytes[offset]
            guard (rawButtons & ~0x07) == 0 else {
                throw MacLinkError.invalidPayload("Unsupported multiTouch button bits 0x\(String(rawButtons, radix: 16))")
            }
            let buttons = rawButtons
            let flags = bytes[offset + 1]
            guard (flags & ~0x01) == 0 else {
                throw MacLinkError.invalidPayload("Unsupported multiTouch flags 0x\(String(flags, radix: 16))")
            }
            let count = Int(bytes[offset + 2])
            offset += 3
            guard count <= maxFingers, offset + count * 10 <= bytes.count else {
                throw MacLinkError.invalidPayload("Invalid multiTouch finger count \(count)")
            }
            var fingers: [BridgeTouchPoint] = []
            fingers.reserveCapacity(count)
            var seenFingerIDs = Set<UInt8>()
            for _ in 0..<count {
                let x = readInt16LE(bytes, offset: offset)
                let y = readInt16LE(bytes, offset: offset + 2)
                let id = bytes[offset + 4]
                let state = bytes[offset + 5]
                let type = bytes[offset + 6]
                let major = bytes[offset + 7]
                let minor = bytes[offset + 8]
                let pressure = bytes[offset + 9]
                offset += 10
                guard x >= BridgeTouchPoint.minX && x <= BridgeTouchPoint.maxX,
                      y >= BridgeTouchPoint.minY && y <= BridgeTouchPoint.maxY,
                      id <= 15,
                      (state == 3 || state == 4 || state == 7),
                      (type >= 1 && type <= 6),
                      seenFingerIDs.insert(id).inserted else {
                    throw MacLinkError.invalidPayload("Invalid or duplicate multiTouch finger descriptor")
                }
                fingers.append(BridgeTouchPoint(
                    id: id,
                    state: state,
                    fingerType: type,
                    x: x,
                    y: y,
                    major: major,
                    minor: minor,
                    pressure: pressure
                ))
            }
            msg = .multiTouch(buttons: buttons, flags: flags, fingers: fingers)

        case .keyboard:
            guard offset + 2 <= bytes.count else {
                throw MacLinkError.invalidPayload("Truncated keyboard header")
            }
            let mods = bytes[offset]
            let count = Int(bytes[offset + 1])
            offset += 2
            guard count <= maxKeycodes, offset + count <= bytes.count else {
                throw MacLinkError.invalidPayload("Invalid keyboard keycode count \(count)")
            }
            let keycodes = Array(bytes[offset..<(offset + count)])
            var seenKeycodes = Set<UInt8>()
            for kc in keycodes {
                guard kc >= 0x04 && kc <= 0xE7, seenKeycodes.insert(kc).inserted else {
                    throw MacLinkError.invalidPayload("Invalid or duplicate HID keycode 0x\(String(kc, radix: 16))")
                }
            }
            offset += count
            msg = .keyboard(modifiers: mods, keycodes: keycodes)

        case .consumerKey:
            guard offset + 2 <= bytes.count else {
                throw MacLinkError.invalidPayload("Truncated consumerKey payload")
            }
            let usage = readUInt16LE(bytes, offset: offset)
            guard Self.allowedConsumerUsages.contains(usage) else {
                throw MacLinkError.invalidPayload("Disallowed consumerKey usage 0x\(String(usage, radix: 16))")
            }
            offset += 2
            msg = .consumerKey(usage: usage)

        case .edgeReturn:
            guard offset + 3 <= bytes.count, let edge = ScreenEdge(rawByte: bytes[offset]) else {
                throw MacLinkError.invalidPayload("Invalid edgeReturn payload")
            }
            let pos = readUInt16LE(bytes, offset: offset + 1)
            guard pos <= maxNormalizedPos else {
                throw MacLinkError.invalidPayload("edgeReturn normalizedPos out of range")
            }
            offset += 3
            msg = .edgeReturn(edge: edge, normalizedPos: pos)
        }

        guard offset == bytes.count else {
            throw MacLinkError.invalidPayload("Unexpected trailing bytes in control bridge payload")
        }
        return msg
    }

    private static func appendUInt16LE(_ v: UInt16, to data: inout Data) {
        data.append(UInt8(v & 0xFF))
        data.append(UInt8(v >> 8))
    }

    private static func appendInt16LE(_ v: Int16, to data: inout Data) {
        appendUInt16LE(UInt16(bitPattern: v), to: &data)
    }

    private static func readUInt16LE(_ bytes: [UInt8], offset: Int) -> UInt16 {
        UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    private static func readInt16LE(_ bytes: [UInt8], offset: Int) -> Int16 {
        Int16(bitPattern: readUInt16LE(bytes, offset: offset))
    }
}
