// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreGraphics
import Foundation

/// Pure Swift translator from macOS Carbon `CGKeyCode` / `CGEventFlags` / media key types
/// into standard USB HID Keyboard (Page 0x07) and Consumer Control (Page 0x0C) codes.
public enum USBKeycodeMapper {
    // Device-dependent left/right modifier bits in CGEventFlags rawValue (IOKit IOLLEvent.h)
    private static let nxLeftControlMask: UInt64 = 0x0000_0001
    private static let nxLeftShiftMask: UInt64 = 0x0000_0002
    private static let nxRightShiftMask: UInt64 = 0x0000_0004
    private static let nxLeftCommandMask: UInt64 = 0x0000_0008
    private static let nxRightCommandMask: UInt64 = 0x0000_0010
    private static let nxLeftAlternateMask: UInt64 = 0x0000_0020
    private static let nxRightAlternateMask: UInt64 = 0x0000_0040
    private static let nxRightControlMask: UInt64 = 0x0000_2000

    public static func usbModifierBits(from flags: CGEventFlags) -> UInt8 {
        let raw = flags.rawValue
        var mods: UInt8 = 0

        if flags.contains(.maskControl) {
            var matched = false
            if (raw & nxLeftControlMask) != 0 { mods |= 0x01; matched = true }
            if (raw & nxRightControlMask) != 0 { mods |= 0x10; matched = true }
            if !matched { mods |= 0x01 }
        }
        if flags.contains(.maskShift) {
            var matched = false
            if (raw & nxLeftShiftMask) != 0 { mods |= 0x02; matched = true }
            if (raw & nxRightShiftMask) != 0 { mods |= 0x20; matched = true }
            if !matched { mods |= 0x02 }
        }
        if flags.contains(.maskAlternate) {
            var matched = false
            if (raw & nxLeftAlternateMask) != 0 { mods |= 0x04; matched = true }
            if (raw & nxRightAlternateMask) != 0 { mods |= 0x40; matched = true }
            if !matched { mods |= 0x04 }
        }
        if flags.contains(.maskCommand) {
            var matched = false
            if (raw & nxLeftCommandMask) != 0 { mods |= 0x08; matched = true }
            if (raw & nxRightCommandMask) != 0 { mods |= 0x80; matched = true }
            if !matched { mods |= 0x08 }
        }
        return mods
    }

    public static func usbKeycode(for cgKeyCode: CGKeyCode) -> UInt8? {
        keyMap[cgKeyCode]
    }

    public static func consumerUsage(forSystemMediaKeyType keyType: Int) -> UInt16? {
        switch keyType {
        case 0: return 0x00E9  // Sound Up
        case 1: return 0x00EA  // Sound Down
        case 2: return 0x006F  // Brightness Up
        case 3: return 0x0070  // Brightness Down
        case 7: return 0x00E2  // Mute
        case 16: return 0x00CD // Play / Pause
        case 17: return 0x00B5 // Scan Next Track
        case 18: return 0x00B6 // Scan Previous Track
        case 19: return 0x00B3 // Fast Forward
        case 20: return 0x00B4 // Rewind
        default: return nil
        }
    }

    // Complete ANSI + Apple keycode -> USB HID Page 0x07 mapping (modifiers handled via bitmask)
    private static let keyMap: [CGKeyCode: UInt8] = [
        0x00: 0x04, // A
        0x01: 0x16, // S
        0x02: 0x07, // D
        0x03: 0x09, // F
        0x04: 0x0B, // H
        0x05: 0x0A, // G
        0x06: 0x1D, // Z
        0x07: 0x1B, // X
        0x08: 0x06, // C
        0x09: 0x19, // V
        0x0A: 0x64, // ISO Section
        0x0B: 0x05, // B
        0x0C: 0x14, // Q
        0x0D: 0x1A, // W
        0x0E: 0x08, // E
        0x0F: 0x15, // R
        0x10: 0x1C, // Y
        0x11: 0x17, // T
        0x12: 0x1E, // 1
        0x13: 0x1F, // 2
        0x14: 0x20, // 3
        0x15: 0x21, // 4
        0x16: 0x23, // 6
        0x17: 0x22, // 5
        0x18: 0x2E, // =
        0x19: 0x26, // 9
        0x1A: 0x24, // 7
        0x1B: 0x2D, // -
        0x1C: 0x25, // 8
        0x1D: 0x27, // 0
        0x1E: 0x30, // ]
        0x1F: 0x12, // O
        0x20: 0x18, // U
        0x21: 0x2F, // [
        0x22: 0x0C, // I
        0x23: 0x13, // P
        0x24: 0x28, // Return
        0x25: 0x0F, // L
        0x26: 0x0D, // J
        0x27: 0x34, // '
        0x28: 0x0E, // K
        0x29: 0x33, // ;
        0x2A: 0x31, // \
        0x2B: 0x36, // ,
        0x2C: 0x38, // /
        0x2D: 0x11, // N
        0x2E: 0x10, // M
        0x2F: 0x37, // .
        0x30: 0x2B, // Tab
        0x31: 0x2C, // Space
        0x32: 0x35, // `
        0x33: 0x2A, // Backspace / Delete
        0x35: 0x29, // Escape
        0x39: 0x39, // Caps Lock
        // Keypad
        0x41: 0x63, // KP .
        0x43: 0x55, // KP *
        0x45: 0x57, // KP +
        0x47: 0x53, // KP Clear / NumLock
        0x4B: 0x54, // KP /
        0x4C: 0x58, // KP Enter
        0x4E: 0x56, // KP -
        0x51: 0x67, // KP =
        0x52: 0x62, // KP 0
        0x53: 0x59, // KP 1
        0x54: 0x5A, // KP 2
        0x55: 0x5B, // KP 3
        0x56: 0x5C, // KP 4
        0x57: 0x5D, // KP 5
        0x58: 0x5E, // KP 6
        0x59: 0x5F, // KP 7
        0x5B: 0x60, // KP 8
        0x5C: 0x61, // KP 9
        // Function & Navigation keys
        0x60: 0x3E, // F5
        0x61: 0x3F, // F6
        0x62: 0x40, // F7
        0x63: 0x3C, // F3
        0x64: 0x41, // F8
        0x65: 0x42, // F9
        0x67: 0x44, // F11
        0x69: 0x68, // F13
        0x6A: 0x6B, // F16
        0x6B: 0x69, // F14
        0x6D: 0x43, // F10
        0x6F: 0x45, // F12
        0x71: 0x6A, // F15
        0x72: 0x49, // Help / Insert
        0x73: 0x4A, // Home
        0x74: 0x4B, // Page Up
        0x75: 0x4C, // Forward Delete
        0x76: 0x3D, // F4
        0x77: 0x4D, // End
        0x78: 0x3B, // F2
        0x79: 0x4E, // Page Down
        0x7A: 0x3A, // F1
        0x7B: 0x50, // Left Arrow
        0x7C: 0x4F, // Right Arrow
        0x7D: 0x51, // Down Arrow
        0x7E: 0x52, // Up Arrow
    ]
}
