// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Carbon.HIToolbox
import Foundation

/// Zero-Accessibility global hotkey registration via Carbon `RegisterEventHotKey`.
/// Default: `⌘⌥⇧V` for plain-text clipboard sanitization. Reports conflicts instead of failing silently.
@MainActor
public final class GlobalHotkeyManager {
    private var hotKeyRef: EventHotKeyRef?
    private var eventHandlerRef: EventHandlerRef?
    private var callback: (() -> Void)?
    public private(set) var isRegistered: Bool = false

    public init() {}

    @discardableResult
    public func registerPlainTextSanitizeHotkey(onTrigger: @escaping () -> Void) -> Bool {
        unregister()
        self.callback = onTrigger

        var eventType = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let installStatus = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, _, userData in
                guard let userData else { return noErr }
                let manager = Unmanaged<GlobalHotkeyManager>.fromOpaque(userData).takeUnretainedValue()
                Task { @MainActor in
                    manager.callback?()
                }
                return noErr
            },
            1,
            &eventType,
            selfPtr,
            &eventHandlerRef
        )
        guard installStatus == noErr else {
            isRegistered = false
            return false
        }

        let hotKeyID = EventHotKeyID(signature: 0x4D4C4156, id: 1) // "MLAV"
        let modifiers = UInt32(cmdKey | optionKey | shiftKey)
        let keyCode = UInt32(kVK_ANSI_V)
        let regStatus = RegisterEventHotKey(keyCode, modifiers, hotKeyID, GetApplicationEventTarget(), 0, &hotKeyRef)
        if regStatus != noErr {
            unregister()
            return false
        }
        isRegistered = true
        return true
    }

    public func unregister() {
        if let hk = hotKeyRef {
            UnregisterEventHotKey(hk)
            hotKeyRef = nil
        }
        if let handler = eventHandlerRef {
            RemoveEventHandler(handler)
            eventHandlerRef = nil
        }
        callback = nil
        isRegistered = false
    }
}
