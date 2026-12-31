// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

@preconcurrency import AppKit
@preconcurrency import ApplicationServices
import CoreGraphics
import Foundation
import MacLinkProtocol

public enum BridgeRoleState: Equatable, Sendable {
    case idle
    case controllingRemote(peerID: String)
    case receivingRemote(peerID: String)
}

public enum CapturedBridgeInputEvent: Sendable {
    case mouse(buttons: UInt8, dx: Double, dy: Double, wheelV: Int8)
    case keyDown(cgKeyCode: UInt16, flags: CGEventFlags)
    case keyUp(cgKeyCode: UInt16, flags: CGEventFlags)
    case flagsChanged(flags: CGEventFlags)
    case consumerKey(usage: UInt16, isDown: Bool)
    case tapDisabled
}

public protocol ControlBridgeDriver: AnyObject, Sendable {
    var isAccessibilityTrusted: Bool { get }
    var isMultitouchAvailable: Bool { get }
    var isCapsLockActive: Bool { get }
    var receiverHardwareStatus: BridgeHardwareStatus { get }

    func currentCursorLocation() -> CGPoint?
    func displayBounds(containing point: CGPoint) -> CGRect
    func warpCursor(to point: CGPoint)

    func startCapture(onEvent: @escaping @Sendable (CapturedBridgeInputEvent) -> Bool) -> Bool
    func stopCaptureAndRestoreCursor()

    func startMultitouch(onFrame: @escaping @Sendable ([BridgeTouchPoint]) -> Void) -> Bool
    func stopMultitouch()

    func startHardware(onStatus: @escaping @Sendable (BridgeHardwareStatus) -> Void)
    func stopHardware()
    func refreshHardwareNow()

    func sendHardwareMouse(buttons: UInt8, dx: Int16, dy: Int16, wheelV: Int8)
    func sendHardwareMultiTouch(buttons: UInt8, flags: UInt8, fingers: [BridgeTouchPoint])
    func sendHardwareKeyboard(modifiers: UInt8, keycodes: [UInt8])
    func sendHardwareConsumerKey(usage: UInt16)
    func sendHardwareKeepalive()
    func sendHardwareReleaseAll()

    func startReceiverEdgeMonitor(returnEdge: ScreenEdge, onReturn: @escaping @Sendable (ScreenEdge, UInt16) -> Void)
    func stopReceiverEdgeMonitor()
}

/// Production macOS driver wrapping CGEventTap, cursor isolation, MultitouchSupport, and ESP32-S3 HID output.
public final class LiveControlBridgeDriver: ControlBridgeDriver, @unchecked Sendable {
    private final class TapContextBox: @unchecked Sendable {
        let lock = NSLock()
        weak var driver: LiveControlBridgeDriver?
        init(driver: LiveControlBridgeDriver) { self.driver = driver }
    }

    private final class TapLifecycleToken: @unchecked Sendable {
        let lock = NSLock()
        let tap: CFMachPort
        let src: CFRunLoopSource?
        let ctxRaw: UnsafeMutableRawPointer
        var cancelled = false
        var cursorHidden = false
        init(tap: CFMachPort, src: CFRunLoopSource?, ctxRaw: UnsafeMutableRawPointer) {
            self.tap = tap
            self.src = src
            self.ctxRaw = ctxRaw
        }
    }

    private let hardware = ESP32HIDBridgeDevice()
    private let multitouch = MultitouchCaptureBridge()
    private let edgeMonitor = ReceiverEdgeReturnMonitor()

    private let lock = NSLock()
    private var eventTap: CFMachPort?
    private var runLoopSource: CFRunLoopSource?
    private var tapEventHandler: (@Sendable (CapturedBridgeInputEvent) -> Bool)?
    private var tapContextBox: TapContextBox?
    private var activeTapToken: TapLifecycleToken?

    public init() {}

    deinit {
        stopCaptureAndRestoreCursor()
        stopReceiverEdgeMonitor()
        stopHardware()
    }

    public var isAccessibilityTrusted: Bool {
        AXIsProcessTrusted()
    }

    public var isMultitouchAvailable: Bool {
        multitouch.isAvailable
    }

    public var isCapsLockActive: Bool {
        CGEventSource.flagsState(.hidSystemState).contains(.maskAlphaShift)
    }

    public var receiverHardwareStatus: BridgeHardwareStatus {
        hardware.currentStatus
    }

    public func currentCursorLocation() -> CGPoint? {
        CGEvent(source: nil)?.location
    }

    public func displayBounds(containing point: CGPoint) -> CGRect {
        var count: UInt32 = 0
        var displayID = CGMainDisplayID()
        if CGGetDisplaysWithPoint(point, 1, &displayID, &count) == .success, count > 0 {
            return CGDisplayBounds(displayID)
        }
        return CGDisplayBounds(CGMainDisplayID())
    }

    public func warpCursor(to point: CGPoint) {
        CGWarpMouseCursorPosition(point)
    }

    public func startCapture(onEvent: @escaping @Sendable (CapturedBridgeInputEvent) -> Bool) -> Bool {
        guard AXIsProcessTrusted() else { return false }

        stopCaptureAndRestoreCursor()

        let eventRawTypes: [UInt32] = [
            CGEventType.mouseMoved.rawValue,
            CGEventType.leftMouseDown.rawValue,
            CGEventType.leftMouseUp.rawValue,
            CGEventType.leftMouseDragged.rawValue,
            CGEventType.rightMouseDown.rawValue,
            CGEventType.rightMouseUp.rawValue,
            CGEventType.rightMouseDragged.rawValue,
            CGEventType.otherMouseDown.rawValue,
            CGEventType.otherMouseUp.rawValue,
            CGEventType.otherMouseDragged.rawValue,
            CGEventType.scrollWheel.rawValue,
            CGEventType.keyDown.rawValue,
            CGEventType.keyUp.rawValue,
            CGEventType.flagsChanged.rawValue,
            14, // NSEventTypeSystemDefined (media keys)
        ]
        var mask: CGEventMask = 0
        for raw in eventRawTypes {
            mask |= (CGEventMask(1) << raw)
        }

        let callback: CGEventTapCallBack = { _, type, event, refcon in
            guard let refcon else { return Unmanaged.passUnretained(event) }
            let box = Unmanaged<TapContextBox>.fromOpaque(refcon).takeUnretainedValue()
            let driver = box.lock.withLock { box.driver }
            return driver?.handleCGEventTap(type: type, event: event) ?? Unmanaged.passUnretained(event)
        }

        let ctxBox = TapContextBox(driver: self)
        let ctxRaw = Unmanaged.passRetained(ctxBox).toOpaque()

        lock.lock()
        self.tapEventHandler = onEvent
        guard let tap = CGEvent.tapCreate(
            tap: .cgSessionEventTap,
            place: .headInsertEventTap,
            options: .defaultTap,
            eventsOfInterest: mask,
            callback: callback,
            userInfo: ctxRaw
        ) else {
            self.tapEventHandler = nil
            lock.unlock()
            ctxBox.lock.withLock { ctxBox.driver = nil }
            Unmanaged<TapContextBox>.fromOpaque(ctxRaw).release()
            return false
        }
        let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)
        let token = TapLifecycleToken(tap: tap, src: source, ctxRaw: ctxRaw)
        let setupBlock: @Sendable () -> Void = {
            token.lock.lock()
            if token.cancelled {
                token.lock.unlock()
                return
            }
            token.cursorHidden = true
            token.lock.unlock()
            if let s = token.src {
                CFRunLoopAddSource(CFRunLoopGetMain(), s, .commonModes)
            }
            CGEvent.tapEnable(tap: token.tap, enable: true)
            CGAssociateMouseAndMouseCursorPosition(0)
            CGDisplayHideCursor(CGMainDisplayID())
        }

        self.eventTap = tap
        self.runLoopSource = source
        self.tapContextBox = ctxBox
        self.activeTapToken = token
        let isMain = Thread.isMainThread
        if !isMain {
            // Enqueue FIFO while holding `lock` (never blocking Main) so any subsequent stop runs strictly after setup.
            DispatchQueue.main.async(execute: setupBlock)
        }
        lock.unlock()

        if isMain {
            setupBlock()
        }
        return true
    }

    public func stopCaptureAndRestoreCursor() {
        lock.lock()
        let ctxBox = tapContextBox
        let token = activeTapToken
        eventTap = nil
        runLoopSource = nil
        tapEventHandler = nil
        tapContextBox = nil
        activeTapToken = nil
        lock.unlock()

        if let ctxBox {
            ctxBox.lock.withLock { ctxBox.driver = nil }
        }
        guard let token else { return }
        token.lock.withLock { token.cancelled = true }

        let cleanupBlock: @Sendable () -> Void = {
            let shouldRestore = token.lock.withLock { () -> Bool in
                let h = token.cursorHidden
                token.cursorHidden = false
                return h
            }
            CGEvent.tapEnable(tap: token.tap, enable: false)
            CFMachPortInvalidate(token.tap)
            if let s = token.src {
                CFRunLoopRemoveSource(CFRunLoopGetMain(), s, .commonModes)
            }
            Unmanaged<TapContextBox>.fromOpaque(token.ctxRaw).release()
            if shouldRestore {
                CGAssociateMouseAndMouseCursorPosition(1)
                CGDisplayShowCursor(CGMainDisplayID())
            }
        }
        if Thread.isMainThread {
            cleanupBlock()
        } else {
            DispatchQueue.main.async(execute: cleanupBlock)
        }
    }

    public func startMultitouch(onFrame: @escaping @Sendable ([BridgeTouchPoint]) -> Void) -> Bool {
        multitouch.start(onFrame: onFrame)
    }

    public func stopMultitouch() {
        multitouch.stop()
    }

    public func startHardware(onStatus: @escaping @Sendable (BridgeHardwareStatus) -> Void) {
        hardware.onStatusChanged = onStatus
        hardware.start()
    }

    public func stopHardware() {
        hardware.stop()
    }

    public func refreshHardwareNow() {
        hardware.refreshNow()
    }

    public func sendHardwareMouse(buttons: UInt8, dx: Int16, dy: Int16, wheelV: Int8) {
        hardware.sendMouse(buttons: buttons, dx: dx, dy: dy, wheelV: wheelV)
    }

    public func sendHardwareMultiTouch(buttons: UInt8, flags: UInt8, fingers: [BridgeTouchPoint]) {
        hardware.sendMultiTouch(buttons: buttons, flags: flags, fingers: fingers)
    }

    public func sendHardwareKeyboard(modifiers: UInt8, keycodes: [UInt8]) {
        hardware.sendKeyboard(modifiers: modifiers, keycodes: keycodes)
    }

    public func sendHardwareConsumerKey(usage: UInt16) {
        hardware.sendConsumerKey(usage: usage)
    }

    public func sendHardwareKeepalive() {
        hardware.sendKeepalive()
    }

    public func sendHardwareReleaseAll() {
        hardware.sendReleaseAll()
    }

    public func startReceiverEdgeMonitor(returnEdge: ScreenEdge, onReturn: @escaping @Sendable (ScreenEdge, UInt16) -> Void) {
        edgeMonitor.start(returnEdge: returnEdge, onReturn: onReturn)
    }

    public func stopReceiverEdgeMonitor() {
        edgeMonitor.stop()
    }

    private func handleCGEventTap(type: CGEventType, event: CGEvent) -> Unmanaged<CGEvent>? {
        if type == .tapDisabledByTimeout {
            let tap = lock.withLock { eventTap }
            if let tap {
                CGEvent.tapEnable(tap: tap, enable: true)
            }
            return Unmanaged.passUnretained(event)
        }
        if type == .tapDisabledByUserInput {
            let handler = lock.withLock { tapEventHandler }
            _ = handler?(.tapDisabled)
            return Unmanaged.passUnretained(event)
        }

        guard let handler = lock.withLock({ tapEventHandler }) else {
            return Unmanaged.passUnretained(event)
        }

        let mapped: CapturedBridgeInputEvent?
        switch type {
        case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged,
             .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp,
             .otherMouseDown, .otherMouseUp:
            let buttons = Self.currentMouseButtonMask(eventType: type)
            let dx = event.getDoubleValueField(.mouseEventDeltaX)
            let dy = event.getDoubleValueField(.mouseEventDeltaY)
            mapped = .mouse(buttons: buttons, dx: dx, dy: dy, wheelV: 0)

        case .scrollWheel:
            let delta = event.getIntegerValueField(.scrollWheelEventDeltaAxis1)
            let clamped = Int8(clamping: delta)
            mapped = .mouse(buttons: Self.currentMouseButtonMask(eventType: type), dx: 0, dy: 0, wheelV: clamped)

        case .keyDown:
            let kc = UInt16(truncatingIfNeeded: event.getIntegerValueField(.keyboardEventKeycode))
            mapped = .keyDown(cgKeyCode: kc, flags: event.flags)

        case .keyUp:
            let kc = UInt16(truncatingIfNeeded: event.getIntegerValueField(.keyboardEventKeycode))
            mapped = .keyUp(cgKeyCode: kc, flags: event.flags)

        case .flagsChanged:
            mapped = .flagsChanged(flags: event.flags)

        default:
            if type.rawValue == 14,
               let nsEvent = NSEvent(cgEvent: event),
               nsEvent.subtype.rawValue == 8 {
                let data1 = nsEvent.data1
                let keyCode = Int((data1 & 0xFFFF_0000) >> 16)
                let keyFlags = Int(data1 & 0x0000_FFFF)
                let keyState = (keyFlags & 0xFF00) >> 8
                let isDown = (keyState == 0x0A)
                let isUp = (keyState == 0x0B)
                if (isDown || isUp), let usage = USBKeycodeMapper.consumerUsage(forSystemMediaKeyType: keyCode) {
                    mapped = .consumerKey(usage: usage, isDown: isDown)
                } else {
                    mapped = nil
                }
            } else {
                mapped = nil
            }
        }

        guard let ev = mapped else {
            return Unmanaged.passUnretained(event)
        }
        let shouldConsume = handler(ev)
        return shouldConsume ? nil : Unmanaged.passUnretained(event)
    }

    private static func currentMouseButtonMask(eventType: CGEventType) -> UInt8 {
        var mask: UInt8 = 0
        if CGEventSource.buttonState(.combinedSessionState, button: .left) { mask |= 0x01 }
        if CGEventSource.buttonState(.combinedSessionState, button: .right) { mask |= 0x02 }
        if CGEventSource.buttonState(.combinedSessionState, button: .center) { mask |= 0x04 }
        switch eventType {
        case .leftMouseDown: mask |= 0x01
        case .leftMouseUp: mask &= ~0x01
        case .rightMouseDown: mask |= 0x02
        case .rightMouseUp: mask &= ~0x02
        case .otherMouseDown: mask |= 0x04
        case .otherMouseUp: mask &= ~0x04
        default: break
        }
        return mask
    }
}

public struct ControlBridgeConfig: Equatable, Sendable {
    public var enabled: Bool
    public var remoteScreenEdge: ScreenEdge
    public var edgeResistancePx: Double
    public var enableMultitouchPassThrough: Bool
    public var mouseSensitivity: Double

    public init(
        enabled: Bool = false,
        remoteScreenEdge: ScreenEdge = .right,
        edgeResistancePx: Double = 12,
        enableMultitouchPassThrough: Bool = true,
        mouseSensitivity: Double = 1.0
    ) {
        self.enabled = enabled
        self.remoteScreenEdge = remoteScreenEdge
        self.edgeResistancePx = edgeResistancePx
        self.enableMultitouchPassThrough = enableMultitouchPassThrough
        self.mouseSensitivity = mouseSensitivity
    }
}

/// Coordinates Phase 2 independent dual-screen keyboard/mouse + native multi-touch bridging.
/// Strictly preserves fail-safe local cursor restoration and receiver-side key/touch release on any disconnect/sleep/hotkey.
public final class ControlBridgeCoordinator: @unchecked Sendable {
    private let driver: ControlBridgeDriver
    private let lock = NSLock()
    /// Serializes outbound frame emission across `handleCapturedInputEvent`, `startMultitouch`, and `exitCurrentSessionLocked`
    /// so no late input packet can be transmitted AFTER `.emergencyReleaseAll`/`.sessionExit`. Lock order: `emitLock -> lock`.
    private let emitLock = NSLock()

    private var config = ControlBridgeConfig()
    private var activePeerID: String?
    private var remoteCapability: ControlBridgeCapability?
    private var latestPeerConnectionEpoch: UInt64 = 0
    private var role: BridgeRoleState = .idle
    private var sessionGeneration: UInt64 = 0

    private var pressedKeycodes: [UInt8] = []
    private var currentModifiers: UInt8 = 0
    private var lastAlphaShift = false
    private var currentMouseButtons: UInt8 = 0
    private var heldConsumerUsage: UInt16 = 0
    private var activeMultitouchFingers = false
    private var cachedMultitouchAvailable = false
    private var residualDx: Double = 0
    private var residualDy: Double = 0

    private static let neverUptime: TimeInterval = -1e9
    private static func monotonicNow() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

    private var edgeDwellTicks = 0
    private var lastEdgeNoticeUptime: TimeInterval = ControlBridgeCoordinator.neverUptime
    private var reentryCooldownUntilUptime: TimeInterval = ControlBridgeCoordinator.neverUptime
    private var lastOutboundPacketUptime: TimeInterval = ControlBridgeCoordinator.neverUptime
    private var lastReceiverPacketUptime: TimeInterval = ControlBridgeCoordinator.neverUptime
    private var receiverReleasedOnSilence = false

    private var pollTimer: DispatchSourceTimer?
    private let queue = DispatchQueue(label: "com.maclinkall.bridgecoord", qos: .userInteractive)
    private let queueKey = DispatchSpecificKey<UInt8>()
    private var isStarted = false

    private var _onSendBridgeMessage: (@Sendable (ControlBridgeMessage, String) -> Void)?
    private var _onRoleStateChanged: (@Sendable (BridgeRoleState) -> Void)?
    private var _onHardwareStatusChanged: (@Sendable (BridgeHardwareStatus) -> Void)?
    private var _onNotice: (@Sendable (String) -> Void)?

    public var onSendBridgeMessage: (@Sendable (ControlBridgeMessage, String) -> Void)? {
        get { lock.withLock { _onSendBridgeMessage } }
        set { lock.withLock { _onSendBridgeMessage = newValue } }
    }
    public var onRoleStateChanged: (@Sendable (BridgeRoleState) -> Void)? {
        get { lock.withLock { _onRoleStateChanged } }
        set { lock.withLock { _onRoleStateChanged = newValue } }
    }
    public var onHardwareStatusChanged: (@Sendable (BridgeHardwareStatus) -> Void)? {
        get { lock.withLock { _onHardwareStatusChanged } }
        set { lock.withLock { _onHardwareStatusChanged = newValue } }
    }
    public var onNotice: (@Sendable (String) -> Void)? {
        get { lock.withLock { _onNotice } }
        set { lock.withLock { _onNotice = newValue } }
    }

    public init(driver: ControlBridgeDriver = LiveControlBridgeDriver()) {
        self.driver = driver
        queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        stop()
        driver.stopCaptureAndRestoreCursor()
    }

    private func runSyncOnQueue<T>(_ block: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return block()
        }
        return queue.sync(execute: block)
    }

    public var currentRole: BridgeRoleState {
        lock.withLock { role }
    }

    public var localCapability: ControlBridgeCapability {
        let hw = driver.receiverHardwareStatus
        let (cfgEnabled, mtAvail) = lock.withLock { (config.enabled, cachedMultitouchAvailable) }
        return ControlBridgeCapability(
            supported: true,
            hardwareBridgeReady: cfgEnabled && hw.connected && hw.mtDriverReady,
            multitouchReady: mtAvail,
            keyboardReady: hw.keyboardReady,
            firmwareVersion: hw.firmwareVersion
        )
    }

    public func start() {
        queue.async { [weak self] in
            guard let self else { return }
            let alreadyStarted = self.lock.withLock { () -> Bool in
                if self.isStarted { return true }
                self.isStarted = true
                return false
            }
            guard !alreadyStarted else { return }
            let mtAvail = self.driver.isMultitouchAvailable
            self.lock.withLock { self.cachedMultitouchAvailable = mtAvail }
            self.driver.startHardware { [weak self] status in
                self?.onHardwareStatusChanged?(status)
            }
            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.schedule(deadline: .now() + 0.05, repeating: .milliseconds(16))
            timer.setEventHandler { [weak self] in
                self?.tickLocked()
            }
            self.pollTimer = timer
            timer.resume()
        }
    }

    @discardableResult
    public func stopAndReturnWasActive() -> Bool {
        runSyncOnQueue {
            let wasStarted = lock.withLock { () -> Bool in
                let prev = isStarted
                isStarted = false
                return prev
            }
            guard wasStarted else {
                driver.stopCaptureAndRestoreCursor()
                driver.stopMultitouch()
                driver.stopReceiverEdgeMonitor()
                return false
            }
            let wasActiveSession = lock.withLock { role != .idle }
            pollTimer?.cancel()
            pollTimer = nil
            exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
            lock.withLock {
                activePeerID = nil
                remoteCapability = nil
            }
            driver.stopHardware()
            return wasActiveSession
        }
    }

    public func stop() {
        _ = stopAndReturnWasActive()
    }

    /// Synchronously drains queued coordinator commands (deterministic test barrier).
    public func syncForTesting() {
        runSyncOnQueue {}
    }

    public func updateConfig(_ next: ControlBridgeConfig) {
        let started = lock.withLock { () -> Bool in
            self.config = next
            return self.isStarted
        }
        guard started else { return }
        queue.async { [weak self] in
            guard let self else { return }
            let curEnabled = self.lock.withLock { () -> Bool in
                guard self.isStarted else { return true }
                return self.config.enabled
            }
            if !curEnabled {
                self.exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
            }
        }
    }

    /// Synchronously registers an authenticated connected peer before `@MainActor` status propagation completes (B S1-6).
    public func updateActivePeerID(_ peerID: String?, epoch: UInt64? = nil) {
        queue.async { [weak self] in
            guard let self else { return }
            let shouldExit = self.lock.withLock { () -> Bool in
                if let ep = epoch {
                    guard ep >= self.latestPeerConnectionEpoch else { return false }
                    self.latestPeerConnectionEpoch = ep
                }
                guard self.isStarted else {
                    self.activePeerID = nil
                    self.remoteCapability = nil
                    return false
                }
                let prev = self.activePeerID
                if prev != peerID || peerID == nil {
                    self.activePeerID = peerID
                    self.remoteCapability = nil
                    return true
                }
                return false
            }
            if shouldExit {
                self.exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)
            }
        }
    }

    public func updatePeerConnection(activePeerID: String?, capability: ControlBridgeCapability?, epoch: UInt64? = nil) {
        queue.async { [weak self] in
            guard let self else { return }
            let action = self.lock.withLock { () -> Int in
                if let ep = epoch {
                    guard ep >= self.latestPeerConnectionEpoch else { return 0 }
                    self.latestPeerConnectionEpoch = ep
                }
                guard self.isStarted else {
                    self.activePeerID = nil
                    self.remoteCapability = nil
                    return 0
                }
                let prev = self.activePeerID
                let prevReady = self.remoteCapability?.hardwareBridgeReady ?? false
                let nextReady = capability?.hardwareBridgeReady ?? false
                let isControlling: Bool
                if case .controllingRemote = self.role { isControlling = true } else { isControlling = false }
                self.activePeerID = activePeerID
                self.remoteCapability = capability
                if prev != activePeerID || activePeerID == nil {
                    return 1
                }
                if isControlling && prevReady && !nextReady {
                    return 2
                }
                return 0
            }
            if action == 1 {
                self.exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)
            } else if action == 2 {
                self.exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
                self.onNotice?("对端硬件桥已停用或断开，已切回本机光标")
            }
        }
    }

    public func handleSystemWillSleep() {
        runSyncOnQueue {
            guard lock.withLock({ isStarted }) else { return }
            exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
        }
    }

    public func triggerEmergencyReleaseAll() {
        queue.async { [weak self] in
            guard let self else { return }
            let (started, targetPeer, sendFn) = self.lock.withLock {
                (self.isStarted, self.activePeerID, self._onSendBridgeMessage)
            }
            guard started else { return }
            self.exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)
            if let peer = targetPeer {
                sendFn?(.emergencyReleaseAll, peer)
            }
            self.driver.sendHardwareReleaseAll()
            self.onNotice?("已触发紧急释放全部远程按键与指针")
        }
    }

    @discardableResult
    public func toggleRemoteControlNow() -> Bool {
        runSyncOnQueue {
            let (started, curRole, curEdge) = lock.withLock { (isStarted, role, config.remoteScreenEdge) }
            guard started else { return false }
            switch curRole {
            case .controllingRemote:
                exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
                return true
            case .receivingRemote:
                exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
                return true
            case .idle:
                let normPos = currentNormalizedAxisPos(edge: curEdge)
                return enterRemoteControlLocked(edge: curEdge, normalizedPos: normPos)
            }
        }
    }

    /// Test helper: deterministically advances silence clock or runs one coordinator tick without real-time 5s delays.
    public func runTickForTesting(simulatedSilenceSeconds: TimeInterval = 0) {
        runSyncOnQueue {
            guard lock.withLock({ isStarted }) else { return }
            let now = simulatedSilenceSeconds > 0
                ? lastReceiverPacketUptime + simulatedSilenceSeconds
                : Self.monotonicNow()
            tickLocked(nowUptime: now)
        }
    }

    public func refreshHardwareStatus() {
        queue.async { [weak self] in
            guard let self, self.lock.withLock({ self.isStarted }) else { return }
            let mtAvail = self.driver.isMultitouchAvailable
            self.lock.withLock { self.cachedMultitouchAvailable = mtAvail }
        }
        driver.refreshHardwareNow()
    }

    /// Processes an incoming decoded `0x80` message from an authenticated & allowed peer.
    public func handleIncomingMessage(_ message: ControlBridgeMessage, fromPeerID senderPeerID: String) {
        queue.async { [weak self] in
            guard let self else { return }
            let (started, active, cfgEnabled, curRole) = self.lock.withLock {
                (self.isStarted, self.activePeerID, self.config.enabled, self.role)
            }
            guard started, active == senderPeerID else { return }

            switch message {
            case .keepalive:
                self.lastReceiverPacketUptime = Self.monotonicNow()
                self.receiverReleasedOnSilence = false
                if case .receivingRemote(let rxPeer) = curRole, rxPeer == senderPeerID {
                    self.driver.sendHardwareKeepalive()
                }

            case .sessionEnter(let edge, _):
                guard cfgEnabled else { return }
                let hw = self.driver.receiverHardwareStatus
                guard hw.connected && hw.mtDriverReady else {
                    self.onNotice?("收到穿屏请求，但本机 ESP32-S3 硬件桥尚未就绪")
                    return
                }
                if case .controllingRemote = curRole {
                    // Cleanly stop local capture & restore cursor before accepting peer control (A S0-2).
                    self.exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)
                }
                self.lastReceiverPacketUptime = Self.monotonicNow()
                self.receiverReleasedOnSilence = false
                self.setRoleLocked(.receivingRemote(peerID: senderPeerID))
                self.driver.sendHardwareReleaseAll()
                self.driver.startReceiverEdgeMonitor(returnEdge: edge.opposite) { [weak self] retEdge, normPos in
                    guard let self else { return }
                    let sendFn = self.lock.withLock { () -> (@Sendable (ControlBridgeMessage, String) -> Void)? in
                        guard self.isStarted,
                              case .receivingRemote(let curPeer) = self.role,
                              curPeer == senderPeerID else {
                            return nil
                        }
                        return self._onSendBridgeMessage
                    }
                    sendFn?(.edgeReturn(edge: retEdge, normalizedPos: normPos), senderPeerID)
                }

            case .sessionExit:
                switch curRole {
                case .receivingRemote(let peer) where peer == senderPeerID:
                    self.exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)
                case .controllingRemote(let peer) where peer == senderPeerID:
                    self.exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)
                default:
                    break
                }

            case .emergencyReleaseAll:
                self.driver.sendHardwareReleaseAll()
                self.exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)

            case .mouse(let buttons, let dx, let dy, let wheelV):
                guard case .receivingRemote(let rxPeer) = curRole, rxPeer == senderPeerID, cfgEnabled else { return }
                let hw = self.driver.receiverHardwareStatus
                guard hw.connected && hw.mtDriverReady else { return }
                self.lastReceiverPacketUptime = Self.monotonicNow()
                self.receiverReleasedOnSilence = false
                self.driver.sendHardwareMouse(buttons: buttons, dx: dx, dy: dy, wheelV: wheelV)

            case .multiTouch(let buttons, let flags, let fingers):
                guard case .receivingRemote(let rxPeer) = curRole, rxPeer == senderPeerID, cfgEnabled else { return }
                let hw = self.driver.receiverHardwareStatus
                guard hw.connected && hw.mtDriverReady else { return }
                self.lastReceiverPacketUptime = Self.monotonicNow()
                self.receiverReleasedOnSilence = false
                self.driver.sendHardwareMultiTouch(buttons: buttons, flags: flags, fingers: fingers)

            case .keyboard(let modifiers, let keycodes):
                guard case .receivingRemote(let rxPeer) = curRole, rxPeer == senderPeerID, cfgEnabled else { return }
                let hw = self.driver.receiverHardwareStatus
                guard hw.connected && hw.mtDriverReady else { return }
                self.lastReceiverPacketUptime = Self.monotonicNow()
                self.receiverReleasedOnSilence = false
                self.driver.sendHardwareKeyboard(modifiers: modifiers, keycodes: keycodes)

            case .consumerKey(let usage):
                guard case .receivingRemote(let rxPeer) = curRole, rxPeer == senderPeerID, cfgEnabled else { return }
                let hw = self.driver.receiverHardwareStatus
                guard hw.connected && hw.mtDriverReady else { return }
                self.lastReceiverPacketUptime = Self.monotonicNow()
                self.receiverReleasedOnSilence = false
                self.driver.sendHardwareConsumerKey(usage: usage)

            case .edgeReturn(let retEdge, let normPos):
                if case .controllingRemote(let peer) = curRole, peer == senderPeerID {
                    self.exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: (retEdge.opposite, normPos))
                }
            }
        }
    }

    // MARK: - Testable Direct Event Injection (also invoked by CGEventTap)

    /// Returns `true` when the event was consumed for remote dispatch; `false` to pass through locally.
    @discardableResult
    public func handleCapturedInputEvent(_ event: CapturedBridgeInputEvent) -> Bool {
        let stateInfo: (peerID: String, gen: UInt64)? = lock.withLock {
            guard isStarted, case .controllingRemote(let peerID) = role else { return nil }
            return (peerID, sessionGeneration)
        }
        guard let stateInfo else { return false }
        let peerID = stateInfo.peerID
        let gen = stateInfo.gen

        switch event {
        case .tapDisabled:
            queue.async { [weak self] in
                self?.exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
                self?.onNotice?("系统暂停了输入拦截，已安全交还本机光标控制")
            }
            return false

        case .keyDown(let cgKeyCode, let flags):
            // Guaranteed fail-safe emergency escape: Ctrl + Option + Cmd + Esc
            let coreMods = flags.intersection([.maskControl, .maskAlternate, .maskCommand])
            if cgKeyCode == 0x35 && coreMods == [.maskControl, .maskAlternate, .maskCommand] {
                triggerEmergencyReleaseAll()
                return true
            }
            // Instant return hotkey: Ctrl + Option + Cmd + Space
            if cgKeyCode == 0x31 && coreMods == [.maskControl, .maskAlternate, .maskCommand] {
                queue.async { [weak self] in
                    self?.exitCurrentSessionLocked(sendRemoteExit: true, warpBackEdge: nil)
                }
                return true
            }
            guard let usbCode = USBKeycodeMapper.usbKeycode(for: CGKeyCode(cgKeyCode)) else {
                return true
            }
            let mods = USBKeycodeMapper.usbModifierBits(from: flags)
            let snapshot: (UInt8, [UInt8]) = lock.withLock {
                currentModifiers = mods
                if !pressedKeycodes.contains(usbCode) && pressedKeycodes.count < ControlBridgeCodec.maxKeycodes {
                    pressedKeycodes.append(usbCode)
                }
                return (currentModifiers, pressedKeycodes)
            }
            emitForActiveSession(.keyboard(modifiers: snapshot.0, keycodes: snapshot.1), peerID: peerID, generation: gen)
            return true

        case .keyUp(let cgKeyCode, let flags):
            guard let usbCode = USBKeycodeMapper.usbKeycode(for: CGKeyCode(cgKeyCode)) else {
                return true
            }
            let mods = USBKeycodeMapper.usbModifierBits(from: flags)
            let snapshot: (UInt8, [UInt8]) = lock.withLock {
                currentModifiers = mods
                pressedKeycodes.removeAll { $0 == usbCode }
                return (currentModifiers, pressedKeycodes)
            }
            emitForActiveSession(.keyboard(modifiers: snapshot.0, keycodes: snapshot.1), peerID: peerID, generation: gen)
            return true

        case .flagsChanged(let flags):
            let mods = USBKeycodeMapper.usbModifierBits(from: flags)
            let alphaShift = flags.contains(.maskAlphaShift)
            let (outMods, keysSnapshot, modChanged, capsToggled) = lock.withLock { () -> (UInt8, [UInt8], Bool, Bool) in
                let mChanged = (currentModifiers != mods)
                let cToggled = (lastAlphaShift != alphaShift)
                currentModifiers = mods
                lastAlphaShift = alphaShift
                return (currentModifiers, pressedKeycodes, mChanged, cToggled)
            }
            if capsToggled {
                var capsKeys = keysSnapshot
                if !capsKeys.contains(0x39) && capsKeys.count < ControlBridgeCodec.maxKeycodes {
                    capsKeys.append(0x39)
                }
                emitForActiveSession(.keyboard(modifiers: outMods, keycodes: capsKeys), peerID: peerID, generation: gen)
                emitForActiveSession(.keyboard(modifiers: outMods, keycodes: keysSnapshot), peerID: peerID, generation: gen)
            } else if modChanged {
                emitForActiveSession(.keyboard(modifiers: outMods, keycodes: keysSnapshot), peerID: peerID, generation: gen)
            }
            return true

        case .consumerKey(let usage, let isDown):
            let outUsage: UInt16 = isDown ? usage : 0
            lock.withLock { heldConsumerUsage = outUsage }
            emitForActiveSession(.consumerKey(usage: outUsage), peerID: peerID, generation: gen)
            return true

        case .mouse(let buttons, let rawDx, let rawDy, let wheelV):
            guard rawDx.isFinite && rawDy.isFinite else { return true }
            let (ix, iy, effectiveWheel, shouldSend): (Int16, Int16, Int8, Bool) = lock.withLock {
                let prevButtons = currentMouseButtons
                currentMouseButtons = buttons
                let sens = max(0.25, min(config.mouseSensitivity, 3.0))
                let rawTotalX = residualDx + rawDx * sens
                let rawTotalY = residualDy + rawDy * sens
                let totalX = rawTotalX.isFinite ? min(max(rawTotalX, -32767.0), 32767.0) : 0
                let totalY = rawTotalY.isFinite ? min(max(rawTotalY, -32767.0), 32767.0) : 0
                let tx = Int16(clamping: Int(totalX.rounded(.towardZero)))
                let ty = Int16(clamping: Int(totalY.rounded(.towardZero)))
                residualDx = totalX - Double(tx)
                residualDy = totalY - Double(ty)
                // Suppress redundant scrollWheel events while raw multi-touch handles 2-finger gesture natively on receiver.
                let filteredWheel: Int8 = activeMultitouchFingers ? 0 : wheelV
                let changed = (tx != 0 || ty != 0 || filteredWheel != 0 || buttons != 0 || prevButtons != 0)
                return (tx, ty, filteredWheel, changed)
            }
            if shouldSend {
                emitForActiveSession(.mouse(buttons: buttons, dx: ix, dy: iy, wheelV: effectiveWheel), peerID: peerID, generation: gen)
            }
            return true
        }
    }

    // MARK: - Private Queue-Confined Logic

    private func tickLocked(nowUptime: TimeInterval = ControlBridgeCoordinator.monotonicNow()) {
        let current = lock.withLock { role }

        switch current {
        case .idle:
            let (cfg, peer, cap) = lock.withLock { (config, activePeerID, remoteCapability) }
            guard cfg.enabled,
                  nowUptime >= reentryCooldownUntilUptime,
                  peer != nil,
                  let cap,
                  cap.hardwareBridgeReady,
                  let loc = driver.currentCursorLocation() else {
                edgeDwellTicks = 0
                return
            }
            let bounds = driver.displayBounds(containing: loc)
            guard !bounds.isEmpty else { return }
            let atEdge: Bool
            switch cfg.remoteScreenEdge {
            case .left: atEdge = loc.x <= bounds.minX + 1.5
            case .right: atEdge = loc.x >= bounds.maxX - 2.0
            case .top: atEdge = loc.y <= bounds.minY + 1.5
            case .bottom: atEdge = loc.y >= bounds.maxY - 2.0
            }
            if atEdge {
                edgeDwellTicks += 1
                let thresholdTicks = max(2, Int((cfg.edgeResistancePx / 3.0).rounded()))
                if edgeDwellTicks >= thresholdTicks {
                    edgeDwellTicks = 0
                    let normPos = currentNormalizedAxisPos(edge: cfg.remoteScreenEdge, point: loc, bounds: bounds)
                    _ = enterRemoteControlLocked(edge: cfg.remoteScreenEdge, normalizedPos: normPos, fromEdgeDwell: true)
                }
            } else {
                edgeDwellTicks = 0
            }

        case .controllingRemote(let peerID):
            let (gen, hasHeldInputs, lastSent) = lock.withLock {
                let held = !pressedKeycodes.isEmpty || currentModifiers != 0 || currentMouseButtons != 0 || heldConsumerUsage != 0 || activeMultitouchFingers
                return (sessionGeneration, held, lastOutboundPacketUptime)
            }
            let interval: TimeInterval = hasHeldInputs ? 0.2 : 1.0
            if nowUptime - lastSent >= interval {
                emitForActiveSession(.keepalive, peerID: peerID, generation: gen)
            }

        case .receivingRemote:
            let silence = nowUptime - lastReceiverPacketUptime
            if silence >= 5.0 {
                exitCurrentSessionLocked(sendRemoteExit: false, warpBackEdge: nil)
            } else if silence >= 2.5 && !receiverReleasedOnSilence {
                receiverReleasedOnSilence = true
                driver.sendHardwareReleaseAll()
            }
        }
    }

    private func emitThrottledNoticeIfNeeded(_ message: String, fromEdgeDwell: Bool) {
        let now = Self.monotonicNow()
        if !fromEdgeDwell || (now - lastEdgeNoticeUptime) >= 4.0 {
            lastEdgeNoticeUptime = now
            onNotice?(message)
        }
    }

    private func enterRemoteControlLocked(edge: ScreenEdge, normalizedPos: UInt16, fromEdgeDwell: Bool = false) -> Bool {
        let (started, cfg, peerOpt, capOpt) = lock.withLock { (isStarted, config, activePeerID, remoteCapability) }
        guard started else { return false }
        guard cfg.enabled,
              let peer = peerOpt,
              let cap = capOpt,
              cap.hardwareBridgeReady else {
            emitThrottledNoticeIfNeeded("对端 Mac 的 ESP32-S3 硬件桥尚未就绪", fromEdgeDwell: fromEdgeDwell)
            return false
        }
        guard driver.isAccessibilityTrusted else {
            emitThrottledNoticeIfNeeded("需要「辅助功能」权限才能接管本机键鼠穿屏（插硬件桥的接收端无需该权限）", fromEdgeDwell: fromEdgeDwell)
            return false
        }
        guard driver.startCapture(onEvent: { [weak self] ev in
            self?.handleCapturedInputEvent(ev) ?? false
        }) else {
            driver.stopCaptureAndRestoreCursor()
            emitThrottledNoticeIfNeeded("无法启动系统输入拦截（请确认辅助功能权限已开启）", fromEdgeDwell: fromEdgeDwell)
            return false
        }

        let mtAvail = driver.isMultitouchAvailable
        let initialCaps = driver.isCapsLockActive

        emitLock.lock()
        let (newGen, sendFn) = lock.withLock { () -> (UInt64, (@Sendable (ControlBridgeMessage, String) -> Void)?) in
            cachedMultitouchAvailable = mtAvail
            pressedKeycodes.removeAll()
            currentModifiers = 0
            lastAlphaShift = initialCaps
            currentMouseButtons = 0
            heldConsumerUsage = 0
            activeMultitouchFingers = false
            residualDx = 0
            residualDy = 0
            sessionGeneration &+= 1
            role = .controllingRemote(peerID: peer)
            lastOutboundPacketUptime = Self.monotonicNow()
            return (sessionGeneration, _onSendBridgeMessage)
        }
        sendFn?(.sessionEnter(edge: edge, normalizedPos: normalizedPos), peer)
        emitLock.unlock()

        onRoleStateChanged?(.controllingRemote(peerID: peer))

        if cfg.enableMultitouchPassThrough && mtAvail {
            _ = driver.startMultitouch { [weak self] fingers in
                guard let self else { return }
                let activeCount = fingers.filter { $0.state != 7 }.count
                let stillActive = (activeCount >= 2)
                self.emitLock.lock()
                defer { self.emitLock.unlock() }
                let sendSnapshot: (UInt8, (@Sendable (ControlBridgeMessage, String) -> Void)?)? = self.lock.withLock {
                    guard self.isStarted,
                          self.sessionGeneration == newGen,
                          case .controllingRemote(let curPeer) = self.role,
                          curPeer == peer else {
                        return nil
                    }
                    self.activeMultitouchFingers = stillActive
                    self.lastOutboundPacketUptime = Self.monotonicNow()
                    return (self.currentMouseButtons, self._onSendBridgeMessage)
                }
                guard let sendSnapshot else { return }
                let flags: UInt8 = stillActive ? 0x00 : 0x01
                let outFingers = stillActive ? fingers : []
                sendSnapshot.1?(.multiTouch(buttons: sendSnapshot.0, flags: flags, fingers: outFingers), peer)
            }
        }
        return true
    }

    private func exitCurrentSessionLocked(sendRemoteExit: Bool, warpBackEdge: (edge: ScreenEdge, normalizedPos: UInt16)?) {
        emitLock.lock()
        let (prevState, sendFn) = lock.withLock { () -> (BridgeRoleState, (@Sendable (ControlBridgeMessage, String) -> Void)?) in
            let r = role
            sessionGeneration &+= 1
            role = .idle
            pressedKeycodes.removeAll()
            currentModifiers = 0
            lastAlphaShift = false
            currentMouseButtons = 0
            heldConsumerUsage = 0
            activeMultitouchFingers = false
            residualDx = 0
            residualDy = 0
            return (r, _onSendBridgeMessage)
        }
        receiverReleasedOnSilence = false

        switch prevState {
        case .idle:
            emitLock.unlock()
            driver.stopCaptureAndRestoreCursor()
            driver.stopMultitouch()
            driver.stopReceiverEdgeMonitor()

        case .controllingRemote(let peerID):
            if sendRemoteExit {
                lock.withLock { lastOutboundPacketUptime = Self.monotonicNow() }
                sendFn?(.emergencyReleaseAll, peerID)
                sendFn?(.sessionExit, peerID)
            }
            emitLock.unlock()
            driver.stopMultitouch()
            driver.stopCaptureAndRestoreCursor()
            reentryCooldownUntilUptime = Self.monotonicNow() + 0.45
            if let back = warpBackEdge {
                warpCursorOnReturnLocked(edge: back.edge, normalizedPos: back.normalizedPos)
            }
            onRoleStateChanged?(.idle)

        case .receivingRemote(let peerID):
            if sendRemoteExit {
                lock.withLock { lastOutboundPacketUptime = Self.monotonicNow() }
                sendFn?(.sessionExit, peerID)
            }
            emitLock.unlock()
            driver.stopReceiverEdgeMonitor()
            driver.stopMultitouch()
            driver.stopCaptureAndRestoreCursor()
            driver.sendHardwareReleaseAll()
            onRoleStateChanged?(.idle)
        }
    }

    private func setRoleLocked(_ next: BridgeRoleState) {
        let changed = lock.withLock { () -> Bool in
            guard role != next else { return false }
            role = next
            return true
        }
        if changed {
            onRoleStateChanged?(next)
        }
    }

    private func emitForActiveSession(_ message: ControlBridgeMessage, peerID: String, generation: UInt64) {
        emitLock.lock()
        defer { emitLock.unlock() }
        let sendFn: (@Sendable (ControlBridgeMessage, String) -> Void)? = lock.withLock {
            guard isStarted,
                  sessionGeneration == generation,
                  case .controllingRemote(let activePeer) = role,
                  activePeer == peerID else {
                return nil
            }
            lastOutboundPacketUptime = Self.monotonicNow()
            return _onSendBridgeMessage
        }
        sendFn?(message, peerID)
    }

    private func warpCursorOnReturnLocked(edge: ScreenEdge, normalizedPos: UInt16) {
        let fallbackLoc = driver.currentCursorLocation() ?? .zero
        let bounds = driver.displayBounds(containing: fallbackLoc)
        guard !bounds.isEmpty else { return }
        let t = CGFloat(min(normalizedPos, ControlBridgeCodec.maxNormalizedPos)) / 10_000.0
        let pt: CGPoint
        switch edge {
        case .left:
            pt = CGPoint(x: bounds.minX + 8.0, y: bounds.minY + t * bounds.height)
        case .right:
            pt = CGPoint(x: bounds.maxX - 8.0, y: bounds.minY + t * bounds.height)
        case .top:
            pt = CGPoint(x: bounds.minX + t * bounds.width, y: bounds.minY + 8.0)
        case .bottom:
            pt = CGPoint(x: bounds.minX + t * bounds.width, y: bounds.maxY - 8.0)
        }
        driver.warpCursor(to: pt)
    }

    private func currentNormalizedAxisPos(edge: ScreenEdge, point: CGPoint? = nil, bounds: CGRect? = nil) -> UInt16 {
        let pt = point ?? driver.currentCursorLocation() ?? .zero
        let b = bounds ?? driver.displayBounds(containing: pt)
        guard !b.isEmpty else { return 5000 }
        let ratio: CGFloat
        switch edge {
        case .left, .right:
            ratio = (pt.y - b.minY) / max(b.height, 1.0)
        case .top, .bottom:
            ratio = (pt.x - b.minX) / max(b.width, 1.0)
        }
        return UInt16((min(max(ratio, 0), 1) * 10_000.0).rounded())
    }
}

/// Thread-safe state/status causal tracker shared by `AppController`, `MacLinkSelftest`, and `MacLinkProtocolTests`.
/// Prevents RTT `.pong` state refreshes from invalidating concurrent `.peerStatus` frames and prevents fast
/// disconnect -> reconnect transitions to the same peer from resurrecting stale pre-disconnect capabilities.
public final class PeerSessionCallbackTracker: @unchecked Sendable {
    public struct StateTransition: Sendable, Equatable {
        public let stateSeq: UInt64
        public let sessionEpoch: UInt64
        public let sessionChanged: Bool

        public init(stateSeq: UInt64, sessionEpoch: UInt64, sessionChanged: Bool) {
            self.stateSeq = stateSeq
            self.sessionEpoch = sessionEpoch
            self.sessionChanged = sessionChanged
        }
    }

    public struct StatusToken: Sendable, Equatable {
        public let statusSeq: UInt64
        public let sessionEpoch: UInt64

        public init(statusSeq: UInt64, sessionEpoch: UInt64) {
            self.statusSeq = statusSeq
            self.sessionEpoch = sessionEpoch
        }
    }

    private let lock = NSLock()
    private var stateSeq: UInt64 = 0
    private var statusSeq: UInt64 = 0
    private var sessionEpoch: UInt64 = 0
    private var trackedConnectedPeerID: String?
    private var latestPeerStatusInEpoch: (epoch: UInt64, peerID: String, status: PeerStatusPayload)?

    public init() {}

    public func recordConnectedAuthorized(peerID: String) -> StateTransition {
        lock.withLock {
            stateSeq &+= 1
            if trackedConnectedPeerID != peerID {
                trackedConnectedPeerID = peerID
                sessionEpoch &+= 1
                statusSeq &+= 1
                latestPeerStatusInEpoch = nil
                return StateTransition(stateSeq: stateSeq, sessionEpoch: sessionEpoch, sessionChanged: true)
            }
            // Same-peer `.connected` refresh (e.g. 5s `.pong` RTT update): keep `sessionEpoch`, `statusSeq`,
            // and `latestPeerStatusInEpoch` intact so concurrent `.peerStatus` deliveries are never dropped or rolled back.
            return StateTransition(stateSeq: stateSeq, sessionEpoch: sessionEpoch, sessionChanged: false)
        }
    }

    public func recordDisconnectedOrUnauthorized() -> StateTransition {
        lock.withLock {
            stateSeq &+= 1
            let changed = (trackedConnectedPeerID != nil) || (latestPeerStatusInEpoch != nil)
            trackedConnectedPeerID = nil
            sessionEpoch &+= 1
            statusSeq &+= 1
            latestPeerStatusInEpoch = nil
            return StateTransition(stateSeq: stateSeq, sessionEpoch: sessionEpoch, sessionChanged: changed)
        }
    }

    public func recordPeerStatus(peerID: String, status: PeerStatusPayload) -> StatusToken {
        lock.withLock {
            if trackedConnectedPeerID != peerID {
                trackedConnectedPeerID = peerID
                sessionEpoch &+= 1
            }
            statusSeq &+= 1
            latestPeerStatusInEpoch = (sessionEpoch, peerID, status)
            return StatusToken(statusSeq: statusSeq, sessionEpoch: sessionEpoch)
        }
    }

    public func isLatestStateSeq(_ seq: UInt64) -> Bool {
        lock.withLock { stateSeq == seq }
    }

    public func isLatestStatus(seq: UInt64, sessionEpoch epoch: UInt64) -> Bool {
        lock.withLock { statusSeq == seq && sessionEpoch == epoch }
    }

    public func authoritativePeerStatus(forSessionEpoch epoch: UInt64, peerID: String) -> PeerStatusPayload? {
        lock.withLock {
            guard sessionEpoch == epoch,
                  let entry = latestPeerStatusInEpoch,
                  entry.epoch == epoch,
                  entry.peerID == peerID else {
                return nil
            }
            return entry.status
        }
    }

    @discardableResult
    public func invalidateSessionIfMatching(epoch: UInt64) -> UInt64? {
        lock.withLock {
            guard sessionEpoch == epoch else { return nil }
            trackedConnectedPeerID = nil
            sessionEpoch &+= 1
            statusSeq &+= 1
            latestPeerStatusInEpoch = nil
            return sessionEpoch
        }
    }

    @discardableResult
    public func invalidateSessionIfPeerMatchesOrDisconnected(peerID: String) -> UInt64? {
        lock.withLock {
            guard trackedConnectedPeerID == nil || trackedConnectedPeerID == peerID else { return nil }
            stateSeq &+= 1
            trackedConnectedPeerID = nil
            sessionEpoch &+= 1
            statusSeq &+= 1
            latestPeerStatusInEpoch = nil
            return sessionEpoch
        }
    }

    @discardableResult
    public func resetSession() -> UInt64 {
        lock.withLock {
            stateSeq &+= 1
            trackedConnectedPeerID = nil
            sessionEpoch &+= 1
            statusSeq &+= 1
            latestPeerStatusInEpoch = nil
            return sessionEpoch
        }
    }
}
