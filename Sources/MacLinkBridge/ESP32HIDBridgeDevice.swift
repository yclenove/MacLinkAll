// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreGraphics
import Foundation
import IOKit
import IOKit.hid
import MacLinkProtocol

public struct BridgeHardwareStatus: Equatable, Sendable {
    public let connected: Bool
    public let serial: String
    public let mtDriverReady: Bool
    public let keyboardReady: Bool
    public let firmwareVersion: String
    public let lastError: String?

    public init(
        connected: Bool = false,
        serial: String = "",
        mtDriverReady: Bool = false,
        keyboardReady: Bool = false,
        firmwareVersion: String = "",
        lastError: String? = nil
    ) {
        self.connected = connected
        self.serial = serial
        self.mtDriverReady = mtDriverReady
        self.keyboardReady = keyboardReady
        self.firmwareVersion = firmwareVersion
        self.lastError = lastError
    }
}

/// Thread-safe IOKit HID bridge for the MacLinkAll ESP32-S3 composite device (`05AC:0265`, Interface 1).
/// Strictly filters by serial number prefix (`MACLINK` / `ESP32S3`) so genuine Apple trackpads are never touched.
public final class ESP32HIDBridgeDevice: @unchecked Sendable {
    private static let targetVendorID = 0x05AC
    private static let targetProductID = 0x0265
    private static let interfaceUsagePage = 0xFF00
    private static let interfaceUsage = 0x0D
    private static let reportIDStatus: CFIndex = 0xE0
    private static let reportIDStream: CFIndex = 0xE2
    private static let streamReportByteSize = 64
    private static let streamMaxPayloadByteSize = 63

    private final class ManagerBox: @unchecked Sendable {
        let lock = NSLock()
        weak var owner: ESP32HIDBridgeDevice?
        let manager: IOHIDManager
        init(owner: ESP32HIDBridgeDevice, manager: IOHIDManager) {
            self.owner = owner
            self.manager = manager
        }
    }

    private struct ManagerCancelBox: @unchecked Sendable {
        let raw: UnsafeMutableRawPointer
    }

    private let queue = DispatchQueue(label: "com.maclinkall.hidbridge", qos: .userInteractive)
    private let queueKey = DispatchSpecificKey<UInt8>()
    private let statusLock = NSLock()
    private var _status = BridgeHardwareStatus()
    private var manager: IOHIDManager?
    private var managerBox: ManagerBox?
    private var activeDevice: IOHIDDevice?
    private var pollTimer: DispatchSourceTimer?
    private var useFeatureFallback = false
    private var activeDeviceIsLegacy = false
    private var desiredStarted = false
    private var isStarted = false
    private var isConfiguringManager = false
    private var releaseGeneration: UInt64 = 0
    private var lastScanAttemptUptime: TimeInterval = -1e9

    private var _onStatusChanged: (@Sendable (BridgeHardwareStatus) -> Void)?
    public var onStatusChanged: (@Sendable (BridgeHardwareStatus) -> Void)? {
        get { statusLock.withLock { _onStatusChanged } }
        set { statusLock.withLock { _onStatusChanged = newValue } }
    }

    public init() {
        queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        stop()
    }

    private func runSyncOnQueue(_ block: () -> Void) {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            block()
        } else {
            queue.sync(execute: block)
        }
    }

    public var currentStatus: BridgeHardwareStatus {
        statusLock.withLock { _status }
    }

    public func start() {
        statusLock.withLock { desiredStarted = true }
        queue.async { [weak self] in
            guard let self else { return }
            guard self.statusLock.withLock({ self.desiredStarted }), !self.isStarted else { return }
            self.isStarted = true
            self.ensureManagerLocked()
            self.scanAndQueryLocked()

            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.schedule(deadline: .now() + 2.0, repeating: 2.0)
            timer.setEventHandler { [weak self] in
                self?.scanAndQueryLocked()
            }
            self.pollTimer = timer
            timer.resume()
        }
    }

    public func stop() {
        statusLock.withLock { desiredStarted = false }
        runSyncOnQueue {
            guard isStarted else { return }
            isStarted = false
            pollTimer?.cancel()
            pollTimer = nil
            sendReleaseAllLocked()
            closeActiveDeviceLocked()
            if let box = managerBox {
                box.lock.withLock { box.owner = nil }
                managerBox = nil
            }
            if let mgr = manager {
                IOHIDManagerCancel(mgr)
                manager = nil
            }
            updateStatusLocked(BridgeHardwareStatus())
        }
    }

    public func refreshNow() {
        queue.async { [weak self] in
            guard let self, self.isStarted else { return }
            self.scanAndQueryLocked()
        }
    }

    public func sendKeepalive() {
        sendInputPacket([0x00])
    }

    public func sendMouse(buttons: UInt8, dx: Int16, dy: Int16, wheelV: Int8) {
        let udx = UInt16(bitPattern: dx)
        let udy = UInt16(bitPattern: dy)
        sendInputPacket([
            0x01,
            buttons & 0x07,
            UInt8(udx & 0xFF),
            UInt8(udx >> 8),
            UInt8(udy & 0xFF),
            UInt8(udy >> 8),
            UInt8(bitPattern: wheelV),
        ])
    }

    public func sendMultiTouch(buttons: UInt8, flags: UInt8, fingers: [BridgeTouchPoint]) {
        let bounded = Array(fingers.prefix(ControlBridgeCodec.maxFingers))
        var pkt: [UInt8] = [0x02, UInt8(bounded.count), buttons & 0x07, flags]
        pkt.reserveCapacity(4 + bounded.count * 10)
        for f in bounded {
            let ux = UInt16(bitPattern: f.x)
            let uy = UInt16(bitPattern: f.y)
            pkt.append(UInt8(ux & 0xFF))
            pkt.append(UInt8(ux >> 8))
            pkt.append(UInt8(uy & 0xFF))
            pkt.append(UInt8(uy >> 8))
            pkt.append(f.id)
            pkt.append(f.state)
            pkt.append(f.fingerType)
            pkt.append(f.major)
            pkt.append(f.minor)
            pkt.append(f.pressure)
        }
        sendInputPacket(pkt)
    }

    public func sendKeyboard(modifiers: UInt8, keycodes: [UInt8]) {
        let bounded = Array(keycodes.prefix(ControlBridgeCodec.maxKeycodes))
        var pkt: [UInt8] = [0x03, modifiers, UInt8(bounded.count)]
        pkt.append(contentsOf: bounded)
        sendInputPacket(pkt)
    }

    public func sendConsumerKey(usage: UInt16) {
        sendInputPacket([0x04, UInt8(usage & 0xFF), UInt8(usage >> 8)])
    }

    public func sendReleaseAll() {
        statusLock.withLock { releaseGeneration &+= 1 }
        queue.async { [weak self] in
            guard let self, self.isStarted else { return }
            self.sendReleaseAllLocked()
        }
    }

    // MARK: - Private IOKit Helpers (queue-confined)

    private func sendInputPacket(_ payload: [UInt8]) {
        guard payload.count <= Self.streamMaxPayloadByteSize else { return }
        let enqueuedGen = statusLock.withLock { releaseGeneration }
        queue.async { [weak self] in
            guard let self, self.isStarted else { return }
            let currentGen = self.statusLock.withLock { self.releaseGeneration }
            guard currentGen == enqueuedGen else { return }
            if self.activeDevice == nil {
                let nowUptime = ProcessInfo.processInfo.systemUptime
                if nowUptime - self.lastScanAttemptUptime >= 0.25 {
                    self.scanAndQueryLocked()
                }
            }
            guard self.activeDevice != nil else { return }
            _ = self.writeStreamReportLocked(payload)
        }
    }

    @discardableResult
    private func writeStreamReportLocked(_ payload: [UInt8]) -> Bool {
        guard let dev = activeDevice, payload.count <= Self.streamMaxPayloadByteSize else { return false }
        var report = [UInt8](repeating: 0, count: Self.streamReportByteSize)
        report[0] = UInt8(Self.reportIDStream)
        for (idx, b) in payload.enumerated() {
            report[1 + idx] = b
        }
        let reportType: IOHIDReportType = useFeatureFallback ? kIOHIDReportTypeFeature : kIOHIDReportTypeOutput
        var kr = report.withUnsafeBufferPointer { buf in
            IOHIDDeviceSetReport(dev, reportType, Self.reportIDStream, buf.baseAddress!, Self.streamReportByteSize)
        }
        if !useFeatureFallback && (kr == kIOReturnUnsupported || kr == kIOReturnBadArgument) {
            useFeatureFallback = true
            kr = report.withUnsafeBufferPointer { buf in
                IOHIDDeviceSetReport(dev, kIOHIDReportTypeFeature, Self.reportIDStream, buf.baseAddress!, Self.streamReportByteSize)
            }
        }
        if kr != kIOReturnSuccess {
            closeActiveDeviceLocked()
            updateStatusLocked(BridgeHardwareStatus(
                connected: false,
                lastError: "ESP32-S3 HID 写入失败 (0x\(String(UInt32(bitPattern: kr), radix: 16)))"
            ))
            return false
        }
        return true
    }

    private func sendReleaseAllLocked() {
        _ = writeStreamReportLocked([0x05]) // BRIDGE_OP_RELEASE_ALL
    }

    private func ensureManagerLocked() {
        guard isStarted, manager == nil, !isConfiguringManager else { return }
        isConfiguringManager = true
        defer { isConfiguringManager = false }

        // kIOHIDManagerOptionIndependentDevices = 0x8 in IOHIDManager.h (uniform across macOS 15 & 27 SDKs)
        // Never call IOHIDManagerOpen() globally; only open verified MACLINK*/ESP32S3* Interface 1 devices individually.
        let mgr = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(0x8))
        let box = ManagerBox(owner: self, manager: mgr)
        // Assign manager & box BEFORE matching/activation because IOHIDManagerSetDeviceMatching/Activate can invoke matchCB synchronously.
        self.manager = mgr
        self.managerBox = box

        let match: [String: Any] = [
            kIOHIDVendorIDKey: Self.targetVendorID,
            kIOHIDProductIDKey: Self.targetProductID,
            kIOHIDPrimaryUsagePageKey: Self.interfaceUsagePage,
            kIOHIDPrimaryUsageKey: Self.interfaceUsage,
        ]
        IOHIDManagerSetDeviceMatching(mgr, match as CFDictionary)

        let rawBox = Unmanaged.passRetained(box).toOpaque()
        let matchCB: IOHIDDeviceCallback = { ctx, _, _, _ in
            guard let ctx else { return }
            let mbox = Unmanaged<ManagerBox>.fromOpaque(ctx).takeUnretainedValue()
            let owner = mbox.lock.withLock { mbox.owner }
            if let owner, !owner.isConfiguringManager {
                owner.scanAndQueryLocked()
            }
        }
        let removeCB: IOHIDDeviceCallback = { ctx, _, _, device in
            guard let ctx else { return }
            let mbox = Unmanaged<ManagerBox>.fromOpaque(ctx).takeUnretainedValue()
            let owner = mbox.lock.withLock { mbox.owner }
            if let owner, !owner.isConfiguringManager {
                owner.handleDeviceRemovedLocked(device)
            }
        }
        IOHIDManagerRegisterDeviceMatchingCallback(mgr, matchCB, rawBox)
        IOHIDManagerRegisterDeviceRemovalCallback(mgr, removeCB, rawBox)

        let cancelBox = ManagerCancelBox(raw: rawBox)
        IOHIDManagerSetDispatchQueue(mgr, queue)
        IOHIDManagerSetCancelHandler(mgr) {
            Unmanaged<ManagerBox>.fromOpaque(cancelBox.raw).release()
        }
        IOHIDManagerActivate(mgr)
    }

    private func handleDeviceRemovedLocked(_ device: IOHIDDevice) {
        guard isStarted else { return }
        if let active = activeDevice, CFEqual(active, device) {
            closeActiveDeviceLocked()
            updateStatusLocked(BridgeHardwareStatus(connected: false))
        }
        scanAndQueryLocked()
    }

    private func closeActiveDeviceLocked() {
        if let dev = activeDevice {
            IOHIDDeviceClose(dev, IOOptionBits(kIOHIDOptionsTypeNone))
            activeDevice = nil
        }
        useFeatureFallback = false
        activeDeviceIsLegacy = false
    }

    private func scanAndQueryLocked() {
        lastScanAttemptUptime = ProcessInfo.processInfo.systemUptime
        ensureManagerLocked()
        guard let mgr = manager else {
            updateStatusLocked(BridgeHardwareStatus(connected: false))
            return
        }
        let devSet = (IOHIDManagerCopyDevices(mgr) as? Set<IOHIDDevice>) ?? []
        if let dev = activeDevice {
            let stillAttached = devSet.contains { CFEqual($0, dev) }
            if stillAttached, let queried = queryStatusLocked(on: dev) {
                activeDeviceIsLegacy = false
                updateStatusLocked(queried)
                return
            }
            if stillAttached && activeDeviceIsLegacy {
                // Keep legacy handle open instead of closing/reopening every 2 seconds.
                return
            }
            closeActiveDeviceLocked()
        }

        for candidate in devSet {
            guard isMacLinkBridgeInterface1(candidate) else { continue }
            let kr = IOHIDDeviceOpen(candidate, IOOptionBits(kIOHIDOptionsTypeNone))
            guard kr == kIOReturnSuccess else {
                updateStatusLocked(BridgeHardwareStatus(
                    connected: false,
                    lastError: "发现 ESP32-S3 但打开接口失败 (0x\(String(UInt32(bitPattern: kr), radix: 16)))"
                ))
                continue
            }
            activeDevice = candidate
            useFeatureFallback = false
            if let queried = queryStatusLocked(on: candidate) {
                activeDeviceIsLegacy = false
                updateStatusLocked(queried)
            } else {
                activeDeviceIsLegacy = true
                let serial = stringProperty(candidate, key: kIOHIDSerialNumberKey) ?? "MACLINK"
                updateStatusLocked(BridgeHardwareStatus(
                    connected: true,
                    serial: serial,
                    mtDriverReady: false,
                    keyboardReady: false,
                    firmwareVersion: "legacy",
                    lastError: "检测到旧版测试固件，请运行 scripts/flash_bridge.sh 刷入 MacLink 桥接固件"
                ))
            }
            return
        }

        updateStatusLocked(BridgeHardwareStatus(connected: false))
    }

    private func isMacLinkBridgeInterface1(_ device: IOHIDDevice) -> Bool {
        guard let serial = stringProperty(device, key: kIOHIDSerialNumberKey),
              (serial.hasPrefix("MACLINK") || serial.hasPrefix("ESP32S3")) else {
            return false
        }
        let page = intProperty(device, key: kIOHIDPrimaryUsagePageKey)
        let usage = intProperty(device, key: kIOHIDPrimaryUsageKey)
        return page == Self.interfaceUsagePage && usage == Self.interfaceUsage
    }

    private func queryStatusLocked(on device: IOHIDDevice) -> BridgeHardwareStatus? {
        var buf = [UInt8](repeating: 0, count: 17)
        var length: CFIndex = buf.count
        let kr = buf.withUnsafeMutableBufferPointer { ptr in
            IOHIDDeviceGetReport(device, kIOHIDReportTypeFeature, Self.reportIDStatus, ptr.baseAddress!, &length)
        }
        guard kr == kIOReturnSuccess, length >= 16 else { return nil }
        let start = (length >= 17 && buf[0] == UInt8(Self.reportIDStatus)) ? 1 : 0
        guard start + 16 <= length, buf[start] == 0x4D, buf[start + 1] == 0x4C, buf[start + 2] == 1 else { // "ML" v1
            return nil
        }
        let fwMajor = buf[start + 3]
        let fwMinor = buf[start + 4]
        let flags = buf[start + 5]
        let mounted = (flags & 0x01) != 0
        let mtReady = (flags & 0x02) != 0
        let kbdReady = (flags & 0x04) != 0
        let serial = stringProperty(device, key: kIOHIDSerialNumberKey) ?? "MACLINK_S3_V2"
        return BridgeHardwareStatus(
            connected: mounted,
            serial: serial,
            mtDriverReady: mtReady,
            keyboardReady: kbdReady,
            firmwareVersion: "v\(fwMajor).\(fwMinor)",
            lastError: mtReady ? nil : "等待 macOS 触控驱动握手就绪…"
        )
    }

    private func updateStatusLocked(_ next: BridgeHardwareStatus) {
        let cb: (@Sendable (BridgeHardwareStatus) -> Void)? = statusLock.withLock {
            guard _status != next else { return nil }
            _status = next
            return _onStatusChanged
        }
        cb?(next)
    }

    private func stringProperty(_ device: IOHIDDevice, key: String) -> String? {
        IOHIDDeviceGetProperty(device, key as CFString) as? String
    }

    private func intProperty(_ device: IOHIDDevice, key: String) -> Int? {
        (IOHIDDeviceGetProperty(device, key as CFString) as? NSNumber)?.intValue
    }
}

/// Polls pointer position ONLY while an incoming remote control session is active on the receiver Mac
/// (zero Accessibility permission required) and fires when the cursor hits the configured return edge.
public final class ReceiverEdgeReturnMonitor: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.maclinkall.edgereturn", qos: .userInteractive)
    private let queueKey = DispatchSpecificKey<UInt8>()
    private var timer: DispatchSourceTimer?
    private var returnEdge: ScreenEdge = .left
    private var armedUptime: TimeInterval = .infinity
    private var triggered = false
    private var onReturn: (@Sendable (ScreenEdge, UInt16) -> Void)?

    public init() {
        queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        stop()
    }

    private func runSyncOnQueue(_ block: () -> Void) {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            block()
        } else {
            queue.sync(execute: block)
        }
    }

    public func start(returnEdge: ScreenEdge, onReturn: @escaping @Sendable (ScreenEdge, UInt16) -> Void) {
        runSyncOnQueue {
            timer?.cancel()
            self.returnEdge = returnEdge
            self.onReturn = onReturn
            self.armedUptime = ProcessInfo.processInfo.systemUptime + 0.35
            self.triggered = false

            let t = DispatchSource.makeTimerSource(queue: queue)
            t.schedule(deadline: .now() + 0.05, repeating: .milliseconds(16))
            t.setEventHandler { [weak self] in
                self?.pollTickLocked()
            }
            self.timer = t
            t.resume()
        }
    }

    public func stop() {
        runSyncOnQueue {
            timer?.cancel()
            timer = nil
            onReturn = nil
            triggered = false
        }
    }

    private func pollTickLocked() {
        guard !triggered, ProcessInfo.processInfo.systemUptime >= armedUptime, let loc = CGEvent(source: nil)?.location else { return }
        let bounds = Self.displayBounds(containing: loc)
        guard !bounds.isEmpty else { return }

        let hit: Bool
        let normFloat: CGFloat
        switch returnEdge {
        case .left:
            hit = loc.x <= bounds.minX + 1.5
            normFloat = (loc.y - bounds.minY) / max(bounds.height, 1)
        case .right:
            hit = loc.x >= bounds.maxX - 2.0
            normFloat = (loc.y - bounds.minY) / max(bounds.height, 1)
        case .top:
            hit = loc.y <= bounds.minY + 1.5
            normFloat = (loc.x - bounds.minX) / max(bounds.width, 1)
        case .bottom:
            hit = loc.y >= bounds.maxY - 2.0
            normFloat = (loc.x - bounds.minX) / max(bounds.width, 1)
        }
        guard hit else { return }
        triggered = true
        let clamped = min(max(normFloat, 0), 1)
        let normFixed = UInt16((clamped * 10_000.0).rounded())
        let cb = onReturn
        timer?.cancel()
        timer = nil
        onReturn = nil
        cb?(returnEdge, normFixed)
    }

    private static func displayBounds(containing point: CGPoint) -> CGRect {
        var displayCount: UInt32 = 0
        var displayID: CGDirectDisplayID = CGMainDisplayID()
        if CGGetDisplaysWithPoint(point, 1, &displayID, &displayCount) == .success, displayCount > 0 {
            return CGDisplayBounds(displayID)
        }
        return CGDisplayBounds(CGMainDisplayID())
    }
}
