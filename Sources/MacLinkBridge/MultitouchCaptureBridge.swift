// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Darwin
import Foundation
import IOKit
import MacLinkProtocol

private struct MTPoint {
    var x: Float
    var y: Float
}

private struct MTReadout {
    var pos: MTPoint
    var vel: MTPoint
}

private struct MTContact {
    var frame: Int32
    var timestamp: Double
    var identifier: Int32
    var state: UInt32
    var fingerId: Int32
    var handId: Int32
    var normalized: MTReadout
    var size: Float
    var zero1: Int32
    var angle: Float
    var majorAxis: Float
    var minorAxis: Float
    var mm: MTReadout
    var zero2a: Int32
    var zero2b: Int32
    var density: Float
}

private typealias MTDeviceCreateListFn = @convention(c) () -> Unmanaged<CFArray>?
private typealias MTRegisterCallbackFn = @convention(c) (UnsafeMutableRawPointer?, UnsafeRawPointer?) -> Void
private typealias MTUnregisterCallbackFn = @convention(c) (UnsafeMutableRawPointer?, UnsafeRawPointer?) -> Void
private typealias MTDeviceStartFn = @convention(c) (UnsafeMutableRawPointer?, Int32) -> Int32
private typealias MTDeviceStopFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
private typealias MTDeviceGetIDFn = @convention(c) (UnsafeMutableRawPointer?, UnsafeMutablePointer<UInt64>?) -> Int32

private typealias MTContactFrameC = @convention(c) (
    UnsafeMutableRawPointer?,
    UnsafeRawPointer?,
    Int32,
    Double,
    Int32
) -> Int32

private final class MTCallbackRelay: @unchecked Sendable {
    static let shared = MTCallbackRelay()

    private let lock = NSLock()
    private var activeOwnerID: UUID?
    private var handler: (@Sendable ([BridgeTouchPoint]) -> Void)?
    private var trackingByDevice: [UInt: Bool] = [:]

    func setHandler(ownerID: UUID, handler: (@Sendable ([BridgeTouchPoint]) -> Void)?) {
        lock.withLock {
            self.activeOwnerID = ownerID
            self.handler = handler
            self.trackingByDevice.removeAll()
        }
    }

    func clearHandler(ownerID: UUID) {
        lock.withLock {
            guard self.activeOwnerID == ownerID else { return }
            self.activeOwnerID = nil
            self.handler = nil
            self.trackingByDevice.removeAll()
        }
    }

    func handleContacts(deviceKey: UInt, pointer: UnsafeRawPointer?, count: Int32) {
        let n = Int(count)
        var points: [BridgeTouchPoint] = []
        if n > 0, let ptr = pointer {
            let buf = ptr.assumingMemoryBound(to: MTContact.self)
            points.reserveCapacity(min(n, ControlBridgeCodec.maxFingers))
            for i in 0..<n {
                let c = buf[i]
                // MT states: 3=start, 4=active/touching, 5/6/7=break/linger/stop (skip hovering/invalid 0..2)
                guard c.state >= 3 && c.state <= 7 else { continue }
                guard c.normalized.pos.x.isFinite, c.normalized.pos.y.isFinite else { continue }
                let normX = min(max(Double(c.normalized.pos.x), 0.0), 1.0)
                let normY = min(max(Double(c.normalized.pos.y), 0.0), 1.0)
                let xVal = Int16((Double(BridgeTouchPoint.minX) + normX * Double(BridgeTouchPoint.maxX - BridgeTouchPoint.minX)).rounded())
                let yVal = Int16((Double(BridgeTouchPoint.minY) + normY * Double(BridgeTouchPoint.maxY - BridgeTouchPoint.minY)).rounded())
                let mappedState: UInt8
                switch c.state {
                case 3: mappedState = 3
                case 4: mappedState = 4
                default: mappedState = 7 // 5 (breakTouch), 6 (linger), 7 (stop)
                }
                let rawMajor = c.majorAxis.isFinite ? Int((c.majorAxis * 8.0).rounded()) : 0x66
                let rawMinor = c.minorAxis.isFinite ? Int((c.minorAxis * 8.0).rounded()) : 0x58
                let rawPress = c.size.isFinite ? Int((c.size * 24.0).rounded()) : 0x25
                let major = UInt8(min(max(rawMajor, 0x20), 0xFF))
                let minor = UInt8(min(max(rawMinor, 0x20), 0xFF))
                let pressure = UInt8(min(max(rawPress, 0x15), 0x80))
                let fid = UInt8(truncatingIfNeeded: c.identifier)
                points.append(BridgeTouchPoint(
                    id: fid,
                    state: mappedState,
                    fingerType: UInt8(min(2 + points.count, 5)),
                    x: xVal,
                    y: yVal,
                    major: major,
                    minor: minor,
                    pressure: pressure
                ))
                if points.count >= ControlBridgeCodec.maxFingers {
                    break
                }
            }
        }

        let toSend: (@Sendable ([BridgeTouchPoint]) -> Void, [BridgeTouchPoint])? = lock.withLock {
            guard let cb = handler else { return nil }
            var tracking = trackingByDevice[deviceKey, default: false]
            let next = MultitouchCaptureBridge.processTouchContactSnapshot(points, isTracking: &tracking)
            trackingByDevice[deviceKey] = tracking
            guard let next else { return nil }
            return (cb, next)
        }
        toSend?.0(toSend!.1)
    }
}

private let mtGlobalCallback: MTContactFrameC = { device, contactsPtr, numFingers, _, _ in
    MTCallbackRelay.shared.handleContacts(deviceKey: UInt(bitPattern: device), pointer: contactsPtr, count: numFingers)
    return 0
}

/// Optional runtime loader for `MultitouchSupport.framework` on the Controller Mac.
/// Captures 2–5 finger raw contacts while remote control is active; gracefully no-ops when absent.
public final class MultitouchCaptureBridge: @unchecked Sendable {
    private let lock = NSLock()
    private let instanceID = UUID()
    private let dlHandle: UnsafeMutableRawPointer?
    private let fnCreateList: MTDeviceCreateListFn?
    private let fnRegister: MTRegisterCallbackFn?
    private let fnUnregister: MTUnregisterCallbackFn?
    private let fnStart: MTDeviceStartFn?
    private let fnStop: MTDeviceStopFn?
    private let fnGetID: MTDeviceGetIDFn?
    private var activeDevices: [UInt] = []
    private var retainedDeviceList: CFArray?
    private var running = false

    public init() {
        let path = "/System/Library/PrivateFrameworks/MultitouchSupport.framework/MultitouchSupport"
        let handle = dlopen(path, RTLD_LAZY)
        self.dlHandle = handle
        if let handle {
            self.fnCreateList = dlsym(handle, "MTDeviceCreateList").map { unsafeBitCast($0, to: MTDeviceCreateListFn.self) }
            self.fnRegister = dlsym(handle, "MTRegisterContactFrameCallback").map { unsafeBitCast($0, to: MTRegisterCallbackFn.self) }
            self.fnUnregister = dlsym(handle, "MTUnregisterContactFrameCallback").map { unsafeBitCast($0, to: MTUnregisterCallbackFn.self) }
            self.fnStart = dlsym(handle, "MTDeviceStart").map { unsafeBitCast($0, to: MTDeviceStartFn.self) }
            self.fnStop = dlsym(handle, "MTDeviceStop").map { unsafeBitCast($0, to: MTDeviceStopFn.self) }
            self.fnGetID = dlsym(handle, "MTDeviceGetDeviceID").map { unsafeBitCast($0, to: MTDeviceGetIDFn.self) }
        } else {
            self.fnCreateList = nil
            self.fnRegister = nil
            self.fnUnregister = nil
            self.fnStart = nil
            self.fnStop = nil
            self.fnGetID = nil
        }
    }

    deinit {
        stop()
        if let dlHandle {
            dlclose(dlHandle)
        }
    }

    public static func processTouchContactSnapshot(_ points: [BridgeTouchPoint], isTracking: inout Bool) -> [BridgeTouchPoint]? {
        let activeCount = points.filter { $0.state != 7 }.count
        if !isTracking {
            guard activeCount >= 2 else { return nil }
            isTracking = true
            return points
        }
        if activeCount >= 2 {
            return points
        }
        isTracking = false
        return []
    }

    public var isAvailable: Bool {
        guard let fnCreateList, fnRegister != nil, fnStart != nil,
              let listRef = fnCreateList()?.takeRetainedValue() else {
            return false
        }
        let excludedIDs = Self.virtualBridgeMultitouchIDs()
        let count = CFArrayGetCount(listRef)
        for idx in 0..<count {
            guard let ptr = CFArrayGetValueAtIndex(listRef, idx) else { continue }
            if let fnGetID {
                var devID: UInt64 = 0
                if fnGetID(UnsafeMutableRawPointer(mutating: ptr), &devID) == 0,
                   excludedIDs.contains(devID) {
                    continue
                }
            }
            return true
        }
        return false
    }

    @discardableResult
    public func start(onFrame: @escaping @Sendable ([BridgeTouchPoint]) -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !running else { return true }
        guard let fnCreateList, let fnRegister, let fnStart,
              let listRef = fnCreateList()?.takeRetainedValue() else {
            return false
        }
        let excludedIDs = Self.virtualBridgeMultitouchIDs()
        let cbPtr = unsafeBitCast(mtGlobalCallback, to: UnsafeRawPointer.self)
        MTCallbackRelay.shared.setHandler(ownerID: instanceID, handler: onFrame)

        var attached: [UInt] = []
        let count = CFArrayGetCount(listRef)
        for idx in 0..<count {
            guard let raw = CFArrayGetValueAtIndex(listRef, idx) else { continue }
            let dev = UnsafeMutableRawPointer(mutating: raw)
            if let fnGetID {
                var devID: UInt64 = 0
                if fnGetID(dev, &devID) == 0, excludedIDs.contains(devID) {
                    continue
                }
            }
            fnRegister(dev, cbPtr)
            _ = fnStart(dev, 0)
            attached.append(UInt(bitPattern: dev))
        }
        guard !attached.isEmpty else {
            MTCallbackRelay.shared.clearHandler(ownerID: instanceID)
            return false
        }
        activeDevices = attached
        retainedDeviceList = listRef
        running = true
        return true
    }

    public func stop() {
        lock.lock()
        let wasRunning = running
        let devs = activeDevices
        let heldList = retainedDeviceList
        activeDevices.removeAll()
        retainedDeviceList = nil
        running = false
        guard wasRunning else {
            lock.unlock()
            _ = heldList
            return
        }
        MTCallbackRelay.shared.clearHandler(ownerID: instanceID)
        let cbPtr = unsafeBitCast(mtGlobalCallback, to: UnsafeRawPointer.self)
        for addr in devs {
            guard let dev = UnsafeMutableRawPointer(bitPattern: addr) else { continue }
            fnUnregister?(dev, cbPtr)
            _ = fnStop?(dev)
        }
        lock.unlock()
        withExtendedLifetime(heldList) {}
    }

    /// Prevents feedback loops if an ESP32-S3 virtual trackpad is plugged into the same host.
    private static func virtualBridgeMultitouchIDs() -> Set<UInt64> {
        var result: Set<UInt64> = []
        var iterator: io_iterator_t = 0
        guard let matching = IOServiceMatching("AppleMultitouchDevice"),
              IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator) == KERN_SUCCESS else {
            return result
        }
        defer { IOObjectRelease(iterator) }
        while case let service = IOIteratorNext(iterator), service != 0 {
            defer { IOObjectRelease(service) }
            guard let mtID = (IORegistryEntryCreateCFProperty(service, "Multitouch ID" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? NSNumber)?.uint64Value else {
                continue
            }
            if let serial = IORegistryEntrySearchCFProperty(
                service,
                kIOServicePlane,
                "USB Serial Number" as CFString,
                kCFAllocatorDefault,
                IOOptionBits(kIORegistryIterateRecursively | kIORegistryIterateParents)
            ) as? String, (serial.hasPrefix("MACLINK") || serial.hasPrefix("ESP32S3")) {
                result.insert(mtID)
            }
        }
        return result
    }
}
