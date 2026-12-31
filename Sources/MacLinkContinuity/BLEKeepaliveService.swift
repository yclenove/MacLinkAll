// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreBluetooth
import Foundation

public enum BLEKeepaliveStatus: Equatable, Sendable {
    case disabled
    case sleeping
    case starting
    case active(pulseCount: Int, lastPulseAt: Date?)
    case bluetoothOff
    case unauthorized
    case unsupported
    case error(String, consecutiveErrors: Int)

    public var shortChineseLabel: String {
        switch self {
        case .disabled: return "已关闭"
        case .sleeping: return "休眠挂起"
        case .starting: return "启动中"
        case .active(let count, _): return "保活中 (\(count))"
        case .bluetoothOff: return "蓝牙未开"
        case .unauthorized: return "缺蓝牙权限"
        case .unsupported: return "不支持 BLE"
        case .error(_, let n): return "异常(\(n))"
        }
    }

    public var isHealthy: Bool {
        if case .active = self { return true }
        return false
    }
}

/// Periodic lightweight BLE peripheral advertisement pulse (default every 8s for 0.6s)
/// with generation-isolated stop timers, real `didStartAdvertising` confirmation counting,
/// and full sleep/wake recovery.
public final class BLEKeepaliveService: NSObject, @unchecked Sendable {
    private static let serviceUUIDString = "7F4E1B20-9C3A-4E6D-9B12-4A8D3C5E1001"

    private let queue = DispatchQueue(label: "com.maclinkall.ble", qos: .utility)
    private var peripheralManager: CBPeripheralManager?
    private var timer: DispatchSourceTimer?
    private var isEnabled: Bool = false
    private var isSleeping: Bool = false
    private var intervalSeconds: TimeInterval = 8.0
    private var pulseDurationSeconds: TimeInterval = 0.6
    private var pulseCount: Int = 0
    private var consecutiveErrors: Int = 0
    private var lastPulseAt: Date?
    private var pulseGeneration: UInt64 = 0
    private var onStatusChange: (@Sendable (BLEKeepaliveStatus) -> Void)?

    public override init() {
        super.init()
    }

    public func configure(
        enabled: Bool,
        intervalSeconds: TimeInterval = 8.0,
        onStatusChange: @escaping @Sendable (BLEKeepaliveStatus) -> Void
    ) {
        queue.async { [weak self] in
            guard let self else { return }
            self.onStatusChange = onStatusChange
            self.intervalSeconds = max(3.0, min(30.0, intervalSeconds))
            if enabled {
                self.startLocked()
            } else {
                self.stopLocked()
            }
        }
    }

    public func stop() {
        queue.async { [weak self] in
            self?.stopLocked()
        }
    }

    public func handleSystemWillSleep() {
        queue.async { [weak self] in
            guard let self, self.isEnabled else { return }
            self.isSleeping = true
            self.pulseGeneration &+= 1
            self.timer?.cancel()
            self.timer = nil
            if let pm = self.peripheralManager, pm.isAdvertising {
                pm.stopAdvertising()
            }
            self.onStatusChange?(.sleeping)
        }
    }

    public func handleSystemDidWake() {
        queue.async { [weak self] in
            guard let self else { return }
            self.isSleeping = false
            guard self.isEnabled else { return }
            self.pulseGeneration &+= 1
            self.consecutiveErrors = 0
            // Re-evaluate peripheralManager state after Bluetooth stack wakes up
            let wakeGen = self.pulseGeneration
            self.queue.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                guard let self, self.isEnabled, !self.isSleeping, self.pulseGeneration == wakeGen else { return }
                if let pm = self.peripheralManager {
                    self.evaluateStateLocked(pm.state)
                } else {
                    self.startLocked()
                }
            }
        }
    }

    private func startLocked() {
        isEnabled = true
        guard !isSleeping else {
            onStatusChange?(.sleeping)
            return
        }
        onStatusChange?(.starting)

        if peripheralManager == nil {
            peripheralManager = CBPeripheralManager(
                delegate: self,
                queue: queue,
                options: [CBPeripheralManagerOptionShowPowerAlertKey: false]
            )
        } else if let pm = peripheralManager {
            evaluateStateLocked(pm.state)
        }
    }

    private func stopLocked() {
        isEnabled = false
        pulseGeneration &+= 1
        timer?.cancel()
        timer = nil
        if let pm = peripheralManager, pm.isAdvertising {
            pm.stopAdvertising()
        }
        onStatusChange?(.disabled)
    }

    private func evaluateStateLocked(_ state: CBManagerState) {
        guard isEnabled else {
            onStatusChange?(.disabled)
            return
        }
        guard !isSleeping else {
            onStatusChange?(.sleeping)
            return
        }
        switch state {
        case .poweredOn:
            startPulseTimerLocked()
            triggerSinglePulseLocked()
        case .poweredOff:
            timer?.cancel()
            timer = nil
            onStatusChange?(.bluetoothOff)
        case .unauthorized:
            timer?.cancel()
            timer = nil
            onStatusChange?(.unauthorized)
        case .unsupported:
            timer?.cancel()
            timer = nil
            onStatusChange?(.unsupported)
        case .resetting, .unknown:
            timer?.cancel()
            timer = nil
            onStatusChange?(.starting)
        @unknown default:
            consecutiveErrors += 1
            onStatusChange?(.error("Unknown BLE state", consecutiveErrors: consecutiveErrors))
        }
    }

    private func startPulseTimerLocked() {
        timer?.cancel()
        let src = DispatchSource.makeTimerSource(queue: queue)
        src.schedule(deadline: .now() + intervalSeconds, repeating: intervalSeconds)
        src.setEventHandler { [weak self] in
            self?.triggerSinglePulseLocked()
        }
        src.resume()
        self.timer = src
    }

    private func triggerSinglePulseLocked() {
        guard isEnabled, !isSleeping, let pm = peripheralManager, pm.state == .poweredOn else { return }
        pulseGeneration &+= 1
        if pm.isAdvertising {
            pm.stopAdvertising()
        }
        pm.startAdvertising([
            CBAdvertisementDataServiceUUIDsKey: [CBUUID(string: Self.serviceUUIDString)],
            CBAdvertisementDataLocalNameKey: "MacLinkAll",
        ])
        // Do NOT increment pulseCount or schedule stop here — wait for confirmed didStartAdvertising callback!
    }
}

extension BLEKeepaliveService: CBPeripheralManagerDelegate {
    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        evaluateStateLocked(peripheral.state)
    }

    public func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        guard isEnabled, !isSleeping else {
            if peripheral.isAdvertising { peripheral.stopAdvertising() }
            return
        }
        if let error {
            consecutiveErrors += 1
            onStatusChange?(.error(error.localizedDescription, consecutiveErrors: consecutiveErrors))
            return
        }
        consecutiveErrors = 0
        pulseCount += 1
        lastPulseAt = Date()
        onStatusChange?(.active(pulseCount: pulseCount, lastPulseAt: lastPulseAt))

        let thisGen = pulseGeneration
        queue.asyncAfter(deadline: .now() + pulseDurationSeconds) { [weak self] in
            guard let self, self.pulseGeneration == thisGen else { return }
            if let pm = self.peripheralManager, pm.isAdvertising {
                pm.stopAdvertising()
            }
        }
    }
}
