// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import CoreBluetooth
import Foundation

public enum BLEKeepaliveStatus: Equatable, Sendable {
    case disabled
    case starting
    case active(pulseCount: Int)
    case bluetoothOff
    case unauthorized
    case unsupported
    case error(String)

    public var shortChineseLabel: String {
        switch self {
        case .disabled: return "已关闭"
        case .starting: return "启动中"
        case .active(let count): return "保活中 (\(count))"
        case .bluetoothOff: return "蓝牙未开"
        case .unauthorized: return "缺蓝牙权限"
        case .unsupported: return "不支持 BLE"
        case .error: return "异常"
        }
    }

    public var isHealthy: Bool {
        if case .active = self { return true }
        return false
    }
}

/// Periodic lightweight BLE peripheral advertisement pulse (default every 8s for 0.6s)
/// to prevent macOS Universal Control's 45s `BLE NearbyInfo lost` idle disconnect.
public final class BLEKeepaliveService: NSObject, @unchecked Sendable {
    private static let serviceUUIDString = "7F4E1B20-9C3A-4E6D-9B12-4A8D3C5E1001"

    private let queue = DispatchQueue(label: "com.maclinkall.ble", qos: .utility)
    private var peripheralManager: CBPeripheralManager?
    private var timer: DispatchSourceTimer?
    private var isEnabled: Bool = false
    private var intervalSeconds: TimeInterval = 8.0
    private var pulseDurationSeconds: TimeInterval = 0.6
    private var pulseCount: Int = 0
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

    private func startLocked() {
        isEnabled = true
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
            onStatusChange?(.starting)
        @unknown default:
            onStatusChange?(.error("Unknown BLE state"))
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
        guard isEnabled, let pm = peripheralManager, pm.state == .poweredOn else { return }
        if pm.isAdvertising {
            pm.stopAdvertising()
        }
        pm.startAdvertising([
            CBAdvertisementDataServiceUUIDsKey: [CBUUID(string: Self.serviceUUIDString)],
            CBAdvertisementDataLocalNameKey: "MacLinkAll",
        ])
        pulseCount += 1
        onStatusChange?(.active(pulseCount: pulseCount))

        queue.asyncAfter(deadline: .now() + pulseDurationSeconds) { [weak self] in
            guard let self, let pm = self.peripheralManager, pm.isAdvertising else { return }
            pm.stopAdvertising()
        }
    }
}

extension BLEKeepaliveService: CBPeripheralManagerDelegate {
    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        evaluateStateLocked(peripheral.state)
    }

    public func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        if let error {
            onStatusChange?(.error(error.localizedDescription))
        }
    }
}
