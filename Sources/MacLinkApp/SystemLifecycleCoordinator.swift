// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import Foundation

/// Coordinates macOS sleep, wake, and user-session transitions across networking, BLE keepalive, and clipboard polling.
@MainActor
final class SystemLifecycleCoordinator {
    private var observers: [NSObjectProtocol] = []
    private let onWillSleep: () -> Void
    private let onDidWake: () -> Void

    init(onWillSleep: @escaping () -> Void, onDidWake: @escaping () -> Void) {
        self.onWillSleep = onWillSleep
        self.onDidWake = onDidWake
        registerObservers()
    }

    private func registerObservers() {
        let nc = NSWorkspace.shared.notificationCenter
        let sleepObs = nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.onWillSleep()
            }
        }
        let wakeObs = nc.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.onDidWake()
            }
        }
        let sessionObs = nc.addObserver(forName: NSWorkspace.sessionDidBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.onDidWake()
            }
        }
        observers = [sleepObs, wakeObs, sessionObs]
    }

    func stop() {
        let nc = NSWorkspace.shared.notificationCenter
        for obs in observers {
            nc.removeObserver(obs)
        }
        observers.removeAll()
    }
}
