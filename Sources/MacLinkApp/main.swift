// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import Foundation

@MainActor
final class MacLinkAppDelegate: NSObject, NSApplicationDelegate {
    private var appController: AppController?
    private var statusBarController: StatusBarController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let controller = AppController()
        let statusBar = StatusBarController(controller: controller)
        self.appController = controller
        self.statusBarController = statusBar
        controller.startServices()
    }

    func applicationWillTerminate(_ notification: Notification) {
        appController?.stopServices()
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = MacLinkAppDelegate()
app.delegate = delegate
app.run()
