// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import MacLinkNetwork
import SwiftUI

private final class StatusItemDropOverlayView: NSView {
    var canAcceptDrop: (() -> Bool)?
    var onFilesDropped: (([URL]) -> Void)?
    var onClicked: (() -> Void)?
    var onDragStateChanged: ((Bool) -> Void)?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        registerForDraggedTypes([.fileURL])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func mouseDown(with event: NSEvent) {
        onClicked?()
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        // S2 fix: reject Finder drop visually when offline instead of falsely accepting
        guard canAcceptDrop?() == true, hasFileURLs(sender) else {
            return []
        }
        onDragStateChanged?(true)
        return .copy
    }

    override func draggingExited(_ sender: NSDraggingInfo?) {
        onDragStateChanged?(false)
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        onDragStateChanged?(false)
        guard canAcceptDrop?() == true else { return false }
        let urls = extractURLs(sender)
        guard !urls.isEmpty else { return false }
        onFilesDropped?(urls)
        return true
    }

    private func hasFileURLs(_ info: NSDraggingInfo) -> Bool {
        !extractURLs(info).isEmpty
    }

    private func extractURLs(_ info: NSDraggingInfo) -> [URL] {
        let pb = info.draggingPasteboard
        guard let items = pb.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] else {
            return []
        }
        return items.map { ($0 as NSURL).filePathURL ?? $0 }
    }
}

@MainActor
final class StatusBarController {
    private let statusItem: NSStatusItem
    private let popover: NSPopover
    private let controller: AppController
    private var eventMonitor: Any?
    private var isDragHovering = false
    private var lastState: ConnectionState = .idle
    private var hasPersistentAlert = false

    init(controller: AppController) {
        self.controller = controller
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.popover = NSPopover()

        popover.contentSize = NSSize(width: 382, height: 550)
        popover.behavior = .transient
        popover.animates = true
        popover.contentViewController = NSHostingController(rootView: MenuPopoverView(controller: controller))

        setupStatusButton()
        controller.onIconStateChanged = { [weak self] state in
            self?.lastState = state
            self?.renderStatusIcon()
        }
        controller.onAlertStateChanged = { [weak self] hasAlert in
            self?.hasPersistentAlert = hasAlert
            self?.renderStatusIcon()
        }
        hasPersistentAlert = (controller.persistentAlertMessage != nil)
        renderStatusIcon()
    }

    private func setupStatusButton() {
        guard let button = statusItem.button else { return }
        button.toolTip = "MacLinkAll — 点击打开面板，已连接时可直接拖入文件直传对端"

        let overlay = StatusItemDropOverlayView(frame: button.bounds)
        overlay.autoresizingMask = [.width, .height]
        overlay.canAcceptDrop = { [weak self] in
            self?.controller.isConnected == true
        }
        overlay.onClicked = { [weak self] in
            self?.togglePopover()
        }
        overlay.onFilesDropped = { [weak self] urls in
            self?.controller.sendDirectFileDrop(urls: urls)
        }
        overlay.onDragStateChanged = { [weak self] hovering in
            self?.isDragHovering = hovering
            self?.renderStatusIcon()
        }
        button.addSubview(overlay)
    }

    private func togglePopover() {
        guard let button = statusItem.button else { return }
        if popover.isShown {
            popover.performClose(nil)
            stopOutsideMonitor()
        } else {
            controller.refreshSystemStateAsync()
            NSApp.activate(ignoringOtherApps: true)
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            startOutsideMonitor()
        }
    }

    private func startOutsideMonitor() {
        stopOutsideMonitor()
        eventMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.popover.isShown else { return }
                self.popover.performClose(nil)
                self.stopOutsideMonitor()
            }
        }
    }

    private func stopOutsideMonitor() {
        if let mon = eventMonitor {
            NSEvent.removeMonitor(mon)
            eventMonitor = nil
        }
    }

    private func renderStatusIcon() {
        guard let button = statusItem.button else { return }
        let symbolName = isDragHovering ? "arrow.up.doc.fill" : "link.circle.fill"
        let dotColor: NSColor
        if hasPersistentAlert {
            dotColor = .systemRed
            button.toolTip = "MacLinkAll — 存在未读异常告警，请点击面板查看"
        } else {
            button.toolTip = "MacLinkAll — 点击打开面板，已连接时可直接拖入文件直传对端"
            switch lastState {
            case .connected(_, _, _, let tier, _):
                dotColor = (tier == .thunderbolt || tier == .wiredEthernet) ? .systemGreen : .systemBlue
            case .connecting:
                dotColor = .systemOrange
            case .authFailed, .error:
                dotColor = .systemRed
            case .idle, .listening:
                dotColor = .secondaryLabelColor
            }
        }

        let size = NSSize(width: 22, height: 18)
        let composed = NSImage(size: size, flipped: false) { _ in
            if let base = NSImage(systemSymbolName: symbolName, accessibilityDescription: "MacLinkAll") {
                let config = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
                let styled = base.withSymbolConfiguration(config) ?? base
                let tint: NSColor = self.isDragHovering ? .controlAccentColor : .labelColor
                let tinted = Self.tintedImage(styled, color: tint)
                tinted.draw(in: NSRect(x: 0, y: 1, width: 16, height: 16))
            }
            dotColor.setFill()
            NSBezierPath(ovalIn: NSRect(x: 15.5, y: 2.0, width: 5.5, height: 5.5)).fill()
            return true
        }
        composed.isTemplate = false
        button.image = composed
    }

    private static func tintedImage(_ image: NSImage, color: NSColor) -> NSImage {
        NSImage(size: image.size, flipped: false) { rect in
            image.draw(in: rect)
            color.set()
            rect.fill(using: .sourceAtop)
            return true
        }
    }
}
