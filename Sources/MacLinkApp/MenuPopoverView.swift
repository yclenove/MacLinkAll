// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import MacLinkClipboard
import MacLinkContinuity
import MacLinkNetwork
import MacLinkProtocol
import SwiftUI

struct MenuPopoverView: View {
    @ObservedObject var controller: AppController

    var body: some View {
        VStack(spacing: 0) {
            headerSection
            Divider()

            Picker("", selection: $controller.selectedTab) {
                Text("概览与剪贴板").tag(0)
                Text("链路与设置").tag(1)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 14)
            .padding(.vertical, 8)

            if let toast = controller.toastMessage {
                HStack(spacing: 6) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(.blue)
                    Text(toast)
                        .font(.caption)
                        .lineLimit(2)
                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(Color.blue.opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .padding(.horizontal, 14)
                .padding(.bottom, 6)
            }

            if controller.selectedTab == 0 {
                overviewTab
            } else {
                settingsTab
            }

            Divider()
            footerSection
        }
        .frame(width: 372, height: 520)
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(spacing: 10) {
            ZStack {
                Circle()
                    .fill(statusColor.opacity(0.16))
                    .frame(width: 32, height: 32)
                Image(systemName: "link")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(statusColor)
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("MacLinkAll")
                        .font(.headline)
                    Text("v0.1")
                        .font(.caption2)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.14))
                        .clipShape(Capsule())
                }
                Text(statusSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            Button(action: { controller.toggleSyncEnabled() }) {
                Image(systemName: controller.settings.clipboard.syncEnabled ? "pause.circle" : "play.circle.fill")
                    .font(.system(size: 16))
            }
            .buttonStyle(.plain)
            .help(controller.settings.clipboard.syncEnabled ? "暂停剪贴板同步" : "恢复剪贴板同步")

            Button(action: { controller.reconnectNow() }) {
                Image(systemName: "arrow.clockwise.circle")
                    .font(.system(size: 16))
            }
            .buttonStyle(.plain)
            .help("立即重连对端")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    // MARK: - Overview Tab

    private var overviewTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                // Continuity status pills
                HStack(spacing: 8) {
                    statusPill(
                        title: "BLE 保活",
                        value: controller.bleStatus.shortChineseLabel,
                        icon: "dot.radiowaves.left.and.right",
                        tint: controller.bleStatus.isHealthy ? .green : .orange,
                        action: { controller.toggleBLEKeepalive() }
                    )

                    statusPill(
                        title: "通用剪贴板",
                        value: controller.diagnostics.universalClipboardDisabled ? "已解耦" : "未解耦 (点击关)",
                        icon: controller.diagnostics.universalClipboardDisabled ? "checkmark.shield.fill" : "exclamationmark.triangle.fill",
                        tint: controller.diagnostics.universalClipboardDisabled ? .green : .orange,
                        action: { controller.toggleUniversalClipboardDecouple() }
                    )
                }

                if let wifiWarn = controller.diagnostics.wifiWarning {
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "wifi.exclamationmark")
                            .foregroundStyle(.orange)
                            .font(.caption)
                        Text(wifiWarn)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 7))
                }

                // Quick action buttons
                HStack(spacing: 8) {
                    Button(action: { controller.pickAndSendFiles() }) {
                        Label("直传文件", systemImage: "paperplane.fill")
                            .font(.caption)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .help("也可直接把 Finder 文件/文件夹拖到顶部菜单栏图标上")

                    Button(action: { controller.sanitizePlainTextNow() }) {
                        Label("纯文本净化 ⌘⌥⇧V", systemImage: "text.badge.checkmark")
                            .font(.caption)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }

                // Recent Clipboard History
                HStack {
                    Text("最近同步记录")
                        .font(.caption)
                        .fontWeight(.semibold)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if !controller.history.isEmpty {
                        Button("清空") {
                            controller.clearHistory()
                        }
                        .font(.caption2)
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 2)

                if controller.history.isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: "doc.on.clipboard")
                            .font(.title3)
                            .foregroundStyle(.tertiary)
                        Text("暂无同步记录 · 复制文字、截图或文件夹即刻跨机送达")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Text("密码复制默认加密直传，且在历史列表隐身")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 26)
                } else {
                    LazyVStack(spacing: 6) {
                        ForEach(controller.history) { item in
                            historyRow(item)
                        }
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.bottom, 12)
        }
    }

    private func statusPill(
        title: String,
        value: String,
        icon: String,
        tint: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 7) {
                Image(systemName: icon)
                    .foregroundStyle(tint)
                    .font(.system(size: 13))
                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text(value)
                        .font(.caption)
                        .fontWeight(.medium)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .background(Color.secondary.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
    }

    private func historyRow(_ item: ClipboardHistoryItem) -> some View {
        Button(action: { controller.replayHistoryItem(item) }) {
            HStack(spacing: 8) {
                Image(systemName: iconForKind(item.kind))
                    .foregroundStyle(item.fromRemote ? .blue : .green)
                    .frame(width: 18)

                VStack(alignment: .leading, spacing: 2) {
                    Text(item.summary)
                        .font(.caption)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(item.fromRemote ? "来自对端" : "本机发出")
                        Text("·")
                        Text(ByteCountFormatter.string(fromByteCount: Int64(item.byteCount), countStyle: .file))
                        Text("·")
                        Text(item.timestamp, style: .time)
                    }
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "doc.on.doc")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .background(Color.secondary.opacity(0.06))
            .clipShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
    }

    // MARK: - Settings Tab

    private var settingsTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                // Pairing Code
                GroupBox("安全配对（X25519 + AES-256-GCM）") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            TextField("双方填写相同配对码", text: $controller.settings.link.pairingCode)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.caption, design: .monospaced))
                            Button("随机") {
                                controller.settings.link.pairingCode = AppSettings.generatePairingCode()
                                controller.saveAndApplySettings()
                            }
                            .controlSize(.small)
                            Button("应用") {
                                controller.saveAndApplySettings()
                                controller.showToast("配对码已更新并重连")
                            }
                            .controlSize(.small)
                        }
                        Text("两台 Mac 输入相同配对码即可端到端加密直连，不经任何云端。")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(4)
                }

                // Network Link & Interface Pinning
                GroupBox("链路选择与网卡锁定") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("网卡策略")
                                .font(.caption)
                            Spacer()
                            Picker("", selection: Binding(
                                get: { controller.settings.link.pinnedInterfaceName ?? "" },
                                set: { newVal in
                                    controller.settings.link.pinnedInterfaceName = newVal.isEmpty ? nil : newVal
                                    controller.saveAndApplySettings()
                                }
                            )) {
                                Text("自动择优 (雷雳 > 有线 > Wi-Fi)").tag("")
                                ForEach(controller.interfaces) { iface in
                                    Text("\(iface.tier.chineseLabel) · \(iface.name) (\(iface.ipv4))")
                                        .tag(iface.name)
                                }
                            }
                            .labelsHidden()
                            .frame(maxWidth: 225)
                        }

                        HStack(spacing: 6) {
                            TextField("可选：直连对端 IP（留空则自动发现）", text: $controller.settings.link.manualPeerHost)
                                .textFieldStyle(.roundedBorder)
                                .font(.caption)
                            Button("连接") {
                                controller.saveAndApplySettings()
                                controller.showToast("已应用直连地址配置")
                            }
                            .controlSize(.small)
                        }

                        HStack {
                            Text("本机 Wi-Fi：\(controller.diagnostics.wifiBandDescription)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("刷新网卡") {
                                controller.refreshSystemState()
                            }
                            .font(.caption2)
                            .buttonStyle(.plain)
                            .foregroundStyle(.blue)
                        }
                    }
                    .padding(4)
                }

                // Clipboard & Two-Tier Password Policy
                GroupBox("剪贴板与密码隐私策略") {
                    VStack(alignment: .leading, spacing: 6) {
                        Toggle("允许跨机加密同步密码（ConcealedType）", isOn: Binding(
                            get: { controller.settings.clipboard.syncConcealedPasswords },
                            set: {
                                controller.settings.clipboard.syncConcealedPasswords = $0
                                controller.saveAndApplySettings()
                            }
                        ))
                        .font(.caption)

                        Toggle("密码在历史列表隐身（不留明文、不落盘）", isOn: Binding(
                            get: { controller.settings.clipboard.hideConcealedFromHistory },
                            set: {
                                controller.settings.clipboard.hideConcealedFromHistory = $0
                                controller.saveAndApplySettings()
                            }
                        ))
                        .font(.caption)

                        Toggle("微信/QQ 4.x 截图三格式双写", isOn: Binding(
                            get: { controller.settings.clipboard.wechatDualWriteEnabled },
                            set: {
                                controller.settings.clipboard.wechatDualWriteEnabled = $0
                                controller.saveAndApplySettings()
                            }
                        ))
                        .font(.caption)

                        Toggle("大 TIFF 自动硬件转 PNG", isOn: Binding(
                            get: { controller.settings.clipboard.transcodeLargeTiffToPNG },
                            set: {
                                controller.settings.clipboard.transcodeLargeTiffToPNG = $0
                                controller.saveAndApplySettings()
                            }
                        ))
                        .font(.caption)

                        Toggle("启用全局纯文本净化快捷键 (⌘⌥⇧V)", isOn: Binding(
                            get: { controller.settings.clipboard.plainTextHotkeyEnabled },
                            set: {
                                controller.settings.clipboard.plainTextHotkeyEnabled = $0
                                controller.saveAndApplySettings()
                            }
                        ))
                        .font(.caption)

                        Toggle("登录 macOS 时自动启动", isOn: Binding(
                            get: { controller.launchAtLogin },
                            set: { controller.setLaunchAtLogin($0) }
                        ))
                        .font(.caption)
                    }
                    .padding(4)
                }

                // macOS 27+ Permission Tip & Phase 2 Preview
                VStack(alignment: .leading, spacing: 4) {
                    Text("macOS 27.2+ 权限提示：若系统弹出「从其他 App 粘贴」，建议在系统设置中设为「始终允许」。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Text("阶段 2 预留：ESP32-S3 免驱妙控板 (05AC:0265) 穿屏手势桥 · 待硬件接入")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
                .padding(.horizontal, 2)
            }
            .padding(.horizontal, 14)
            .padding(.bottom, 12)
        }
    }

    // MARK: - Footer

    private var footerSection: some View {
        HStack {
            Text(controller.localIdentity.deviceName)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer()
            Button("退出 MacLinkAll") {
                controller.stopServices()
                NSApp.terminate(nil)
            }
            .font(.caption)
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }

    // MARK: - Helpers

    private var statusColor: Color {
        switch controller.connectionState {
        case .connected(_, _, let tier, _):
            return (tier == .thunderbolt || tier == .wiredEthernet) ? .green : .blue
        case .connecting:
            return .orange
        case .authFailed, .error:
            return .red
        case .idle, .listening:
            return .gray
        }
    }

    private var statusSubtitle: String {
        switch controller.connectionState {
        case .idle:
            return "未启动"
        case .listening:
            return "等待对端 Mac 连接…"
        case .connecting(let target):
            return "正在连接 \(target)…"
        case .connected(let peerName, let iface, let tier, let rtt):
            let rttText = rtt.map { String(format: "%.1fms", $0) } ?? "已连接"
            return "\(peerName) · \(tier.chineseLabel) \(iface) · \(rttText)"
        case .authFailed(let msg):
            return msg
        case .error(let msg):
            return msg
        }
    }

    private func iconForKind(_ kind: ClipboardKind) -> String {
        switch kind {
        case .text: return "text.alignleft"
        case .image: return "photo"
        case .files: return "folder.fill"
        }
    }
}
