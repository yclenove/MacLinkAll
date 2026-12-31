// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import AppKit
import MacLinkBridge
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

            if let alert = controller.persistentAlertMessage {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(alert)
                            .font(.caption)
                            .lineLimit(3)
                        if controller.hiddenAlertCount > 0 {
                            Text("另有 \(controller.hiddenAlertCount) 条未读告警")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button(action: { controller.dismissPersistentAlert() }) {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help("关闭当前告警")
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(Color.red.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .padding(.horizontal, 14)
                .padding(.bottom, 6)
            }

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
        .frame(width: 382, height: 550)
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
                    Text(controller.appVersionLabel)
                        .font(.caption2)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.14))
                        .clipShape(Capsule())
                    if controller.activeFileDropCount > 0 {
                        Text("直传中")
                            .font(.caption2)
                            .foregroundStyle(.blue)
                    }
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

                if !controller.isConnected && !controller.discoveredPeers.isEmpty {
                    HStack(spacing: 6) {
                        Image(systemName: "bonjour")
                            .foregroundStyle(.blue)
                            .font(.caption)
                        Text("附近发现：\(controller.discoveredPeers.map(\.deviceName).joined(separator: "、"))（配对码一致后自动连上）")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.blue.opacity(0.07))
                    .clipShape(RoundedRectangle(cornerRadius: 7))
                }

                // Quick action buttons
                HStack(spacing: 8) {
                    Button(action: { controller.pickAndSendFiles() }) {
                        Label("直传大文件", systemImage: "paperplane.fill")
                            .font(.caption)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(!controller.isConnected)
                    .help("也可直接把 Finder 文件/文件夹拖到顶部菜单栏图标上")

                    Button(action: { controller.sanitizePlainTextNow() }) {
                        Label("纯文本净化 ⌘⌥⇧V", systemImage: "text.badge.checkmark")
                            .font(.caption)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                }

                if let hkWarn = controller.hotkeyConflictWarning {
                    Text(hkWarn)
                        .font(.caption2)
                        .foregroundStyle(.orange)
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
                        Text("暂无同步记录 · 复制文字、富文本、截图或文件夹即刻跨机送达")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Text("密码复制默认加密直传，且在历史列表隐身不落盘")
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
            HStack(spacing: 9) {
                if let thumbData = item.thumbnailPNG, let nsImg = NSImage(data: thumbData) {
                    Image(nsImage: nsImg)
                        .resizable()
                        .aspectRatio(contentMode: .fill)
                        .frame(width: 40, height: 40)
                        .clipShape(RoundedRectangle(cornerRadius: 5))
                } else {
                    Image(systemName: iconForKind(item.kind))
                        .foregroundStyle(item.fromRemote ? .blue : .green)
                        .frame(width: 24)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(item.summary)
                        .font(.caption)
                        .lineLimit(1)
                    HStack(spacing: 5) {
                        Text(item.fromRemote ? "来自对端" : "本机发出")
                        Text("·")
                        Text(ByteCountFormatter.string(fromByteCount: Int64(item.byteCount), countStyle: .file))
                        Text("·")
                        Text(item.timestamp, style: .time)
                        if !item.canReplay {
                            Text("· 已释放缓存")
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
                Spacer()
                if item.canReplay {
                    Image(systemName: "doc.on.doc")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .background(Color.secondary.opacity(0.06))
            .clipShape(RoundedRectangle(cornerRadius: 7))
            .opacity(item.canReplay ? 1.0 : 0.65)
        }
        .buttonStyle(.plain)
        .disabled(!item.canReplay)
    }

    // MARK: - Settings Tab

    private var settingsTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                // Pairing Code (Keychain backed + masked + draft editing)
                GroupBox("安全配对（Keychain + X25519 + AES-256-GCM）") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 5) {
                            if controller.showPairingCodePlain {
                                TextField("双方填写相同配对码", text: $controller.draftPairingCode)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                            } else {
                                SecureField("双方填写相同配对码", text: $controller.draftPairingCode)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                            }
                            Button(action: { controller.showPairingCodePlain.toggle() }) {
                                Image(systemName: controller.showPairingCodePlain ? "eye.slash" : "eye")
                            }
                            .buttonStyle(.plain)
                            .help("显示/隐藏配对码")
                        }
                        HStack(spacing: 6) {
                            Button("复制配对码") { controller.copyPairingCodeToClipboard() }
                                .controlSize(.small)
                            Button("随机生成") { controller.generateNewPairingCode() }
                                .controlSize(.small)
                            Spacer()
                            Button("保存并重连") { controller.applyDraftPairingCode() }
                                .controlSize(.small)
                                .buttonStyle(.borderedProminent)
                        }

                        if controller.identityPersistenceLocked || controller.pairingCodeReloadNeeded {
                            HStack(spacing: 6) {
                                Text(controller.identityPersistenceLocked
                                     ? "设备身份钥匙串未解锁，网络已锁定"
                                     : "钥匙串配对码尚未读取，请解锁钥匙串后重试或输入配对码")
                                    .font(.caption2)
                                    .foregroundStyle(.red)
                                Spacer()
                                Button("重试读取") { controller.retryLoadDeviceIdentity() }
                                    .controlSize(.mini)
                            }
                            .padding(6)
                            .background(Color.red.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }

                        if controller.settings.link.requireTrustedPeersOnly && controller.settings.trustedPeers.isEmpty {
                            Text("提示：当前已开启严格白名单且信任列表为空，请先关闭该开关完成新设备配对。")
                                .font(.caption2)
                                .foregroundStyle(.orange)
                        }

                        if controller.settings.settingsCorruptionLocked || controller.settings.link.legacyIdentityMigrationRequired || controller.settings.hasLegacyRevokedPeers {
                            let showLegacyRevokedBanner = controller.settings.settingsCorruptionLocked || controller.settings.hasLegacyRevokedPeers || controller.settings.legacyMigrationReason == .legacyRevokedPeers
                            VStack(alignment: .leading, spacing: 4) {
                                Text(controller.settings.settingsCorruptionLocked
                                     ? "检测到原有设备授权配置损坏，已保留原记录并暂锁网络："
                                     : (showLegacyRevokedBanner
                                        ? "检测到旧版设备吊销记录，为防止已撤销设备自动重连已暂锁网络："
                                        : "严格白名单含旧版设备 ID，请选择迁移方式："))
                                    .font(.caption2)
                                    .foregroundStyle(.orange)
                                if !showLegacyRevokedBanner {
                                    HStack(spacing: 6) {
                                        Button("转为默认模式并连接（推荐）") {
                                            controller.completeStrictAllowlistMigrationBySwitchingToDefault()
                                        }
                                        .controlSize(.mini)
                                        Button("清空旧白名单") {
                                            controller.acknowledgeAndClearLegacyMigration(forLegacyRevoked: false)
                                        }
                                        .controlSize(.mini)
                                    }
                                } else {
                                    HStack(spacing: 6) {
                                        Button("轮换新配对码（推荐）") {
                                            controller.completeLegacyMigrationByRotatingCode()
                                        }
                                        .controlSize(.mini)
                                        Button(controller.settings.settingsCorruptionLocked ? "忽略并重置" : "忽略旧吊销") {
                                            controller.acknowledgeAndClearLegacyMigration(forLegacyRevoked: true)
                                        }
                                        .controlSize(.mini)
                                    }
                                }
                            }
                            .padding(6)
                            .background(Color.orange.opacity(0.10))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }

                        Divider()
                            .padding(.vertical, 2)

                        Toggle("仅允许已信任设备连接（严格白名单）", isOn: Binding(
                            get: { controller.settings.link.requireTrustedPeersOnly },
                            set: {
                                controller.setRequireTrustedPeersOnly($0)
                            }
                        ))
                        .font(.caption)

                        if !controller.settings.trustedPeers.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("已信任设备（\(controller.settings.trustedPeers.count)）")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                ForEach(controller.settings.trustedPeers.sorted(by: { $0.value < $1.value }), id: \.key) { peerID, peerName in
                                    HStack {
                                        Text(peerName)
                                            .font(.caption)
                                            .lineLimit(1)
                                        Spacer()
                                        Button("撤销") {
                                            controller.revokeTrustedPeer(peerID: peerID)
                                        }
                                        .controlSize(.mini)
                                        .foregroundStyle(.red)
                                    }
                                }
                            }
                        }

                        HStack(spacing: 6) {
                            Button("忘记全部设备并轮换配对码") {
                                controller.forgetTrustedPeers()
                            }
                            .controlSize(.small)
                            .foregroundStyle(.red)
                            Spacer()
                            if !controller.settings.link.revokedPeerIDs.isEmpty
                               && !controller.settings.hasLegacyRevokedPeers
                               && !(controller.settings.link.legacyIdentityMigrationRequired && controller.settings.legacyMigrationReason == .legacyRevokedPeers) {
                                Button("解除吊销(\(controller.settings.link.revokedPeerIDs.count))") {
                                    controller.clearRevokedPeers()
                                }
                                .controlSize(.small)
                            }
                        }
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
                                Text("自动择优（雷雳 > 有线 > Wi-Fi，自动回退）").tag("")
                                ForEach(deduplicatedInterfaces, id: \.name) { entry in
                                    Text("\(entry.tier.chineseLabel) · \(entry.name) (\(entry.addressSummary))")
                                        .tag(entry.name)
                                }
                            }
                            .labelsHidden()
                            .frame(maxWidth: 230)
                        }

                        HStack(spacing: 6) {
                            TextField("可选：直连对端 IP（留空则 Bonjour 自动发现）", text: $controller.draftManualPeerHost)
                                .textFieldStyle(.roundedBorder)
                                .font(.caption)
                            Button("应用") { controller.applyDraftManualPeerHost() }
                                .controlSize(.small)
                        }

                        HStack {
                            Text("本机 Wi-Fi：\(controller.diagnostics.wifiBandDescription)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("刷新网卡") { controller.refreshSystemStateAsync() }
                                .font(.caption2)
                                .buttonStyle(.plain)
                                .foregroundStyle(.blue)
                        }
                    }
                    .padding(4)
                }

                // Clipboard & Two-Tier Password Policy
                GroupBox("剪贴板、富文本与密码隐私") {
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

                        Toggle("富文本保真（同步飞书/网页 HTML & RTF 格式）", isOn: Binding(
                            get: { controller.settings.clipboard.richTextFidelityEnabled },
                            set: {
                                controller.settings.clipboard.richTextFidelityEnabled = $0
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

                        HStack {
                            Text("文件树上限")
                                .font(.caption)
                            Spacer()
                            Picker("", selection: Binding(
                                get: { controller.settings.clipboard.maxArchiveMB },
                                set: {
                                    controller.settings.clipboard.maxArchiveMB = $0
                                    controller.saveAndApplySettings()
                                }
                            )) {
                                Text("512 MB").tag(512)
                                Text("1 GB").tag(1024)
                                Text("2 GB（推荐）").tag(2048)
                            }
                            .labelsHidden()
                            .frame(maxWidth: 140)
                        }

                        Toggle("登录 macOS 时自动启动", isOn: Binding(
                            get: { controller.launchAtLogin },
                            set: { controller.setLaunchAtLogin($0) }
                        ))
                        .font(.caption)
                    }
                    .padding(4)
                }

                // macOS 27.2+ Interactive Permission Diagnostics
                GroupBox("macOS 27.2+ 剪贴板粘贴权限体检") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Button("测试剪贴板读取") { controller.runClipboardPermissionTest() }
                                .controlSize(.small)
                            Button("打开系统隐私设置") { controller.openPrivacySettings() }
                                .controlSize(.small)
                        }
                        switch controller.clipboardAccessState {
                        case .unknown:
                            Text("首次使用若弹出「允许从其他 App 粘贴」，建议设为「始终允许」。")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        case .readable(let msg):
                            Text("✓ \(msg)")
                                .font(.caption2)
                                .foregroundStyle(.green)
                        case .restricted(let msg):
                            Text("⚠ \(msg)")
                                .font(.caption2)
                                .foregroundStyle(.orange)
                        }
                    }
                    .padding(4)
                }

                // Phase 2: ESP32-S3 Independent Dual-Screen Keyboard/Mouse & Multi-Touch Bridge
                GroupBox("独立双屏键鼠穿屏（ESP32-S3 硬件桥）") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(controller.bridgeHardwareStatus.mtDriverReady ? Color.green : Color.secondary)
                                .frame(width: 7, height: 7)
                            Text(controller.bridgeHardwareStatus.connected
                                 ? "本机桥：\(controller.bridgeHardwareStatus.serial) (\(controller.bridgeHardwareStatus.firmwareVersion))\(controller.bridgeHardwareStatus.mtDriverReady ? " · 就绪" : " · 等待驱动")"
                                 : "本机桥：未检测到 ESP32-S3 硬件桥")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("刷新") { controller.refreshBridgeHardwareStatus() }
                                .font(.caption2)
                                .buttonStyle(.plain)
                                .foregroundStyle(.blue)
                        }

                        if let cap = controller.remotePeerStatus?.bridgeCapability {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(cap.hardwareBridgeReady ? Color.green : Color.orange)
                                    .frame(width: 7, height: 7)
                                Text(cap.hardwareBridgeReady
                                     ? "对端硬件桥已就绪（推边或点击下方按钮穿屏）"
                                     : "对端尚未接入或尚未开启硬件桥")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Toggle("启用独立双屏键鼠穿屏（禁屏幕镜像）", isOn: Binding(
                            get: { controller.settings.bridge.enabled },
                            set: {
                                controller.settings.bridge.enabled = $0
                                controller.applyBridgeSettings(persistImmediately: true)
                            }
                        ))
                        .font(.caption)

                        if controller.settings.bridge.enabled {
                            HStack {
                                Text("对端位置")
                                    .font(.caption)
                                Spacer()
                                Picker("", selection: Binding(
                                    get: { controller.settings.bridge.remoteScreenEdge },
                                    set: {
                                        controller.settings.bridge.remoteScreenEdge = $0
                                        controller.applyBridgeSettings(persistImmediately: true)
                                    }
                                )) {
                                    ForEach(ScreenEdge.allCases, id: \.self) { edge in
                                        Text(edge.chineseLabel).tag(edge)
                                    }
                                }
                                .labelsHidden()
                                .frame(maxWidth: 120)
                            }

                            Toggle("原生多指手势透传（捏合 / 切屏 / 调度中心）", isOn: Binding(
                                get: { controller.settings.bridge.enableMultitouchPassThrough },
                                set: {
                                    controller.settings.bridge.enableMultitouchPassThrough = $0
                                    controller.applyBridgeSettings(persistImmediately: true)
                                }
                            ))
                            .font(.caption)

                            HStack {
                                Text("光标灵敏度 \(String(format: "%.1fx", controller.settings.bridge.mouseSensitivity))")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Slider(
                                    value: Binding(
                                        get: { controller.settings.bridge.mouseSensitivity },
                                        set: {
                                            controller.settings.bridge.mouseSensitivity = $0
                                            controller.applyBridgeSettings(persistImmediately: false)
                                        }
                                    ),
                                    in: 0.5...2.0,
                                    step: 0.1,
                                    onEditingChanged: { editing in
                                        if !editing {
                                            controller.applyBridgeSettings(persistImmediately: true)
                                        }
                                    }
                                )
                            }

                            HStack(spacing: 6) {
                                Button(bridgeActionButtonTitle) {
                                    controller.toggleRemoteControlBridge()
                                }
                                .controlSize(.small)

                                Button("释放全部按键") {
                                    controller.triggerBridgeReleaseAll()
                                }
                                .controlSize(.small)
                                .foregroundStyle(.orange)
                            }

                            Text("推向设定边缘即可穿屏；控制中按 ⌃⌥⌘Space 切回，紧急脱困按 ⌃⌥⌘Esc。")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .padding(4)
                }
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

    private var bridgeActionButtonTitle: String {
        switch controller.bridgeRoleState {
        case .idle:
            return "立即穿屏控制"
        case .controllingRemote:
            return "切回本机 (⌃⌥⌘Space)"
        case .receivingRemote:
            return "断开远程接收"
        }
    }

    private var statusColor: Color {
        switch controller.connectionState {
        case .connected(_, _, _, let tier, _):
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
        case .connected(_, let peerName, let iface, let tier, let rtt):
            let rttText = rtt.map { String(format: "%.1fms", $0) } ?? "已连接"
            return "\(peerName) · \(tier.chineseLabel) \(iface) · \(rttText)"
        case .authFailed(let msg):
            return msg
        case .error(let msg):
            return msg
        }
    }

    private var deduplicatedInterfaces: [(name: String, tier: LinkTier, addressSummary: String)] {
        // F18 fix: group multi-address interfaces (IPv4 + IPv6) under one unique Picker tag per BSD interface name!
        var grouped: [String: (tier: LinkTier, ipv4: String?, ipv6: String?)] = [:]
        var order: [String] = []
        for iface in controller.interfaces {
            if grouped[iface.name] == nil {
                order.append(iface.name)
                grouped[iface.name] = (iface.tier, nil, nil)
            }
            if iface.isIPv6 {
                if grouped[iface.name]?.ipv6 == nil { grouped[iface.name]?.ipv6 = iface.address }
            } else {
                if grouped[iface.name]?.ipv4 == nil { grouped[iface.name]?.ipv4 = iface.address }
            }
        }
        return order.compactMap { name in
            guard let g = grouped[name] else { return nil }
            let summary: String
            switch (g.ipv4, g.ipv6) {
            case (let v4?, _?):
                summary = "\(v4) + IPv6"
            case (let v4?, nil):
                summary = v4
            case (nil, let v6?):
                summary = "IPv6 \(v6)"
            case (nil, nil):
                summary = name
            }
            return (name: name, tier: g.tier, addressSummary: summary)
        }
    }

    private func iconForKind(_ kind: ClipboardKind) -> String {
        switch kind {
        case .text: return "text.alignleft"
        case .richText: return "doc.richtext"
        case .image: return "photo"
        case .files: return "folder.fill"
        }
    }
}
