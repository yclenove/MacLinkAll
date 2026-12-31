// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Darwin
import Foundation
import MacLinkProtocol
import SystemConfiguration

public struct LocalInterfaceInfo: Identifiable, Hashable, Codable, Sendable {
    public var id: String { "\(name)-\(ipv4)" }
    public let name: String
    public let displayName: String
    public let ipv4: String
    public let tier: LinkTier

    public init(name: String, displayName: String, ipv4: String, tier: LinkTier) {
        self.name = name
        self.displayName = displayName
        self.ipv4 = ipv4
        self.tier = tier
    }
}

public enum NetworkInterfaceInspector {
    /// Excluded Apple internal / loopback / AWDL pseudo-interfaces.
    private static let ignoredPrefixes = ["lo", "awdl", "llw", "gif", "stf", "anpi", "ap", "XHC", "pktap", "iptap"]

    public static func activeInterfaces() -> [LocalInterfaceInfo] {
        let scMeta = readSCInterfaceMetadata()
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrPtr) }

        var results: [LocalInterfaceInfo] = []
        var seen: Set<String> = []

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isRunning = (flags & IFF_RUNNING) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0

            if isUp && isRunning && !isLoopback,
               let addr = current.pointee.ifa_addr,
               addr.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: current.pointee.ifa_name)
                if !shouldIgnore(interfaceName: name) {
                    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let res = getnameinfo(
                        addr,
                        socklen_t(addr.pointee.sa_len),
                        &hostBuf,
                        socklen_t(hostBuf.count),
                        nil,
                        0,
                        NI_NUMERICHOST
                    )
                    if res == 0 {
                        let ip = hostBuf.withUnsafeBufferPointer { ptr in
                            ptr.baseAddress.map { String(cString: $0) } ?? ""
                        }
                        if !ip.isEmpty && !ip.hasPrefix("127.") {
                            let dedupKey = "\(name)|\(ip)"
                            if !seen.contains(dedupKey) {
                                seen.insert(dedupKey)
                                let meta = scMeta[name]
                                let tier = classify(name: name, scType: meta?.type, displayName: meta?.displayName)
                                let label = meta?.displayName ?? defaultDisplayName(name: name, tier: tier)
                                results.append(
                                    LocalInterfaceInfo(name: name, displayName: label, ipv4: ip, tier: tier)
                                )
                            }
                        }
                    }
                }
            }
            cursor = current.pointee.ifa_next
        }

        return results.sorted { lhs, rhs in
            if lhs.tier != rhs.tier {
                return lhs.tier < rhs.tier
            }
            return lhs.name < rhs.name
        }
    }

    public static func classify(name: String, scType: String? = nil, displayName: String? = nil) -> LinkTier {
        let lowerName = name.lowercased()
        let lowerDisp = (displayName ?? "").lowercased()

        if lowerName.hasPrefix("bridge")
            || lowerDisp.contains("thunderbolt")
            || lowerDisp.contains("usb4")
            || lowerDisp.contains("雷雳") {
            return .thunderbolt
        }
        if lowerName.hasPrefix("utun")
            || lowerName.hasPrefix("tun")
            || lowerName.hasPrefix("tap")
            || lowerName.hasPrefix("wg")
            || lowerName.hasPrefix("zt")
            || lowerName.hasPrefix("feth") {
            return .virtualVPN
        }
        if let scType {
            if scType == (kSCNetworkInterfaceTypeIEEE80211 as String) {
                return .wifi
            }
            if scType == (kSCNetworkInterfaceTypeEthernet as String) {
                return .wiredEthernet
            }
        }
        if lowerDisp.contains("wi-fi") || lowerDisp.contains("wifi") || lowerDisp.contains("airport") {
            return .wifi
        }
        if lowerDisp.contains("ethernet") || lowerDisp.contains("lan") || lowerDisp.contains("usb") {
            return .wiredEthernet
        }
        if lowerName == "en0" {
            // Heuristic fallback when SystemConfiguration metadata is unavailable
            return .wifi
        }
        if lowerName.hasPrefix("en") {
            return .wiredEthernet
        }
        return .other
    }

    private static func shouldIgnore(interfaceName: String) -> Bool {
        for prefix in ignoredPrefixes where interfaceName.hasPrefix(prefix) {
            return true
        }
        return false
    }

    private static func defaultDisplayName(name: String, tier: LinkTier) -> String {
        switch tier {
        case .thunderbolt: return "Thunderbolt Bridge (\(name))"
        case .wiredEthernet: return "Ethernet (\(name))"
        case .wifi: return "Wi-Fi (\(name))"
        case .virtualVPN: return "Virtual LAN (\(name))"
        case .other: return name
        }
    }

    private struct SCMeta {
        let type: String
        let displayName: String
    }

    private static func readSCInterfaceMetadata() -> [String: SCMeta] {
        var map: [String: SCMeta] = [:]
        guard let list = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else {
            return map
        }
        for iface in list {
            guard let bsdName = SCNetworkInterfaceGetBSDName(iface) as String? else {
                continue
            }
            let type = (SCNetworkInterfaceGetInterfaceType(iface) as String?) ?? ""
            let disp = (SCNetworkInterfaceGetLocalizedDisplayName(iface) as String?) ?? bsdName
            map[bsdName] = SCMeta(type: type, displayName: disp)
        }
        return map
    }
}
