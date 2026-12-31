// MacLinkAll - Native macOS Multi-Mac Link & Clipboard Utility
// Copyright (C) 2026 yclenove
// Licensed under GNU GPL v3.0 (see LICENSE)

import Darwin
import Foundation
import MacLinkProtocol
import SystemConfiguration

public struct LocalInterfaceInfo: Identifiable, Hashable, Codable, Sendable {
    public var id: String { "\(name)-\(address)" }
    public let name: String
    public let displayName: String
    public let address: String
    public let isIPv6: Bool
    public let tier: LinkTier

    public var ipv4: String { isIPv6 ? "" : address }

    public init(name: String, displayName: String, ipv4: String, tier: LinkTier) {
        self.name = name
        self.displayName = displayName
        self.address = ipv4
        self.isIPv6 = false
        self.tier = tier
    }

    public init(name: String, displayName: String, address: String, isIPv6: Bool, tier: LinkTier) {
        self.name = name
        self.displayName = displayName
        self.address = address
        self.isIPv6 = isIPv6
        self.tier = tier
    }
}

public enum NetworkInterfaceInspector {
    private static let ignoredPrefixes = ["lo", "awdl", "llw", "gif", "stf", "anpi", "ap", "XHC", "pktap", "iptap"]

    public static func activeInterfaces(includeIPv6: Bool = true, includeLinkLocalIPv6: Bool = false) -> [LocalInterfaceInfo] {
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
               let addr = current.pointee.ifa_addr {
                let family = addr.pointee.sa_family
                let accept = (family == UInt8(AF_INET)) || (includeIPv6 && family == UInt8(AF_INET6))
                if accept {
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
                            let rawIP = hostBuf.withUnsafeBufferPointer { ptr in
                                ptr.baseAddress.map { String(cString: $0) } ?? ""
                            }
                            let cleanIP = rawIP.split(separator: "%").first.map(String.init) ?? rawIP
                            let isV6 = (family == UInt8(AF_INET6))
                            let isLinkLocalV6 = isV6 && cleanIP.lowercased().hasPrefix("fe80:")
                            if !cleanIP.isEmpty && !cleanIP.hasPrefix("127.") && cleanIP != "::1" && (includeLinkLocalIPv6 || !isLinkLocalV6) {
                                let dedupKey = "\(name)|\(cleanIP)"
                                if !seen.contains(dedupKey) {
                                    seen.insert(dedupKey)
                                    let meta = scMeta[name]
                                    let tier = classify(name: name, scType: meta?.type, displayName: meta?.displayName)
                                    let label = meta?.displayName ?? defaultDisplayName(name: name, tier: tier)
                                    results.append(
                                        LocalInterfaceInfo(
                                            name: name,
                                            displayName: label,
                                            address: cleanIP,
                                            isIPv6: isV6,
                                            tier: tier
                                        )
                                    )
                                }
                            }
                        }
                    }
                }
            }
            cursor = current.pointee.ifa_next
        }

        return results.sorted { lhs, rhs in
            if lhs.tier != rhs.tier { return lhs.tier < rhs.tier }
            if lhs.isIPv6 != rhs.isIPv6 { return !lhs.isIPv6 }
            return lhs.name < rhs.name
        }
    }

    public static func classify(name: String, scType: String? = nil, displayName: String? = nil) -> LinkTier {
        let lowerName = name.lowercased()
        let lowerDisp = (displayName ?? "").lowercased()

        // S2 fix: Only classify interfaces explicitly identified as Thunderbolt / USB4 (avoid over-classifying arbitrary bridgeN)
        if lowerDisp.contains("thunderbolt")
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
        // Without SystemConfiguration metadata, do NOT blindly assume `en*` is wired Ethernet or `bridge*` is Thunderbolt.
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
