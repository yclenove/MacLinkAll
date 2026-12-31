// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MacLinkAll",
    defaultLocalization: "en",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "MacLinkAll", targets: ["MacLinkApp"]),
        .executable(name: "MacLinkSelftest", targets: ["MacLinkSelftest"]),
        .library(name: "MacLinkProtocol", targets: ["MacLinkProtocol"]),
        .library(name: "MacLinkNetwork", targets: ["MacLinkNetwork"]),
        .library(name: "MacLinkContinuity", targets: ["MacLinkContinuity"]),
        .library(name: "MacLinkClipboard", targets: ["MacLinkClipboard"]),
        .library(name: "MacLinkBridge", targets: ["MacLinkBridge"]),
    ],
    targets: [
        .target(
            name: "MacLinkProtocol",
            dependencies: [],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .target(
            name: "MacLinkNetwork",
            dependencies: ["MacLinkProtocol"],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .target(
            name: "MacLinkContinuity",
            dependencies: ["MacLinkProtocol"],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .target(
            name: "MacLinkClipboard",
            dependencies: ["MacLinkProtocol"],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .target(
            name: "MacLinkBridge",
            dependencies: ["MacLinkProtocol"],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .executableTarget(
            name: "MacLinkApp",
            dependencies: [
                "MacLinkProtocol",
                "MacLinkNetwork",
                "MacLinkContinuity",
                "MacLinkClipboard",
                "MacLinkBridge",
            ],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .executableTarget(
            name: "MacLinkSelftest",
            dependencies: [
                "MacLinkProtocol",
                "MacLinkNetwork",
                "MacLinkContinuity",
                "MacLinkClipboard",
                "MacLinkBridge",
            ],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
        .testTarget(
            name: "MacLinkProtocolTests",
            dependencies: [
                "MacLinkProtocol",
                "MacLinkNetwork",
                "MacLinkClipboard",
                "MacLinkBridge",
            ],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
    ]
)
