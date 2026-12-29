// swift-tools-version:6.2
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "FlyFunCommon",
    // FlyFunFlight ships a String Catalog (en/fr/de/es).
    defaultLocalization: "en",
    platforms: [
        .macOS(.v26), .iOS("18.6")
    ],
    products: [
        .library(
            name: "FlyFunCommon",
            targets: ["FlyFunCommon"]
        ),
        // Flight screens shared by the apps: the date/time/zone field and
        // "Import from Weather". A separate product so FlyFunCommon itself
        // never depends on RZFlight (designs/flight.md).
        .library(
            name: "FlyFunFlight",
            targets: ["FlyFunFlight"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/roznet/rzutils", from: "1.0.31"),
        // By version, not branch: a package that apps pin to an exact version
        // can't depend on a branch.
        .package(url: "https://github.com/roznet/rzflight", from: "0.27.0"),
    ],
    targets: [
        .target(
            name: "FlyFunCommon",
            dependencies: [
                .product(name: "RZUtilsSwift", package: "rzutils"),
            ]
        ),
        .target(
            name: "FlyFunFlight",
            dependencies: [
                "FlyFunCommon",
                .product(name: "RZFlight", package: "rzflight"),
            ],
            resources: [
                .process("Resources/Localizable.xcstrings"),
            ]
        ),
        .testTarget(
            name: "FlyFunCommonTests",
            dependencies: ["FlyFunCommon"]
        ),
        .testTarget(
            name: "FlyFunFlightTests",
            dependencies: ["FlyFunFlight", "FlyFunCommon"],
            resources: [
                .copy("Fixtures"),
            ]
        ),
    ]
)
