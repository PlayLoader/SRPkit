// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SRPKit",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [.library(name: "SRPKit", targets: ["SRPKit"])],
    dependencies: [
        .package(url: "https://github.com/attaswift/BigInt.git", from: "5.4.0")
    ],
    targets: [
        .target(name: "SRPKit", dependencies: [.product(name: "BigInt", package: "BigInt")]),
        .testTarget(
            name: "SRPKitTests",
            dependencies: ["SRPKit", .product(name: "BigInt", package: "BigInt")]
        )
    ]
)
