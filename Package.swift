// swift-tools-version: 5.9

import PackageDescription

let package = Package(
  name: "AuthsignalTerminalController",
  platforms: [
    .iOS(.v16)
  ],
  products: [
    .library(
      name: "AuthsignalTerminalController",
      targets: ["AuthsignalTerminalController"])
  ],
  targets: [
    .target(name: "AuthsignalTerminalController"),
    .testTarget(
      name: "AuthsignalTerminalControllerTests",
      dependencies: ["AuthsignalTerminalController"]),
  ]
)
