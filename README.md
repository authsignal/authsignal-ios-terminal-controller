<img width="1070" alt="Authsignal" src="https://raw.githubusercontent.com/authsignal/authsignal-ios/main/.github/images/authsignal.png">

# Authsignal Terminal Controller for iOS

Check out our [official iOS controller SDK documentation](https://docs.authsignal.com/terminals/ios-controller-sdk).

## Installation

Add the package to the dependencies in your `Package.swift`, or in Xcode choose **File → Add Package Dependencies…**.

```swift
dependencies: [
    .package(url: "https://github.com/authsignal/authsignal-ios-terminal-controller", .upToNextMinor(from: "0.1.0"))
]
```

Then add the `AuthsignalTerminalController` product to your app target. Requires iOS 15 or later.

## Initialization

```swift
import AuthsignalTerminalController

let controller = TerminalController(region: .us)  // .us, .au, .eu, .ca or .uk
```

Use your tenant's region. A pairing code only works in its own region.

## Usage

To pair with a location, send checks to its readers and handle the results, see the
[official documentation](https://docs.authsignal.com/terminals/ios-controller-sdk).
