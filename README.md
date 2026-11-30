# Authsignal Terminal Controller for iOS

Pair an iPad or iPhone point-of-sale app with an Authsignal terminal location, then send proximity
checks to the location's readers (Authsignal Identity Terminals).

## Installation

Swift Package Manager only. In Xcode choose **File → Add Package Dependencies…** and enter
`https://github.com/authsignal/authsignal-ios-terminal-controller`, or in `Package.swift`:

```swift
.package(url: "https://github.com/authsignal/authsignal-ios-terminal-controller", from: "0.1.0")
```

Then add the `AuthsignalTerminalController` product to your app target.

## Usage

```swift
let controller = TerminalController(baseURL: URL(string: "https://api.authsignal.com")!)
try await controller.pair(code: codeFromPortal)
let reader = try await controller.readers().first { $0.online }!
let check = try await controller.startCheck(on: reader.terminalId, reference: saleID)
for try await update in controller.updates(for: check.id) where update.isFinished { show(update.result) }
try await controller.unpair()
```

## Requirements

- iOS 16 or later, on a device with a Secure Enclave. The Simulator has none, so `pair` throws
  `TerminalError.unsupportedDevice` there.

## What Authsignal records

At pairing and each token refresh the SDK sends:

- `client`: the app, named as OAuth client metadata (RFC 7591). `clientName` is the bundle display
  name, `softwareId` the bundle ID and `softwareVersion` the app version.
- `device`: `platform` (`ios`, or `macos` when the app runs on a Mac), `manufacturer` (`Apple`), the model, OS name and version
  (for example `iPadOS` `27.3`), app and SDK versions, and `keyProtection: "secure_element"`
  (the FIDO key protection value for the Secure Enclave).

A value Authsignal would refuse is left out. If Authsignal still refuses the metadata, for example a
field it does not know yet, the SDK sends the request again without it. Metadata never blocks pairing
or token refresh.

These are reported by the device, not verified. The Authsignal Portal shows them so an admin can
see what each controller runs.

## Behaviour

- If `pair` fails because of the network or a server error, call it again with the same code. The
  SDK sends the same key again.
- The pairing (base URL, controller, location and the Secure Enclave key's device-bound blob) is
  kept in the Keychain, available after first unlock, on this device only.
- Access tokens are cached and refreshed when less than 60 seconds remain. A request refused with
  401 gets one new token and one retry.
- When Authsignal says the controller was deleted in the Portal, the pairing is removed and
  `events` sends `.removed(location:)`. When the Secure Enclave key cannot be loaded, the pairing
  is removed and `events` sends `.keyLost(location:)`. The key is usable after first unlock, so
  token refreshes work while the device is locked.
- A started check is kept in `pendingCheck` until it finishes or Authsignal refuses it, so it can
  be resumed after relaunch. `pair`, `unpair` and a `startCheck` for a different check throw
  `.checkPending` while one exists. `discardPendingCheck()` forgets it.
- `unpair` sends the access token and a device proof. A 204 or 404, or a 401 that is not about
  the device proof, means the controller is gone. An expired proof is sent again once. Any other
  refused proof returns false.
  The pairing is removed from the device in all cases.

## Releasing

Releases follow [authsignal-ios](https://github.com/authsignal/authsignal-ios), without CocoaPods (its trunk
stopped accepting new pods on 2 December 2026). Swift Package Manager installs from git tags, so a release
is its `vX.Y.Z` tag.

1. Label each PR `feature`, `fix`, `breaking` or `chore`. Release Drafter keeps a draft release with the
   changes and the version it suggests.
2. Bump `TerminalController.sdkVersion` to the version you're releasing, in a PR. The SDK reports it to
   Authsignal as `device.sdkVersion`.
3. Once that's on `main`, run the **Release** workflow from the Actions tab. It publishes the draft as
   `v` + `sdkVersion`, and refuses if that tag already exists.
