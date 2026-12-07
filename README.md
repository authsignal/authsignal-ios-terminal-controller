<img width="1070" alt="Authsignal" src="https://raw.githubusercontent.com/authsignal/authsignal-ios/main/.github/images/authsignal.png">

# Authsignal Terminal Controller for iOS

Pair an iPad or iPhone point-of-sale app with an Authsignal terminal location, then send ID checks to
the location's readers (Authsignal Identity Terminals) and get the verified result back.

Check out our [official terminal documentation](https://docs.authsignal.com/terminals/pos-integration).

## Before you start

- **Terminals turned on for your tenant.** Contact support@authsignal.com to turn them on.
- **A terminal action assigned to a location.** It decides what the reader asks the customer for. See
  [Terminal actions](https://docs.authsignal.com/terminals/locations).
- **A reader registered in that location.**
- **A pairing code.** In the Authsignal Portal, open the location and add a controller. The code is
  single-use and lasts 24 hours.

## Installation

Swift Package Manager only. In Xcode choose **File → Add Package Dependencies…** and enter
`https://github.com/authsignal/authsignal-ios-terminal-controller`, or in `Package.swift`:

```swift
.package(url: "https://github.com/authsignal/authsignal-ios-terminal-controller", .upToNextMinor(from: "0.1.0"))
```

Then add the `AuthsignalTerminalController` product to your app target. While the SDK is 0.x, a minor
version can contain breaking changes, so pin to the minor version.

## Requirements

- iOS 16 or later.
- On a device, a Secure Enclave. Every iPad and iPhone that runs iOS 16 has one.
- In the Simulator, the SDK uses a software key instead, so you can pair and run checks against a test
  tenant. The Authsignal Portal shows these controllers with software key protection.

## Usage

### Create one client

Create one `TerminalController` for the app and keep it. Use your tenant's region: a pairing code only
works in its own region.

```swift
import AuthsignalTerminalController

let controller = TerminalController(region: .au)  // .us, .au, .eu, .ca or .uk
```

If Authsignal gave you a different API URL, for example for a test environment, pass it instead:
`TerminalController(baseURL: url)`.

The pairing is kept in the Keychain. At launch, `controller.pairing` is the restored pairing, or nil.

### Pair

```swift
do {
  let pairing = try await controller.pair(code: codeFromPortal)
  print("Paired as \(pairing.name) at \(pairing.location.name)")
} catch TerminalError.invalidCode {
  // Wrong, expired or already used. Create a new controller in the Portal.
} catch {
  // Network or server error: call pair again with the same code.
}
```

Codes can be typed with or without dashes or spaces, in any case. If pairing fails because of the network,
call `pair` again with the same code. The SDK sends the same key again, so the code isn't used up.

### Choose a reader

```swift
let readers = try await controller.readers()
let online = readers.filter(\.online)
guard let reader = online.first else {
  // No reader is online. A check sent to an offline reader waits until it expires.
  return
}
```

`online` means the reader contacted Authsignal in the last 90 seconds.

### Run a check for a sale

```swift
let check = try await controller.startCheck(on: reader.id, reference: sale.id)

for try await update in controller.checkUpdates(for: check) {
  showStatus(update.status)  // .pending, .inProgress, .verifying, then a final status
  guard update.isFinished else { continue }

  if update.isApproved, update.result?.claims["age_over_18"]?.boolValue == true {
    approveSale()
  } else {
    declineSale()
  }
}
```

- `reference` identifies the sale. Use a new one for each sale.
- `checkUpdates` returns the check you pass, then the check each time its status changes. It polls
  once a second while you iterate, and rides out network and server errors until a minute after the
  check expires. Run the loop in a task and cancel it when the screen goes away.
- `isApproved` is true only when the check completed, the location's action succeeded, and every
  credential could be read and passed Authsignal's checks: claims and device authentication verified,
  a trusted issuer, and not reported revoked. A credential whose revocation status is `.unknown`
  (the issuer's list couldn't be fetched) still passes, as it does in Authsignal. To require a
  confirmed status, also check each credential's `revocationStatus == .notRevoked`.
- `isApproved` doesn't look at what the credential says, so apply your own rule to `result.claims`,
  as with `age_over_18` above.
- A failed check can still carry the credentials the customer presented, in `result.credentials`.
  Never approve from them without `isApproved`.
- Claims are personal data, and `portrait` is a photo of the customer. Don't log them.

### Cancel

When the cashier abandons the sale, cancel the check so the reader stops:

```swift
let after = try await controller.cancelCheck(id: check.id)
if !after.isFinished {
  // The reader was already verifying a credential. Keep following it to its result.
  for try await update in controller.checkUpdates(for: after) where update.isFinished { /* ... */ }
}
```

If the customer had already presented their credential, the check returns its final state instead of
`.cancelled`.

### Resume after a relaunch

A started check is kept in `pendingCheck` until it finishes, including across relaunches. To resume, call
`startCheck` again with the same reader and reference:

```swift
if let pending = controller.pendingCheck {
  do {
    let check = try await controller.startCheck(on: pending.readerId, reference: pending.reference)
    // The same check, finished or not. Follow it with checkUpdates(for: check).
  } catch TerminalError.checkNotFound {
    // It expired while the app was closed. Nothing was sent to the reader.
  }
}
```

Once Authsignal has confirmed a check, resuming returns that check. If the reader hasn't picked it up,
the SDK sends it again so the reader wakes; if that fails, you get the check as it was. If the check
ended in that moment, Authsignal starts a new one, which the SDK cancels when it gets the reply. On a
reader shared by two POS, that rare race can also cancel a check the other POS had just started. If
the reader has left the location, the check is cancelled and forgotten, and you get `readerUnavailable`
with the current readers, so you can start the sale on another one.

`startCheck` for a different sale throws `TerminalError.checkPending` while the confirmed check is
still running. If it has finished or expired, the next sale starts as normal.

If the app never heard back from the first `startCheck` (for example the network dropped), the check
isn't confirmed: resume it, or start the next sale, which replaces it. On the same reader, Authsignal
cancels the old check if the customer hasn't started presenting, and the next sale gets `readerBusy`
if they have. On a different reader, the old check, if it reached Authsignal, runs until it expires.

`try await discardPendingCheck()` forgets the pending check without cancelling it.

Once a check finishes it is no longer pending. Fetch it again with `check(id:)` until its
`resultExpiresAt`.

### Unpair

Unpair when you retire the device, not after each sale. It throws `notPaired` if the device isn't
paired:

```swift
let confirmed = try await controller.unpair()
if !confirmed {
  // Authsignal couldn't be reached. Delete the controller in the Portal.
}
```

Authsignal deletes the controller and cancels its unfinished checks, including a pending one. The
pairing is removed from this device either way. Cancelling the task that awaits `unpair()` keeps the
pairing on this device, though Authsignal may already have deleted the controller: call `unpair()`
again to finish.

### Pairing events

An event goes only to streams that exist when it happens, so start listening at launch.

```swift
for await event in controller.events {
  switch event {
  case .removed, .keyLost:
    // Deleted in the Portal, or the device key can't be used (for example after a restore to
    // another device). The pairing is gone: show the pairing screen.
    showPairingScreen()
  case .previousControllerNotDeleted(let old):
    // Paired again, but the old controller couldn't be deleted. Ask an admin to delete it in the Portal.
    showNotice("Delete \(old.name) at \(old.location.name) in the Authsignal Portal.")
  default:
    break
  }
}
```

### Errors

| Error | What to do |
| --- | --- |
| `invalidCode` | The pairing code is wrong, expired or used. Create a new controller in the Portal. |
| `notPaired` | Pair first. Also thrown by `unpair()` when there is nothing to unpair. |
| `checkPending` | A confirmed check for another sale is still running. Resume it, or cancel and discard it. |
| `readerBusy` | The reader is busy with another sale's check, usually because the customer is already presenting. Wait, or use another reader. |
| `readerUnavailable(readers:)` | The reader isn't in this location. `readers` is the current list. |
| `checkNotFound` | The check, or its result, has expired. On resume, nothing new was started. |
| `removed`, `keyLost` | The pairing is gone from this device. Pair again. |
| `unsupportedDevice` | The device has no Secure Enclave. |
| `unavailable(underlying:)` | A network error, a Keychain error (for example before the device's first unlock), or a refusal from Authsignal as a `TerminalServerError` with its `errorCode`. |

New cases may be added in a minor version, so switch with a `default`. Cancelling the task that awaits a
call throws `CancellationError`. A call cancelled before its turn changes nothing.

## Testing and previews

All public models have public initialisers, so you can build `TerminalCheck`, `TerminalReader` and
`TerminalPairing` values for SwiftUI previews and unit tests without a network.

## Behaviour

- Pairing, unpairing, starting a check and discarding a pending check run one at a time, in the order
  they're called, across every `TerminalController` in the app.
- The pairing (base URL, controller, location and the device key's device-bound blob) is kept in the
  Keychain, available after first unlock, on this device only. It survives reinstalling the app, and
  doesn't move to another device by backup or migration. If the app launches before the device's first
  unlock, the pairing reads as nil until the device is unlocked, and calls that change it throw
  `unavailable` instead of acting on a pairing they can't see.
- A pairing belongs to the base URL it was made with. A client for another base URL sees no pairing and
  can't unpair it. A base URL's query and fragment are ignored.
- Access tokens are cached and refreshed when less than 60 seconds remain. A request refused with 401 gets
  one new token and one retry. The SDK corrects for a wrong device clock from Authsignal's responses.
- Pairing again claims the new code first. Only when that succeeds is the old controller deleted, so a
  wrong code keeps the current pairing. If Authsignal can't be reached to delete the old controller, it
  stays in the Portal and `events` gets `.previousControllerNotDeleted`: delete it there.
- Only HTTPS is used, except plain HTTP to `localhost`.

## What Authsignal records

At pairing and each token refresh the SDK sends:

- `client`: the app, named as OAuth client metadata (RFC 7591). `clientName` is the bundle display
  name, `softwareId` the bundle ID and `softwareVersion` the app version.
- `device`: `platform` (`ios`, or `macos` when the app runs on a Mac), `manufacturer` (`Apple`), the
  model, OS name and version (for example `iPadOS` `27.3`), app and SDK versions, and `keyProtection`:
  `secure_element` on a device, `software` in the Simulator.

A value Authsignal would refuse is left out. If Authsignal still refuses the metadata, for example a
field it doesn't know yet, the SDK sends the request again without it. Metadata never blocks pairing
or token refresh.

These are reported by the device, not verified. The Authsignal Portal shows them so an admin can
see what each controller runs.
