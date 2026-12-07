import CryptoKit
import Foundation

/// Pairs this device with a terminal location and sends checks to the location's readers.
///
/// The device proves itself with a Secure Enclave key: Authsignal gets its public key when the device
/// pairs, and each access token and unpair is authorised with a short-lived JWT signed by it. Authsignal
/// also records the app (as OAuth client metadata), the device platform, model and OS, and how the key is
/// protected. Authsignal refusing this metadata never blocks pairing or a token: the SDK sends the request
/// again without it.
///
/// Use one instance per app. Instances share the pairing, events and access tokens, so a second one, or
/// a recreated view model, is safe. Pairing, unpairing, starting a check and discarding a pending check
/// run one at a time, in the order they were called, across all instances. Cancelling a call that
/// hasn't started yet throws `CancellationError` and changes nothing.
public final class TerminalController: Sendable {
  /// The Authsignal API base URL, for example `https://api.authsignal.com`.
  public let baseURL: URL

  private let transport: Transport
  private let deviceKey: DeviceKey
  private let store: PairingStore
  private let operations: AsyncLock
  private let tokens: AccessTokens
  private let hub: EventHub
  private let controllerBeingDeleted: Locked<String?>

  static let tokenAudience = "authsignal:terminal:controller:token"
  static let unpairAudience = "authsignal:terminal:controller:unpair"
  static let sdkVersion = "0.1.0"
  static let busyCodes: Set = ["terminal_busy", "verification_in_progress", "terminal_busy_or_configuration_changed"]

  /// Creates a client for a region. Pairings are kept in the Keychain and restored on the next launch.
  public convenience init(region: TerminalRegion) {
    self.init(baseURL: region.baseURL)
  }

  /// Creates a client for an Authsignal API base URL, such as `https://au.api.authsignal.com`. A
  /// trailing `/v1` is accepted. Pairings are kept in the Keychain and restored on the next launch.
  public convenience init(baseURL: URL) {
    #if targetEnvironment(simulator)
      let deviceKey: DeviceKey = SoftwareDeviceKey()
    #else
      let deviceKey: DeviceKey = SecureEnclaveDeviceKey()
    #endif
    self.init(
      baseURL: baseURL, deviceKey: deviceKey, session: Transport.makeSession(),
      storage: .keychain(service: "com.authsignal.terminal-controller"))
  }

  init(baseURL: URL, deviceKey: DeviceKey, session: URLSession, storage: PairingStore.Backend) {
    self.baseURL = Transport.normalized(baseURL)
    self.deviceKey = deviceKey
    let shared = SharedState.shared(storage)
    store = shared.store
    operations = shared.operations
    tokens = shared.tokens
    hub = shared.hub
    controllerBeingDeleted = shared.controllerBeingDeleted
    transport = Transport(baseURL: self.baseURL, session: session, clock: ServerClock())
  }

  /// The current pairing, or nil when this device is not paired with this base URL. Before the
  /// device's first unlock after a restart the Keychain can't be read, and this is nil until it can.
  public var pairing: TerminalPairing? { (try? current())?.pairing }

  /// A check that started and has not finished, restored after relaunch. Resume it with
  /// ``startCheck(on:reference:)`` using the same reader and reference.
  public var pendingCheck: PendingTerminalCheck? {
    guard pairing != nil else { return nil }
    return try? store.pending()
  }

  /// Pairing changes. Each access returns a new stream.
  public var events: AsyncStream<TerminalEvent> { hub.stream() }

  /// The stored pairing when it is for this base URL. Throws when the Keychain can't be read.
  private func current() throws -> StoredPairing? {
    try store.pairing().flatMap { Self.sameBase($0.pairing.baseURL, baseURL) ? $0 : nil }
  }

  /// ``current()`` with a Keychain error as ``TerminalError/unavailable(underlying:)``.
  private func currentPairing() throws -> StoredPairing? {
    do { return try current() } catch { throw TerminalError.unavailable(underlying: error) }
  }

  // MARK: Pairing

  /// Pairs this device with the location that issued `code`.
  ///
  /// When the device is already paired, the new code is claimed first; only once that succeeds is the
  /// old controller deleted. If the code is wrong, the existing pairing is kept.
  ///
  /// If the result is not known (no network, or a server error), call again with the same code. The SDK
  /// sends the same key again.
  @discardableResult
  public func pair(code: String) async throws -> TerminalPairing {
    try await operations.run {
      guard deviceKey.isSupported else { throw TerminalError.unsupportedDevice }
      guard let code = Self.normalizedCode(code) else { throw TerminalError.invalidCode }
      let previous: StoredPairing?
      do { previous = try store.pairing() } catch { throw TerminalError.unavailable(underlying: error) }
      let pairing = try await claim(code)
      if let previous, previous.pairing.controllerId != pairing.controllerId {
        controllerBeingDeleted.set(previous.pairing.controllerId)
        defer { controllerBeingDeleted.set(nil) }
        let deleted: Bool
        do {
          deleted = try await deleteController(previous)
        } catch TerminalError.removed {
          deleted = true
        } catch {
          deleted = false
        }
        if !deleted { hub.emit(.previousControllerNotDeleted(previous.pairing)) }
      }
      return pairing
    }
  }

  private func claim(_ code: String) async throws -> TerminalPairing {
    let claim = try keyedClaim(code: code)
    let publicKey: [String: String]
    do {
      publicKey = try deviceKey.publicJWK(claim.keyId)
    } catch {
      if error is DeviceKeyLost { try? store.setClaim(nil) }
      throw TerminalError.unavailable(underlying: error)
    }
    let body: [String: Any] = ["code": code, "publicKey": publicKey]
    var response = try await sendClaim(body.merging(["device": device, "client": Self.client]) { $1 })
    if response.status == 400 {
      response = try await sendClaim(body)
    }
    let error = response.serverError
    if error.error != nil, (400..<500).contains(response.status), ![408, 429].contains(response.status) {
      try? store.setClaim(nil)
    }
    if response.status == 404, error.error != nil { throw TerminalError.invalidCode }
    guard response.isSuccess else { throw TerminalError.unavailable(underlying: error) }
    let claimed = try response.decode(Claimed.self)
    let pairing = TerminalPairing(
      controllerId: claimed.controllerId, name: claimed.name, location: claimed.location,
      tenantName: claimed.tenantName, baseURL: baseURL)
    do {
      try store.setPairing(StoredPairing(pairing: pairing, keyId: claim.keyId))
      try? store.setClaim(nil)
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
    await tokens.reset()
    hub.emit(.paired(pairing))
    return pairing
  }

  private func sendClaim(_ body: [String: Any]) async throws -> HTTPResponse {
    do {
      let response = try await transport.send("POST", "controllers/claim", authorization: nil, body: body)
      guard response.status >= 500 else { return response }
      return try await transport.send("POST", "controllers/claim", authorization: nil, body: body)
    } catch TerminalError.unavailable(let underlying as URLError) where Self.isNetworkLoss(underlying) {
      return try await transport.send("POST", "controllers/claim", authorization: nil, body: body)
    }
  }

  /// Unpairs this device: Authsignal deletes the controller and cancels its unfinished checks, including
  /// a pending one. The pairing is removed from this device even when Authsignal can't be reached.
  /// - Returns: true when Authsignal confirmed the controller is gone. When false, delete the
  ///   controller in the Authsignal Portal.
  /// - Throws: ``TerminalError/notPaired`` when this device isn't paired with this base URL.
  ///   `CancellationError` when cancelled, with the pairing kept.
  public func unpair() async throws -> Bool {
    try await operations.run {
      guard let stored = try currentPairing() else { throw TerminalError.notPaired }
      controllerBeingDeleted.set(stored.pairing.controllerId)
      defer { controllerBeingDeleted.set(nil) }
      var confirmed = false
      do {
        confirmed = try await deleteController(stored)
      } catch is CancellationError {
        throw CancellationError()
      } catch TerminalError.removed {
        confirmed = true
      } catch {}
      do {
        try store.remove(controllerId: stored.pairing.controllerId)
      } catch {
        throw TerminalError.unavailable(underlying: error)
      }
      await tokens.reset()
      hub.emit(.unpaired)
      return confirmed
    }
  }

  /// Deletes the controller, with a token and proof for its own base URL.
  private func deleteController(_ stored: StoredPairing) async throws -> Bool {
    let transport = transport(for: stored)
    var token = try await accessToken(stored, via: transport)
    var refreshed = false
    var resynced = false
    while true {
      let proof = try prove(stored, audience: Self.unpairAudience)
      let response = try await transport.send(
        "DELETE", "controller", authorization: "Bearer " + token,
        headers: ["X-Authsignal-Device-Proof": "Bearer " + proof], body: nil)
      if response.isSuccess { return true }
      let error = response.serverError
      if response.status == 404, error.errorCode == "controller_removed" { return true }
      guard response.status == 401 else { return false }
      if error.errorCode == "assertion_expired", !resynced {
        resynced = true
        continue
      }
      guard error.errorCode == "unauthorized", !refreshed else { return false }
      refreshed = true
      token = try await accessToken(stored, via: transport, rejected: token)
    }
  }

  private func transport(for stored: StoredPairing) -> Transport {
    Self.sameBase(stored.pairing.baseURL, baseURL)
      ? transport : Transport(baseURL: stored.pairing.baseURL, session: transport.session, clock: transport.clock)
  }

  // MARK: Readers and checks

  /// The readers in the paired location.
  public func readers() async throws -> [TerminalReader] {
    let response = try await authorized("GET", "controller", body: nil)
    guard response.isSuccess else { throw TerminalError.unavailable(underlying: response.serverError) }
    return try response.decode(Profile.self).terminals
  }

  /// Sends a check to a reader.
  ///
  /// `reference` identifies the sale. Calling again with the same reader and reference resumes the
  /// pending check, also after relaunch: once Authsignal has confirmed the check, the call returns that
  /// check's current state, finished or not. Throws ``TerminalError/checkNotFound``
  /// when that check has expired, and ``TerminalError/checkPending`` while a confirmed check for a
  /// different sale is pending.
  public func startCheck(on readerId: String, reference: String) async throws -> TerminalCheck {
    try await operations.run {
      guard let stored = try currentPairing() else { throw TerminalError.notPaired }
      let existing: PendingTerminalCheck?
      do { existing = try store.pending() } catch { throw TerminalError.unavailable(underlying: error) }
      if let existing, let id = existing.checkId {
        if existing.readerId == readerId, existing.reference == reference {
          let check = try await check(id: id)
          guard check.status == .pending else { return check }
          return try await wake(check, reference: reference)
        }
        do {
          guard try await check(id: id).isFinished else { throw TerminalError.checkPending }
        } catch TerminalError.checkNotFound {}
      }
      let pending = PendingTerminalCheck(readerId: readerId, reference: reference, checkId: nil)
      _ = try await accessToken(stored, via: transport)
      try persist(pending, for: stored)
      let response = try await authorized(
        "POST", "proximity-verifications", body: ["terminalId": readerId, "reference": reference])
      guard response.isSuccess else {
        let error = response.serverError
        let readerGone = response.status == 404 && error.errorCode == "terminal_not_found"
        if readerGone || [400, 403, 409, 422].contains(response.status) {
          try? store.clearPending { $0 == pending }
        }
        if readerGone { throw TerminalError.readerUnavailable(readers: try? await readers()) }
        if response.status == 409, Self.busyCodes.contains(error.errorCode ?? "") { throw TerminalError.readerBusy }
        throw TerminalError.unavailable(underlying: error)
      }
      let check = try response.decode(TerminalCheck.self)
      if check.isFinished {
        try? store.clearPending { $0 == pending }
      } else {
        try persist(PendingTerminalCheck(readerId: readerId, reference: reference, checkId: check.id), for: stored)
      }
      return check
    }
  }

  /// Sends a pending check again so the reader wakes. Authsignal returns the same check while it is
  /// still the reader's active one. If it ended in between and Authsignal made a new check, the new one
  /// is cancelled. When the reader has left the location, the check is cancelled and forgotten, and
  /// ``TerminalError/readerUnavailable(readers:)`` is thrown so the sale can move to another reader. Any
  /// other failure returns `check` as fetched.
  private func wake(_ check: TerminalCheck, reference: String) async throws -> TerminalCheck {
    let response: HTTPResponse
    do {
      response = try await authorized(
        "POST", "proximity-verifications", body: ["terminalId": check.readerId, "reference": reference])
    } catch is CancellationError {
      throw CancellationError()
    } catch {
      return check
    }
    if response.status == 404, response.serverError.errorCode == "terminal_not_found" {
      await cancelEvenIfCallerIsCancelled(check.id)
      try? store.clearPending { $0.checkId == check.id }
      throw TerminalError.readerUnavailable(readers: try? await readers())
    }
    guard response.isSuccess, let woken = try? response.decode(TerminalCheck.self) else { return check }
    guard woken.id != check.id else {
      if woken.isFinished { try? store.clearPending { $0.checkId == check.id } }
      return woken
    }
    await cancelEvenIfCallerIsCancelled(woken.id)
    do {
      return try await self.check(id: check.id)
    } catch is CancellationError {
      throw CancellationError()
    } catch TerminalError.checkNotFound {
      throw TerminalError.checkNotFound
    } catch {
      return check
    }
  }

  /// Cancels a check from a separate task, so the request still goes out when the caller is cancelled.
  private func cancelEvenIfCallerIsCancelled(_ id: String) async {
    _ = await Task { try? await self.cancelCheck(id: id) }.value
  }

  /// The current state of a check.
  public func check(id: String) async throws -> TerminalCheck {
    try await checkRequest("GET", "proximity-verifications/\(Transport.segment(id))", id: id, body: nil)
  }

  /// Asks Authsignal to cancel a check, so the reader stops. Returns the check's state afterwards. That
  /// is `cancelled`, or the final state when the result was already recorded. If the reader is already
  /// verifying a credential it can still be `verifying`: keep following it with
  /// ``checkUpdates(for:)`` until it finishes.
  @discardableResult
  public func cancelCheck(id: String) async throws -> TerminalCheck {
    try await checkRequest("POST", "proximity-verifications/\(Transport.segment(id))/cancel", id: id, body: [:])
  }

  /// Forgets the pending check on this device. It does not cancel the check; call
  /// ``cancelCheck(id:)`` first when it has an ID.
  public func discardPendingCheck() async throws {
    try await operations.run {
      guard try currentPairing() != nil else { return }
      do { try store.clearPending() } catch { throw TerminalError.unavailable(underlying: error) }
    }
  }

  /// The check, then its state each time it changes, until it finishes.
  ///
  /// It polls once a second, only while you iterate. Network and server errors are retried with
  /// backoff until a minute after the check's `expiresAt`. Iterate it in a task you cancel when the
  /// screen goes away, and don't keep the stream after you stop iterating.
  public func checkUpdates(for check: TerminalCheck) -> AsyncThrowingStream<TerminalCheck, Error> {
    let poll = Poll(check)
    return AsyncThrowingStream(unfolding: { [self] in
      if poll.done { return nil }
      if !poll.started {
        poll.started = true
        poll.done = check.isFinished
        return check
      }
      var failures = 0
      while true {
        try await Task.sleep(nanoseconds: UInt64(min(failures, 4) + 1) * 1_000_000_000)
        do {
          let latest = try await self.check(id: check.id)
          failures = 0
          poll.deadline = latest.expiresAt.addingTimeInterval(60)
          guard latest.status != poll.last else { continue }
          poll.last = latest.status
          poll.done = latest.isFinished
          return latest
        } catch  where Self.isTransient(error) {
          failures += 1
          if transport.clock.now > poll.deadline { throw error }
        }
      }
    })
  }

  // MARK: Internals

  private func checkRequest(_ method: String, _ path: String, id: String, body: [String: Any]?) async throws
    -> TerminalCheck
  {
    let response = try await authorized(method, path, body: body)
    if response.status == 404, response.serverError.errorCode == "verification_not_found" {
      try? store.clearPending { $0.checkId == id }
      throw TerminalError.checkNotFound
    }
    guard response.isSuccess else { throw TerminalError.unavailable(underlying: response.serverError) }
    let check = try response.decode(TerminalCheck.self)
    if check.isFinished { try? store.clearPending { $0.checkId == id } }
    return check
  }

  private func persist(_ pending: PendingTerminalCheck, for stored: StoredPairing) throws {
    let saved: Bool
    do {
      saved = try store.setPending(pending, controllerId: stored.pairing.controllerId)
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
    guard saved else { throw TerminalError.notPaired }
  }

  /// Sends with the access token. Refreshes the token and retries once on 401.
  private func authorized(_ method: String, _ path: String, body: [String: Any]?) async throws -> HTTPResponse {
    guard let stored = try currentPairing() else { throw TerminalError.notPaired }
    let token = try await accessToken(stored, via: transport)
    let response = try await transport.send(method, path, authorization: "Bearer " + token, body: body)
    guard response.status == 401 else { return response }
    let fresh = try await accessToken(stored, via: transport, rejected: token)
    return try await transport.send(method, path, authorization: "Bearer " + fresh, body: body)
  }

  private func accessToken(_ stored: StoredPairing, via transport: Transport, rejected: String? = nil) async throws
    -> String
  {
    try await tokens.token(for: stored.pairing.controllerId, rejected: rejected) { [self] in
      try await issueToken(stored, via: transport)
    }
  }

  private func issueToken(_ stored: StoredPairing, via transport: Transport) async throws -> IssuedToken {
    var resynced = false
    var withMetadata = true
    while true {
      let assertion: String
      do {
        assertion = try prove(stored, audience: Self.tokenAudience)
      } catch TerminalError.keyLost {
        if controllerBeingDeleted.get() != stored.pairing.controllerId,
          (try? store.remove(controllerId: stored.pairing.controllerId)) == true
        {
          await tokens.reset()
          hub.emit(.keyLost(location: stored.pairing.location))
        }
        throw TerminalError.keyLost
      }
      let response = try await transport.send(
        "POST", "controllers/\(Transport.segment(stored.pairing.controllerId))/token",
        authorization: "Bearer " + assertion, body: withMetadata ? ["device": device, "client": Self.client] : [:])
      if response.isSuccess { return try response.decode(IssuedToken.self) }
      let error = response.serverError
      if response.status == 400, withMetadata {
        withMetadata = false
        continue
      }
      if response.status == 401, error.errorCode == "assertion_expired", !resynced {
        resynced = true
        continue
      }
      if response.status == 404, error.errorCode == "controller_removed" {
        try await removed(stored, error)
      }
      throw TerminalError.unavailable(underlying: error)
    }
  }

  /// Wipes the pairing when Authsignal says the controller is gone and it is still the stored pairing.
  /// While this device is deleting that controller itself, the caller does the removal and reports it.
  private func removed(_ stored: StoredPairing, _ error: TerminalServerError) async throws {
    let controllerId = stored.pairing.controllerId
    if controllerBeingDeleted.get() == controllerId { throw TerminalError.removed }
    guard (try? store.remove(controllerId: controllerId)) == true else {
      throw TerminalError.unavailable(underlying: error)
    }
    await tokens.reset()
    hub.emit(.removed(location: stored.pairing.location))
    throw TerminalError.removed
  }

  /// An ES256 JWT `{aud, sub, iat, exp, jti}` signed with the device key, with iat from the server-corrected clock.
  private func prove(_ stored: StoredPairing, audience: String) throws -> String {
    let iat = Int(transport.clock.now.timeIntervalSince1970)
    let claims = Assertion(
      aud: audience, sub: stored.pairing.controllerId, iat: iat, exp: iat + 60, jti: UUID().uuidString)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    do {
      let header = Data(#"{"alg":"ES256","typ":"JWT"}"#.utf8).base64URLEncoded
      let signingInput = header + "." + (try encoder.encode(claims)).base64URLEncoded
      let signature = try deviceKey.sign(stored.keyId, Data(signingInput.utf8))
      return signingInput + "." + signature.base64URLEncoded
    } catch is DeviceKeyLost {
      throw TerminalError.keyLost
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
  }

  private static func sameBase(_ a: URL, _ b: URL) -> Bool {
    Transport.normalized(a) == Transport.normalized(b)
  }

  /// The stored claim for this code, or a new key for it.
  private func keyedClaim(code: String) throws -> PendingClaim {
    if let stored = try? store.claim(), Self.normalizedCode(stored.code) == code, Self.sameBase(stored.baseURL, baseURL)
    {
      return stored
    }
    do {
      let claim = PendingClaim(code: code, keyId: try deviceKey.generateKey(), baseURL: baseURL)
      try store.setClaim(claim)
      return claim
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
  }

  /// The code as Authsignal reads it: upper case, without spaces or dashes, with I and L read as 1
  /// and O as 0. Nil when it can't be a pairing code.
  static func normalizedCode(_ input: String) -> String? {
    let code = String(
      String.UnicodeScalarView(input.uppercased().unicodeScalars.filter { !codeSeparators.contains($0) })
    )
    .replacingOccurrences(of: "I", with: "1").replacingOccurrences(of: "L", with: "1")
    .replacingOccurrences(of: "O", with: "0")
    let alphabet = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    return code.count == 10 && code.allSatisfy(alphabet.contains) ? code : nil
  }

  /// What JavaScript's `\\s` matches, plus `-`, as Authsignal strips them from a code.
  private static let codeSeparators = CharacterSet(
    charactersIn: "-\t\n\u{0B}\u{0C}\r \u{A0}\u{1680}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}"
  )
  .union(CharacterSet(charactersIn: "\u{2000}"..."\u{200A}"))

  private static func isNetworkLoss(_ error: URLError) -> Bool {
    [.networkConnectionLost, .notConnectedToInternet, .timedOut, .cannotConnectToHost].contains(error.code)
  }

  /// A network error, or a server error worth retrying.
  static func isTransient(_ error: Error) -> Bool {
    guard case TerminalError.unavailable(let underlying) = error else { return false }
    if let network = underlying as? URLError { return network.code != .appTransportSecurityRequiresSecureConnection }
    if let server = underlying as? TerminalServerError {
      return server.status >= 500 || [408, 429].contains(server.status)
    }
    return false
  }

  /// The device's platform, manufacturer, model, OS, Authsignal SDK version and how its pairing key is protected.
  var device: [String: String] {
    var system = utsname()
    uname(&system)
    let model = withUnsafeBytes(of: &system.machine) { bytes in
      String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }
    let process = ProcessInfo.processInfo
    let onMac = process.isMacCatalystApp || process.isiOSAppOnMac
    let os = process.operatingSystemVersion
    let values: [String: String?] = [
      "platform": onMac ? "macos" : "ios",
      "manufacturer": "Apple",
      "model": model,
      "osName": onMac ? "macOS" : model.hasPrefix("iPad") ? "iPadOS" : "iOS",
      "osVersion": "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
      "keyProtection": deviceKey.protection,
      "appVersion": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
      "sdkVersion": Self.sdkVersion,
    ]
    return values.compactMapValues { $0.flatMap(Self.printableASCII) }
  }

  /// The app, as OAuth client metadata (RFC 7591 `client_name`, `software_id` and `software_version`).
  static var client: [String: String] {
    let info = Bundle.main.infoDictionary ?? [:]
    var values: [String: String] = [:]
    values["clientName"] = ((info["CFBundleDisplayName"] ?? info["CFBundleName"]) as? String).flatMap(displayText)
    values["softwareId"] = Bundle.main.bundleIdentifier.flatMap(printableASCII)
    values["softwareVersion"] = (info["CFBundleShortVersionString"] as? String).flatMap(printableASCII)
    return values
  }

  /// The value when Authsignal accepts it as printable ASCII, cut to 100 characters.
  static func printableASCII(_ value: String) -> String? {
    value.unicodeScalars.allSatisfy({ (0x20...0x7E).contains($0.value) }) ? String(value.prefix(100)) : nil
  }

  /// The value without control, format or line-break characters, cut to 100 Unicode scalars.
  static func displayText(_ value: String) -> String? {
    let kept = value.unicodeScalars.filter {
      ![.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory)
    }
    var text = String.UnicodeScalarView()
    text.append(contentsOf: kept.prefix(100))
    return text.isEmpty ? nil : String(text)
  }
}

private struct Assertion: Encodable {
  let aud: String
  let sub: String
  let iat: Int
  let exp: Int
  let jti: String
}

private struct Claimed: Decodable {
  let controllerId: String
  let name: String
  let location: TerminalPairing.Location
  let tenantName: String?
}

private struct Profile: Decodable {
  let terminals: [TerminalReader]
}

/// The polling state behind ``TerminalController/checkUpdates(for:)``. Only the stream's iterator touches it.
private final class Poll: @unchecked Sendable {
  var started = false
  var done = false
  var last: TerminalCheck.Status?
  var deadline: Date

  init(_ check: TerminalCheck) {
    last = check.status
    deadline = check.expiresAt.addingTimeInterval(60)
  }
}
