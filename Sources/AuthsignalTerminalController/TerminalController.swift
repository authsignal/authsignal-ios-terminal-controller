import CryptoKit
import Foundation

/// Pairs this device with a terminal location and sends proximity checks to the location's readers.
///
/// The device proves itself with a Secure Enclave key: Authsignal gets its public key when the device
/// pairs, and each access token and unpair is bought with a short-lived JWT signed by it. Authsignal
/// also records the app (as OAuth client metadata), the device platform, model and OS, and how the key is
/// protected. Authsignal refusing this metadata never blocks pairing or a token: the SDK sends the request
/// again without it.
///
/// Use one instance per app.
public final class TerminalController: Sendable {
  /// The Authsignal API base URL, for example `https://api.authsignal.com`.
  public let baseURL: URL

  private let transport: Transport
  private let deviceKey: DeviceKey
  private let store: PairingStore
  private let tokens = AccessTokens()
  private let hub = EventHub()

  static let tokenAudience = "authsignal:terminal:controller:token"
  static let unpairAudience = "authsignal:terminal:controller:unpair"
  static let sdkVersion = "0.1.0"

  /// Creates a client. Pairings are kept in the Keychain and restored on the next launch.
  public convenience init(baseURL: URL) {
    self.init(
      baseURL: baseURL, deviceKey: SecureEnclaveDeviceKey(), session: Transport.makeSession(),
      storage: .keychain(service: "com.authsignal.terminal-controller"))
  }

  init(baseURL: URL, deviceKey: DeviceKey, session: URLSession, storage: PairingStore.Backend) {
    self.baseURL = baseURL
    self.deviceKey = deviceKey
    store = PairingStore(storage)
    transport = Transport(baseURL: baseURL, session: session, clock: ServerClock())
  }

  /// The current pairing, or nil when this device is not paired.
  public var pairing: TerminalPairing? { store.pairing }

  /// A check that started and has not finished, restored after relaunch.
  public var pendingCheck: PendingTerminalCheck? { store.pending }

  /// Pairing changes. Each access returns a new stream.
  public var events: AsyncStream<TerminalEvent> { hub.stream() }

  // MARK: Pairing

  /// Pairs this device with the location that issued `code`. Replaces any current pairing.
  ///
  /// If the result of a claim is not known (no network, or a server error), call again with the
  /// same code. The SDK sends the same key again.
  @discardableResult
  public func pair(code: String) async throws -> TerminalPairing {
    guard deviceKey.isSupported else { throw TerminalError.unsupportedDevice }
    guard store.pending == nil else { throw TerminalError.checkPending }
    let claim = try keyedClaim(code: code)
    let publicKey: [String: String]
    do {
      publicKey = try deviceKey.publicJWK(claim.keyId)
    } catch {
      try? store.setClaim(nil)
      throw TerminalError.unavailable(underlying: error)
    }
    let body: [String: Any] = ["code": code, "publicKey": publicKey]
    var response = try await sendClaim(body.merging(["device": device, "client": Self.client]) { $1 })
    if response.status == 400 {
      response = try await sendClaim(body)
    }
    let error = response.serverError
    if (400..<500).contains(response.status), ![408, 429].contains(response.status) {
      try? store.setClaim(nil)
    }
    switch (response.status, error.errorCode) {
    case (200..<300, _): break
    case (404, _): throw TerminalError.invalidCode
    default: throw TerminalError.unavailable(underlying: error)
    }
    let claimed = try response.decode(Claimed.self)
    let pairing = TerminalPairing(
      controllerId: claimed.controllerId, name: claimed.name, location: claimed.location,
      tenantName: claimed.tenantName, baseURL: baseURL, keyId: claim.keyId)
    do {
      try store.setPairing(pairing)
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

  /// Unpairs this device. It forgets the pairing even when Authsignal cannot be reached.
  /// - Returns: true when Authsignal confirmed the controller is gone.
  @discardableResult
  public func unpair() async throws -> Bool {
    guard let pairing = store.pairing else { return true }
    guard store.pending == nil else { throw TerminalError.checkPending }
    var confirmed = false
    do {
      let token = try await accessToken(pairing)
      for attempt in 0..<2 {
        let proof = try prove(pairing, audience: Self.unpairAudience)
        let response = try await transport.send(
          "DELETE", "controller", authorization: "Bearer " + token,
          headers: ["X-Authsignal-Device-Proof": "Bearer " + proof], body: nil)
        if response.status == 401, let code = response.serverError.errorCode, code.hasPrefix("assertion_") {
          // An expired proof is sent again with the corrected clock.
          if attempt == 0, code == "assertion_expired" { continue }
          break
        }
        confirmed = response.isSuccess || [401, 404].contains(response.status)
        break
      }
    } catch TerminalError.removed {
      confirmed = true
    } catch {}
    if store.remove(controllerId: pairing.controllerId) {
      await tokens.reset()
      hub.emit(.unpaired)
    }
    return confirmed
  }

  // MARK: Readers and checks

  /// The readers in the paired location.
  public func readers() async throws -> [TerminalReader] {
    let response = try await authorized("GET", "controller", body: nil)
    guard response.isSuccess else { throw TerminalError.unavailable(underlying: response.serverError) }
    return try response.decode(Profile.self).terminals
  }

  /// Sends a check to a reader. Calling again with the same reader and reference resumes the same check.
  /// Throws ``TerminalError/checkPending`` while a different check is pending.
  public func startCheck(on readerId: String, reference: String) async throws -> TerminalCheck {
    guard store.pairing != nil else { throw TerminalError.notPaired }
    var pending = PendingTerminalCheck(readerId: readerId, reference: reference, checkId: nil)
    if let stored = store.pending {
      guard stored.readerId == readerId, stored.reference == reference else { throw TerminalError.checkPending }
      pending = stored
    }
    try persist(pending)
    let response = try await authorized(
      "POST", "proximity-verifications", body: ["terminalId": readerId, "reference": reference])
    if !response.isSuccess {
      let error = response.serverError
      let readerGone = response.status == 404 && error.errorCode == "terminal_not_found"
      // A definite refusal created nothing, so a check with no ID can be forgotten.
      if pending.checkId == nil, readerGone || [400, 403, 409, 422].contains(response.status) {
        try? store.setPending(nil)
      }
      if readerGone { throw TerminalError.readerUnavailable(readers: (try? await readers()) ?? []) }
      throw TerminalError.unavailable(underlying: error)
    }
    let check = try response.decode(TerminalCheck.self)
    pending.checkId = check.id
    try persist(check.isFinished ? nil : pending)
    return check
  }

  /// The current state of a check.
  public func check(id: String) async throws -> TerminalCheck {
    try await checkRequest("GET", "proximity-verifications/\(Transport.segment(id))", id: id, body: nil)
  }

  /// Cancels a check. The reader stops and the check ends as `CANCELLED`.
  @discardableResult
  public func cancel(_ id: String) async throws -> TerminalCheck {
    try await checkRequest("POST", "proximity-verifications/\(Transport.segment(id))/cancel", id: id, body: [:])
  }

  /// Forgets the pending check on this device. It does not cancel the check; call ``cancel(_:)``
  /// first when the check has an ID.
  public func discardPendingCheck() {
    try? store.setPending(nil)
  }

  /// Polls a check every second until it finishes.
  public func updates(for id: String) -> AsyncThrowingStream<TerminalCheck, Error> {
    AsyncThrowingStream { continuation in
      let task = Task {
        do {
          while true {
            let check = try await self.check(id: id)
            continuation.yield(check)
            if check.isFinished { break }
            try await Task.sleep(nanoseconds: 1_000_000_000)
          }
          continuation.finish()
        } catch {
          continuation.finish(throwing: error)
        }
      }
      continuation.onTermination = { _ in task.cancel() }
    }
  }

  // MARK: Internals

  private func checkRequest(_ method: String, _ path: String, id: String, body: [String: Any]?) async throws
    -> TerminalCheck
  {
    let response = try await authorized(method, path, body: body)
    if response.status == 404, response.serverError.errorCode == "verification_not_found" {
      store.clearPending(checkId: id)
      throw TerminalError.checkNotFound
    }
    guard response.isSuccess else { throw TerminalError.unavailable(underlying: response.serverError) }
    let check = try response.decode(TerminalCheck.self)
    if check.isFinished { store.clearPending(checkId: id) }
    return check
  }

  private func persist(_ pending: PendingTerminalCheck?) throws {
    do {
      try store.setPending(pending)
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
  }

  /// Sends with the access token. Refreshes the token and retries once on 401.
  private func authorized(_ method: String, _ path: String, body: [String: Any]?) async throws -> HTTPResponse {
    guard let pairing = store.pairing else { throw TerminalError.notPaired }
    let token = try await accessToken(pairing)
    let response = try await transport.send(method, path, authorization: "Bearer " + token, body: body)
    guard response.status == 401 else { return response }
    let fresh = try await accessToken(pairing, rejected: token)
    return try await transport.send(method, path, authorization: "Bearer " + fresh, body: body)
  }

  private func accessToken(_ pairing: TerminalPairing, rejected: String? = nil) async throws -> String {
    try await tokens.token(for: pairing.controllerId, rejected: rejected) { [self] in
      try await issueToken(pairing)
    }
  }

  private func issueToken(_ pairing: TerminalPairing) async throws -> IssuedToken {
    var resynced = false
    var withMetadata = true
    while true {
      let assertion: String
      do {
        assertion = try prove(pairing, audience: Self.tokenAudience)
      } catch TerminalError.keyLost {
        if store.remove(controllerId: pairing.controllerId) {
          await tokens.reset()
          hub.emit(.keyLost(location: pairing.location))
        }
        throw TerminalError.keyLost
      }
      let response = try await transport.send(
        "POST", "controllers/\(Transport.segment(pairing.controllerId))/token",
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
        try await removed(pairing, error)
      }
      throw TerminalError.unavailable(underlying: error)
    }
  }

  /// Wipes the pairing when Authsignal says the controller is gone, and the pairing was made with this
  /// base URL and is still the stored one.
  private func removed(_ pairing: TerminalPairing, _ error: TerminalServerError) async throws {
    guard Self.sameBase(pairing.baseURL, baseURL), store.remove(controllerId: pairing.controllerId) else {
      throw TerminalError.unavailable(underlying: error)
    }
    await tokens.reset()
    hub.emit(.removed(location: pairing.location))
    throw TerminalError.removed
  }

  /// An ES256 JWT `{aud, sub, iat, exp, jti}` signed with the device key, with iat from the server-corrected clock.
  private func prove(_ pairing: TerminalPairing, audience: String) throws -> String {
    let iat = Int(transport.clock.now.timeIntervalSince1970)
    let claims = Assertion(aud: audience, sub: pairing.controllerId, iat: iat, exp: iat + 60, jti: UUID().uuidString)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    do {
      let header = Data(#"{"alg":"ES256","typ":"JWT"}"#.utf8).base64URLEncoded
      let signingInput = header + "." + (try encoder.encode(claims)).base64URLEncoded
      let signature = try deviceKey.sign(pairing.keyId, Data(signingInput.utf8))
      return signingInput + "." + signature.base64URLEncoded
    } catch is DeviceKeyLost {
      // Secure Enclave keys do not survive a restore to another device, but Keychain items can.
      throw TerminalError.keyLost
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
  }

  private static func sameBase(_ a: URL, _ b: URL) -> Bool {
    func normalized(_ url: URL) -> String {
      var value = url.absoluteString.lowercased()
      while value.hasSuffix("/") { value.removeLast() }
      return value
    }
    return normalized(a) == normalized(b)
  }

  /// The stored claim for this code, or a new key for it.
  private func keyedClaim(code: String) throws -> PendingClaim {
    if let stored = store.claim, stored.code == code, Self.sameBase(stored.baseURL, baseURL) { return stored }
    do {
      let claim = PendingClaim(code: code, keyId: try deviceKey.generateKey(), baseURL: baseURL)
      try store.setClaim(claim)
      return claim
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
  }

  private static func isNetworkLoss(_ error: URLError) -> Bool {
    [.networkConnectionLost, .notConnectedToInternet, .timedOut, .cannotConnectToHost].contains(error.code)
  }

  /// The device's platform, manufacturer, model, OS, Authsignal SDK version and how its pairing key is protected.
  var device: [String: String] {
    var system = utsname()
    uname(&system)
    let model = withUnsafeBytes(of: &system.machine) { bytes in
      String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }
    let process = ProcessInfo.processInfo
    let os = process.operatingSystemVersion
    let values: [String: String?] = [
      "platform": process.isMacCatalystApp ? "macos" : "ios",
      "manufacturer": "Apple",
      "model": model,
      "osName": process.isMacCatalystApp ? "macOS" : model.hasPrefix("iPad") ? "iPadOS" : "iOS",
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

final class EventHub: @unchecked Sendable {
  private let lock = NSLock()
  private var continuations: [UUID: AsyncStream<TerminalEvent>.Continuation] = [:]

  func stream() -> AsyncStream<TerminalEvent> {
    AsyncStream { continuation in
      let id = UUID()
      lock.locked { continuations[id] = continuation }
      continuation.onTermination = { [weak self] _ in
        self?.lock.locked { _ = self?.continuations.removeValue(forKey: id) }
      }
    }
  }

  func emit(_ event: TerminalEvent) {
    for continuation in lock.locked({ Array(continuations.values) }) { continuation.yield(event) }
  }
}
