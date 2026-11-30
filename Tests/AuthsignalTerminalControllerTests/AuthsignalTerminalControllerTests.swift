import CryptoKit
import XCTest

@testable import AuthsignalTerminalController

final class AuthsignalTerminalControllerTests: XCTestCase {
  private let base = URL(string: "https://api.example.com")!
  private let controllerId = "0b8f2a3c-1d2e-4f5a-8b6c-7d8e9f0a1b2c"
  private var storage = PairingStore.MemoryItems()

  override func setUp() {
    storage = PairingStore.MemoryItems()
    MockServer.reset()
  }

  func testPairAndTokenRequestsCarryTheKeyAndMetadata() async throws {
    let key = FakeDeviceKey()
    let serverNow = Date().addingTimeInterval(3600)
    MockServer.handle { request in
      switch request.url!.path {
      case "/v1/terminal/controllers/claim": return (200, self.claimBody, serverNow)
      case "/v1/terminal/controllers/\(self.controllerId)/token": return (200, self.token("t1", 600), nil)
      default: return (200, self.profileBody, nil)
      }
    }
    let terminal = client(key)
    try await terminal.pair(code: "ABCD-efgh 12")
    let readers = try await terminal.readers()
    XCTAssertEqual(readers.map(\.terminalId), ["reader-1"])
    XCTAssertTrue(readers[0].online)

    let claim = MockServer.requests[0]
    XCTAssertEqual(claim.json["code"] as? String, "ABCD-efgh 12")
    XCTAssertEqual(claim.json["publicKey"] as? [String: String], key.jwk)
    let device = try XCTUnwrap(claim.json["device"] as? [String: String])
    XCTAssertEqual(device["keyProtection"], "software")
    XCTAssertEqual(device["platform"], "ios")
    XCTAssertEqual(device["manufacturer"], "Apple")
    XCTAssertNotNil(device["osVersion"])
    XCTAssertNotNil(device["sdkVersion"])
    XCTAssertNotNil(claim.json["client"] as? [String: String])

    let token = MockServer.requests[1]
    XCTAssertEqual(token.method, "POST")
    let claims = try key.verify(XCTUnwrap(token.header("Authorization")?.replacingOccurrences(of: "Bearer ", with: "")))
    XCTAssertEqual(claims["aud"] as? String, "authsignal:terminal:controller:token")
    XCTAssertEqual(claims["sub"] as? String, controllerId)
    XCTAssertEqual(Double(claims["iat"] as! Int), serverNow.timeIntervalSince1970, accuracy: 5)
    XCTAssertEqual(token.json["device"] as? [String: String], device)
    XCTAssertNotNil(token.json["client"] as? [String: String])

    let profile = MockServer.requests[2]
    XCTAssertEqual(profile.url.path, "/v1/terminal/controller")
    XCTAssertEqual(profile.header("Authorization"), "Bearer t1")
  }

  func testUnpairSendsADeviceProof() async throws {
    let key = FakeDeviceKey()
    MockServer.handle { request in
      switch request.url!.path {
      case "/v1/terminal/controllers/claim": return (200, self.claimBody, nil)
      case "/v1/terminal/controllers/\(self.controllerId)/token": return (200, self.token("t1", 600), nil)
      default: return (204, "", nil)
      }
    }
    let terminal = client(key)
    try await terminal.pair(code: "CODE")
    let confirmed = try await terminal.unpair()
    XCTAssertTrue(confirmed)
    XCTAssertNil(terminal.pairing)

    let unpair = try XCTUnwrap(MockServer.requests.last)
    XCTAssertEqual(unpair.method, "DELETE")
    XCTAssertEqual(unpair.header("Authorization"), "Bearer t1")
    let proof = try XCTUnwrap(unpair.header("X-Authsignal-Device-Proof")?.replacingOccurrences(of: "Bearer ", with: ""))
    XCTAssertEqual(try key.verify(proof)["aud"] as? String, "authsignal:terminal:controller:unpair")
  }

  func testUnpairRefusedForItsProofIsNotConfirmed() async throws {
    MockServer.handle { request in
      switch request.url!.path {
      case "/v1/terminal/controllers/claim": return (200, self.claimBody, nil)
      case "/v1/terminal/controllers/\(self.controllerId)/token": return (200, self.token("t1", 600), nil)
      default: return (401, #"{"error":"unauthorized","errorCode":"assertion_invalid"}"#, nil)
      }
    }
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: "CODE")
    let confirmed = try await terminal.unpair()
    XCTAssertFalse(confirmed)
    XCTAssertNil(terminal.pairing)
  }

  func testMetadataKeepsOnlyValuesAuthsignalAccepts() {
    XCTAssertEqual(TerminalController.printableASCII("1.2.0"), "1.2.0")
    XCTAssertNil(TerminalController.printableASCII("1.0 β"))
    XCTAssertEqual(TerminalController.displayText("Caf\u{E9} \u{202E}POS\n"), "Caf\u{E9} POS")
    XCTAssertEqual(TerminalController.displayText(String(repeating: "e\u{301}", count: 60))?.unicodeScalars.count, 100)
    XCTAssertNil(TerminalController.displayText("\u{200B}"))
  }

  func testTokenIsCachedRefreshedNearExpiryAndRetriedOnceOn401() async throws {
    var issued = 0
    var refuse: String? = nil
    MockServer.handle { request in
      switch request.url!.path {
      case "/v1/terminal/controllers/claim": return (200, self.claimBody, nil)
      case "/v1/terminal/controllers/\(self.controllerId)/token":
        issued += 1
        return (200, self.token("t\(issued)", issued == 3 ? 30 : 600), nil)
      default:
        if let refused = refuse, request.value(forHTTPHeaderField: "Authorization") == "Bearer " + refused {
          return (401, #"{"error":"unauthorized"}"#, nil)
        }
        return (200, self.profileBody, nil)
      }
    }
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: "CODE")
    _ = try await terminal.readers()
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 1)

    refuse = "t1"
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 2)
    XCTAssertEqual(MockServer.requests.suffix(3).map { $0.header("Authorization") ?? "" }.map { $0.prefix(9) },
      ["Bearer t1", "Bearer ey", "Bearer t2"])

    refuse = "t2"
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 3)
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 4, "a token with under 60 seconds left is refreshed")

    refuse = "t4"
    MockServer.handle { _ in (401, #"{"error":"unauthorized"}"#, nil) }
    let before = MockServer.requests.count
    do {
      _ = try await terminal.readers()
      XCTFail("expected a refusal")
    } catch TerminalError.unavailable(let error as TerminalServerError) {
      XCTAssertEqual(error.status, 401)
    }
    XCTAssertEqual(MockServer.requests.count - before, 2, "one API call and one token request, no loop")
  }

  func testControllerRemovedWipesOnlyAMatchingPairing() async throws {
    MockServer.handle { request in
      if request.url!.path.hasSuffix("/claim") { return (200, self.claimBody, nil) }
      return (404, #"{"error":"not_found","errorCode":"controller_removed"}"#, nil)
    }
    let paired = client(FakeDeviceKey())
    try await paired.pair(code: "CODE")

    let elsewhere = TerminalController(
      baseURL: URL(string: "https://other.example.com")!, deviceKey: FakeDeviceKey(), session: MockServer.session,
      storage: .memory(storage))
    await assertThrows(try await elsewhere.readers()) {
      guard case TerminalError.unavailable = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNotNil(client(FakeDeviceKey()).pairing)

    MockServer.handle { _ in (404, #"Not Found"#, nil) }
    await assertThrows(try await paired.readers()) { _ in }
    XCTAssertNotNil(client(FakeDeviceKey()).pairing, "a bare 404 never removes the pairing")

    MockServer.handle { _ in (404, #"{"error":"not_found","errorCode":"controller_removed"}"#, nil) }
    var events = paired.events.makeAsyncIterator()
    await assertThrows(try await paired.readers()) {
      guard case TerminalError.removed = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNil(paired.pairing)
    XCTAssertNil(client(FakeDeviceKey()).pairing)
    let event = await events.next()
    XCTAssertEqual(event, .removed(location: .init(terminalLocationId: "loc", name: "Front bar")))
  }

  func testRefusedMetadataIsLeftOut() async throws {
    MockServer.handle { request in
      if request.bodyData.isEmpty == false,
        (try? JSONSerialization.jsonObject(with: request.bodyData) as? [String: Any])?["device"] != nil
      {
        return (400, #"{"error":"invalid_request"}"#, nil)
      }
      switch request.url!.path {
      case "/v1/terminal/controllers/claim": return (200, self.claimBody, nil)
      case "/v1/terminal/controllers/\(self.controllerId)/token": return (200, self.token("t1", 600), nil)
      default: return (200, self.profileBody, nil)
      }
    }
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: "CODE")
    _ = try await terminal.readers()
    let paths = MockServer.requests.map(\.url.path)
    XCTAssertEqual(paths.filter { $0.hasSuffix("/claim") }.count, 2)
    XCTAssertEqual(paths.filter { $0.hasSuffix("/token") }.count, 2)
    XCTAssertNil(MockServer.requests[1].json["device"])
    XCTAssertNil(MockServer.requests[3].json["device"])
  }

  func testRefusedClaimIsForgotten() async throws {
    MockServer.handle { _ in (400, #"{"error":"invalid_request"}"#, nil) }
    await assertThrows(try await client(FakeDeviceKey()).pair(code: "CODE")) {
      guard case TerminalError.unavailable = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNil(PairingStore(.memory(storage)).claim, "a refused claim is not retried")
  }

  func testLostClaimResponseIsSentAgainWithTheSameKey() async throws {
    let key = FakeDeviceKey()
    var claims = 0
    MockServer.handle { _ in
      claims += 1
      return claims <= 2 ? (503, #"{"error":"unavailable"}"#, nil) : (200, self.claimBody, nil)
    }
    let terminal = client(key)
    await assertThrows(try await terminal.pair(code: "CODE")) {
      guard case TerminalError.unavailable = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertEqual(claims, 2, "a 5xx is retried once")
    try await terminal.pair(code: "CODE")
    XCTAssertEqual(key.generated, 1, "a claim keeps its key")
    let sent = MockServer.requests.map { $0.json["publicKey"] as? [String: String] }
    XCTAssertEqual(sent.count, 3)
    XCTAssertTrue(sent.allSatisfy { $0 != nil && $0 == sent[0] }, "every claim carries the same key")
    XCTAssertNil(PairingStore(.memory(storage)).claim)
  }

  func testLostDeviceKeyRemovesThePairing() async throws {
    let key = FakeDeviceKey()
    MockServer.handle { _ in (200, self.claimBody, nil) }
    let terminal = client(key)
    try await terminal.pair(code: "CODE")
    key.keyLost = true
    var events = terminal.events.makeAsyncIterator()
    await assertThrows(try await terminal.readers()) {
      guard case TerminalError.keyLost = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNil(terminal.pairing)
    let event = await events.next()
    XCTAssertEqual(event, .keyLost(location: .init(terminalLocationId: "loc", name: "Front bar")))
  }

  func testCompletedCheckDecodesAsAuthsignalSendsIt() throws {
    let json = """
      {
        "verificationId": "v1", "terminalId": "t1", "optionId": null, "optionName": null,
        "reference": "sale-42", "status": "COMPLETED", "createdAt": "2026-11-30T00:00:00.000Z",
        "expiresAt": "2026-11-30T00:02:00.000Z", "resultExpiresAt": "2026-11-30T00:10:00.000Z",
        "result": {
          "state": "RESPONSE_RECEIVED", "actionState": "CHALLENGE_SUCCEEDED",
          "claims": {"org.iso.18013.5.1/age_over_18": true},
          "credentials": [{
            "docType": "org.iso.18013.5.1.mDL",
            "claims": {"org.iso.18013.5.1": {"age_over_18": true, "family_name": "Smith"}},
            "issuer": {"trusted": true, "authority": "NZTA", "country": "NZ"},
            "validity": {"validFrom": "2026-01-01T00:00:00Z", "validUntil": "2031-01-01T00:00:00Z"}
          }]
        }
      }
      """
    let check = try JSONDecoder().decode(TerminalCheck.self, from: Data(json.utf8))

    XCTAssertTrue(check.isFinished)
    XCTAssertNil(check.optionId)
    XCTAssertEqual(check.result?.actionState, "CHALLENGE_SUCCEEDED")
    let credential = try XCTUnwrap(check.result?.credentials.first)
    XCTAssertEqual(credential.claims["org.iso.18013.5.1"]?["age_over_18"], .bool(true))
    XCTAssertEqual(credential.issuer?.authority, "NZTA")
    XCTAssertEqual(credential.credentialValidUntil, "2031-01-01T00:00:00Z")
  }

  func testPairThrowsUnsupportedDeviceWithoutASecureEnclave() async {
    let key = FakeDeviceKey()
    key.supported = false
    await assertThrows(try await client(key).pair(code: "CODE")) {
      guard case TerminalError.unsupportedDevice = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertTrue(MockServer.requests.isEmpty)
  }

  // MARK: Helpers

  private var claimBody: String {
    #"{"controllerId":"\#(controllerId)","name":"Till 1","location":{"terminalLocationId":"loc","name":"Front bar"},"tenantName":"Cafe"}"#
  }
  private let profileBody =
    #"{"controllerId":"c","name":"Till 1","tenantName":"Cafe","location":{"terminalLocationId":"loc","name":"Front bar"},"terminals":[{"terminalId":"reader-1","name":"Bar","online":true,"lastSeenAt":"2026-11-23T00:00:00Z"}]}"#

  private func token(_ value: String, _ expiresIn: Int) -> String {
    #"{"accessToken":"\#(value)","expiresAt":"2030-01-01T00:00:00Z","expiresIn":\#(expiresIn)}"#
  }

  private func client(_ key: FakeDeviceKey) -> TerminalController {
    TerminalController(baseURL: base, deviceKey: key, session: MockServer.session, storage: .memory(storage))
  }

  private func assertThrows<T>(
    _ expression: @autoclosure () async throws -> T, file: StaticString = #filePath, line: UInt = #line,
    _ check: (Error) -> Void
  ) async {
    do {
      _ = try await expression()
      XCTFail("expected an error", file: file, line: line)
    } catch { check(error) }
  }
}

private final class FakeDeviceKey: DeviceKey, @unchecked Sendable {
  var supported = true
  var keyLost = false
  var generated = 0
  private let key = P256.Signing.PrivateKey()
  var isSupported: Bool { supported }
  var protection: String { "software" }

  var jwk: [String: String] {
    let raw = key.publicKey.rawRepresentation
    return ["kty": "EC", "crv": "P-256", "x": raw.prefix(32).base64URLEncoded, "y": raw.suffix(32).base64URLEncoded]
  }

  func generateKey() throws -> String {
    generated += 1
    return "key-1"
  }

  func publicJWK(_ keyId: String) throws -> [String: String] { jwk }

  func sign(_ keyId: String, _ data: Data) throws -> Data {
    if keyLost { throw DeviceKeyLost() }
    return try key.signature(for: data).rawRepresentation
  }

  /// The claims of a JWT signed by this key.
  func verify(_ jwt: String) throws -> [String: Any] {
    let parts = jwt.split(separator: ".").map(String.init)
    let signature = try P256.Signing.ECDSASignature(rawRepresentation: XCTUnwrap(Data(base64URL: parts[2])))
    XCTAssertTrue(key.publicKey.isValidSignature(signature, for: Data((parts[0] + "." + parts[1]).utf8)))
    return try JSONSerialization.jsonObject(with: XCTUnwrap(Data(base64URL: parts[1]))) as! [String: Any]
  }
}

extension Data {
  fileprivate init?(base64URL: String) {
    var value = base64URL.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    value += String(repeating: "=", count: (4 - value.count % 4) % 4)
    self.init(base64Encoded: value)
  }
}

private struct Recorded {
  let method: String
  let url: URL
  let headers: [String: String]
  let body: Data

  func header(_ name: String) -> String? { headers.first { $0.key.lowercased() == name.lowercased() }?.value }
  var json: [String: Any] { (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:] }
}

private final class MockServer: URLProtocol {
  typealias Handler = (URLRequest) -> (Int, String, Date?)
  nonisolated(unsafe) static var handler: Handler = { _ in (500, "", nil) }
  nonisolated(unsafe) static var requests: [Recorded] = []
  static let session: URLSession = {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [MockServer.self]
    return Transport.makeSession(configuration)
  }()

  static func reset() {
    requests = []
    handler = { _ in (500, "", nil) }
  }

  static func handle(_ handler: @escaping Handler) { self.handler = handler }

  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  override func startLoading() {
    Self.requests.append(
      Recorded(
        method: request.httpMethod ?? "GET", url: request.url!, headers: request.allHTTPHeaderFields ?? [:],
        body: request.bodyData))
    let (status, body, date) = Self.handler(request)
    var headers = ["Content-Type": "application/json"]
    if let date {
      let formatter = DateFormatter()
      formatter.locale = Locale(identifier: "en_US_POSIX")
      formatter.timeZone = TimeZone(identifier: "GMT")
      formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
      headers["Date"] = formatter.string(from: date)
    }
    let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: Data(body.utf8))
    client?.urlProtocolDidFinishLoading(self)
  }

  override func stopLoading() {}
}

extension URLRequest {
  fileprivate var bodyData: Data {
    if let httpBody { return httpBody }
    guard let stream = httpBodyStream else { return Data() }
    stream.open()
    defer { stream.close() }
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 1024)
    while stream.hasBytesAvailable {
      let count = stream.read(&buffer, maxLength: buffer.count)
      if count <= 0 { break }
      data.append(buffer, count: count)
    }
    return data
  }
}
