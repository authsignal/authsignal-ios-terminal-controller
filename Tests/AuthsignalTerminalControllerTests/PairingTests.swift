import XCTest

@testable import AuthsignalTerminalController

final class PairingTests: TerminalControllerTestCase {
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
    try await terminal.pair(code: "abcd-efgh 12")
    let readers = try await terminal.readers()
    XCTAssertEqual(readers.map(\.id), ["reader-1"])
    XCTAssertEqual(readers[0].connectionStatus, .online)
    XCTAssertNotNil(readers[0].lastSeenAt)

    let claim = MockServer.requests[0]
    XCTAssertEqual(claim.json["code"] as? String, "ABCDEFGH12")
    XCTAssertEqual(claim.json["publicKey"] as? [String: String], key.jwk)
    XCTAssertTrue(claim.header("User-Agent")?.hasPrefix("AuthsignalTerminalController/") == true)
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

  func testBaseURLMayEndInV1AndOnlyAuthsignalsNotFoundIsAnInvalidCode() async throws {
    let terminal = TerminalController(
      baseURL: URL(string: "https://api.example.com/v1/")!, deviceKey: FakeDeviceKey(),
      session: MockServer.session, storage: .memory(storage))
    XCTAssertEqual(terminal.baseURL.absoluteString, "https://api.example.com")

    MockServer.handle { _ in (404, "Not Found", nil) }
    await assertThrows(try await terminal.pair(code: code)) {
      guard case TerminalError.unavailable = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertEqual(MockServer.requests.last?.url.path, "/v1/terminal/controllers/claim")

    MockServer.handle { _ in (404, #"{"error":"not_found","errorCode":"not_found","errorDescription":""}"#, nil) }
    await assertThrows(try await terminal.pair(code: code)) {
      guard case TerminalError.invalidCode = $0 else { return XCTFail("\($0)") }
    }

    let before = MockServer.requests.count
    await assertThrows(try await terminal.pair(code: "ABC")) {
      guard case TerminalError.invalidCode = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertEqual(MockServer.requests.count, before, "a code of the wrong shape is never sent")
  }

  func testPlainHTTPIsRefusedExceptToThisMachine() async {
    let terminal = TerminalController(
      baseURL: URL(string: "http://api.example.com")!, deviceKey: FakeDeviceKey(), session: MockServer.session,
      storage: .memory(storage))
    await assertThrows(try await terminal.pair(code: code)) {
      guard case TerminalError.unavailable(let error as URLError) = $0 else { return XCTFail("\($0)") }
      XCTAssertEqual(error.code, .appTransportSecurityRequiresSecureConnection)
    }
    XCTAssertTrue(MockServer.requests.isEmpty)
    XCTAssertTrue(Transport.isSecure(URL(string: "http://localhost:3000")!))
  }

  func testRefusedMetadataIsLeftOut() async throws {
    MockServer.handle { request in
      if (try? JSONSerialization.jsonObject(with: request.bodyData) as? [String: Any])?["device"] != nil {
        return (400, #"{"error":"invalid_request"}"#, nil)
      }
      switch request.url!.path {
      case "/v1/terminal/controllers/claim": return (200, self.claimBody, nil)
      case "/v1/terminal/controllers/\(self.controllerId)/token": return (200, self.token("t1", 600), nil)
      default: return (200, self.profileBody, nil)
      }
    }
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.readers()
    let paths = MockServer.requests.map(\.url.path)
    XCTAssertEqual(paths.filter { $0.hasSuffix("/claim") }.count, 2)
    XCTAssertEqual(paths.filter { $0.hasSuffix("/token") }.count, 2)
    XCTAssertNil(MockServer.requests[1].json["device"])
    XCTAssertNil(MockServer.requests[3].json["device"])
  }

  func testRefusedClaimIsForgotten() async throws {
    MockServer.handle { _ in (400, #"{"error":"invalid_request"}"#, nil) }
    await assertThrows(try await client(FakeDeviceKey()).pair(code: code)) {
      guard case TerminalError.unavailable = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNil(try PairingStore(.memory(storage)).claim(), "a refused claim is not retried")
  }

  func testLostClaimResponseIsSentAgainWithTheSameKeyEvenWhenTheCodeIsRetyped() async throws {
    let key = FakeDeviceKey()
    var claims = 0
    MockServer.handle { _ in
      claims += 1
      return claims <= 2 ? (503, #"{"error":"unavailable"}"#, nil) : (200, self.claimBody, nil)
    }
    let terminal = client(key)
    await assertThrows(try await terminal.pair(code: "ABCD-EFGH-JK")) {
      guard case TerminalError.unavailable = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertEqual(claims, 2, "a 5xx is retried once")
    try await terminal.pair(code: "abcd efgh jk")
    XCTAssertEqual(key.generated, 1, "a claim keeps its key")
    let sent = MockServer.requests.map { $0.json["publicKey"] as? [String: String] }
    XCTAssertEqual(sent.count, 3)
    XCTAssertTrue(sent.allSatisfy { $0 != nil && $0 == sent[0] }, "every claim carries the same key")
    XCTAssertNil(try PairingStore(.memory(storage)).claim())
  }

  func testPairThrowsUnsupportedDeviceWithoutASecureEnclave() async {
    let key = FakeDeviceKey()
    key.supported = false
    await assertThrows(try await client(key).pair(code: code)) {
      guard case TerminalError.unsupportedDevice = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertTrue(MockServer.requests.isEmpty)
  }

  func testPairingAgainClaimsTheNewCodeBeforeDeletingTheOldController() async throws {
    var claims = 0
    MockServer.handle(
      authsignalAPI(
        claim: {
          claims += 1
          return claims == 1 ? self.claimBody : self.claimBody.replacingOccurrences(of: self.controllerId, with: "c2")
        }, otherwise: { _ in (204, "", nil) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    var events = terminal.events.makeAsyncIterator()
    try await terminal.pair(code: "ZZZZ-ZZZZ-ZZ")
    let paths = MockServer.requests.map { "\($0.method) \($0.url.path)" }
    XCTAssertEqual(
      paths.suffix(3),
      [
        "POST /v1/terminal/controllers/claim", "POST /v1/terminal/controllers/\(controllerId)/token",
        "DELETE /v1/terminal/controller",
      ])
    XCTAssertEqual(terminal.pairing?.controllerId, "c2")
    let first = await events.next()
    XCTAssertEqual(first?.isPaired, true)
  }

  func testPairingAgainReportsAnOldControllerItCouldNotDelete() async throws {
    var claims = 0
    MockServer.handle(
      authsignalAPI(
        claim: {
          claims += 1
          return claims == 1 ? self.claimBody : self.claimBody.replacingOccurrences(of: self.controllerId, with: "c2")
        }, otherwise: { _ in MockServer.connectionLost }))
    let terminal = client(FakeDeviceKey())
    let old = try await terminal.pair(code: code)
    var events = terminal.events.makeAsyncIterator()
    try await terminal.pair(code: "ZZZZ-ZZZZ-ZZ")
    _ = await events.next()
    let second = await events.next()
    XCTAssertEqual(second, .previousControllerNotDeleted(old))
  }

  func testAnotherClientSeesTheSamePairing() async throws {
    var claims = 0
    MockServer.handle(
      authsignalAPI(
        claim: {
          claims += 1
          return claims == 1 ? self.claimBody : self.claimBody.replacingOccurrences(of: self.controllerId, with: "c2")
        }, otherwise: { _ in (204, "", nil) }))
    let first = client(FakeDeviceKey())
    let second = client(FakeDeviceKey())
    XCTAssertNil(second.pairing)
    var events = second.events.makeAsyncIterator()
    try await first.pair(code: code)
    XCTAssertEqual(second.pairing?.controllerId, controllerId)
    let event = await events.next()
    XCTAssertEqual(event?.isPaired, true, "events reach every client")
    try await second.pair(code: "ZZZZ-ZZZZ-ZZ")
    XCTAssertTrue(MockServer.requests.contains { $0.method == "DELETE" }, "the first pairing's controller is deleted")
    XCTAssertEqual(first.pairing?.controllerId, "c2")
  }

  func testAWrongCodeKeepsTheCurrentPairing() async throws {
    var paired = false
    MockServer.handle(
      authsignalAPI(claim: {
        defer { paired = true }
        return paired ? nil : self.claimBody
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    await assertThrows(try await terminal.pair(code: "ZZZZ-ZZZZ-ZZ")) {
      guard case TerminalError.invalidCode = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertEqual(terminal.pairing?.controllerId, controllerId)
    XCTAssertFalse(MockServer.requests.contains { $0.method == "DELETE" })
  }

  func testAClaimIsKeptWhenARetryMeetsSomethingOtherThanAuthsignal() async throws {
    MockServer.handle { _ in (403, "<html>Sign in to Wi-Fi</html>", nil) }
    let key = FakeDeviceKey()
    await assertThrows(try await client(key).pair(code: code)) {
      guard case TerminalError.unavailable = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNotNil(try PairingStore(.memory(storage)).claim(), "the same key is sent on the next attempt")
  }

  func testAPairingStoredByAnEarlierVersionIsRead() throws {
    storage.items["pairing"] = Data(
      #"{"controllerId":"c","name":"Till 1","location":{"terminalLocationId":"loc","name":"Front counter"},"tenantName":null,"baseURL":"https://api.example.com","keyId":"key-1"}"#
        .utf8)
    XCTAssertEqual(client(FakeDeviceKey()).pairing?.controllerId, "c")
  }

  func testCodesAreReadAsAuthsignalReadsThem() {
    XCTAssertEqual(TerminalController.normalizedCode(" abcd-efgh-il "), "ABCDEFGH11")
    XCTAssertEqual(TerminalController.normalizedCode("ABCD\u{FEFF}EFGH\u{3000}J0"), "ABCDEFGHJ0")
    XCTAssertEqual(TerminalController.normalizedCode("abcdefghjo"), "ABCDEFGHJ0")
    XCTAssertNil(TerminalController.normalizedCode("ABCD\u{85}EFGHJK"), "Authsignal doesn't strip NEL")
    XCTAssertNil(TerminalController.normalizedCode("ABCDEFGHJU"), "U isn't in the alphabet")
  }

  func testBaseURLIsNormalisedAsAURL() {
    XCTAssertEqual(
      Transport.normalized(URL(string: "HTTPS://API.example.com/v1/?stage=pos#x")!).absoluteString,
      "https://api.example.com")
    XCTAssertEqual(
      Transport.normalized(URL(string: "https://gateway.example.com/Prod/v1")!).absoluteString,
      "https://gateway.example.com/Prod")
    XCTAssertEqual(
      Transport.normalized(URL(string: "https://api.example.com:443/v1")!).absoluteString, "https://api.example.com")
    XCTAssertFalse(Transport.isSecure(URL(string: "file://localhost/tmp")!))
  }

  func testPublicPairingCarriesNoKeyMaterial() throws {
    let pairing = TerminalPairing(
      controllerId: "c", name: "Till 1", location: .init(terminalLocationId: "loc", name: "Front counter"),
      tenantName: nil, baseURL: base)
    let json = try XCTUnwrap(String(data: JSONEncoder().encode(pairing), encoding: .utf8))
    XCTAssertFalse(json.contains("keyId"))
  }

  func testKeychainRefusedBeforeFirstUnlockIsReadAgainLater() async throws {
    MockServer.handle(authsignalAPI())
    try await client(FakeDeviceKey()).pair(code: code)

    let relaunched = relaunch()
    storage.readFailure = errSecInteractionNotAllowed
    XCTAssertNil(relaunched.pairing)
    await assertThrows(try await relaunched.unpair()) {
      guard case TerminalError.unavailable(let error) = $0, error is KeychainError else { return XCTFail("\($0)") }
    }
    await assertThrows(try await relaunched.startCheck(on: "reader-1", reference: "sale-1")) {
      guard case TerminalError.unavailable(let error) = $0, error is KeychainError else { return XCTFail("\($0)") }
    }
    storage.readFailure = nil
    XCTAssertEqual(relaunched.pairing?.controllerId, controllerId, "the pairing appears once the device unlocks")
  }
}
