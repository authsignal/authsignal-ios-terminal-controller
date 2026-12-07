import XCTest

@testable import AuthsignalTerminalController

final class TokenTests: TerminalControllerTestCase {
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
    try await terminal.pair(code: code)
    _ = try await terminal.readers()
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 1)

    refuse = "t1"
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 2)
    XCTAssertEqual(
      MockServer.requests.suffix(3).map { $0.header("Authorization") ?? "" }.map { $0.prefix(9) },
      ["Bearer t1", "Bearer ey", "Bearer t2"])

    refuse = "t2"
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 3)
    _ = try await terminal.readers()
    XCTAssertEqual(issued, 4, "a token with under 60 seconds left is refreshed")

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

  func testControllerRemovedWipesThePairing() async throws {
    MockServer.handle { request in
      if request.url!.path.hasSuffix("/claim") { return (200, self.claimBody, nil) }
      return (404, #"{"error":"not_found","errorCode":"controller_removed"}"#, nil)
    }
    let paired = client(FakeDeviceKey())
    try await paired.pair(code: code)

    let elsewhere = TerminalController(
      baseURL: URL(string: "https://other.example.com")!, deviceKey: FakeDeviceKey(), session: MockServer.session,
      storage: .memory(storage))
    XCTAssertNil(elsewhere.pairing, "a pairing belongs to its base URL")
    await assertThrows(try await elsewhere.readers()) {
      guard case TerminalError.notPaired = $0 else { return XCTFail("\($0)") }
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
    XCTAssertEqual(event, .removed(location: .init(terminalLocationId: "loc", name: "Front counter")))
  }

  func testLostDeviceKeyRemovesThePairing() async throws {
    let key = FakeDeviceKey()
    MockServer.handle { _ in (200, self.claimBody, nil) }
    let terminal = client(key)
    try await terminal.pair(code: code)
    key.keyLost = true
    var events = terminal.events.makeAsyncIterator()
    await assertThrows(try await terminal.readers()) {
      guard case TerminalError.keyLost = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNil(terminal.pairing)
    let event = await events.next()
    XCTAssertEqual(event, .keyLost(location: .init(terminalLocationId: "loc", name: "Front counter")))
  }

  func testUnpairWithALostKeyReportsOnlyTheUnpair() async throws {
    let key = FakeDeviceKey()
    MockServer.handle { _ in (200, self.claimBody, nil) }
    let terminal = client(key)
    try await terminal.pair(code: code)
    key.keyLost = true
    var events = terminal.events.makeAsyncIterator()
    let confirmed = try await terminal.unpair()
    XCTAssertFalse(confirmed)
    XCTAssertNil(terminal.pairing)
    let event = await events.next()
    XCTAssertEqual(event, .unpaired)
  }
}
