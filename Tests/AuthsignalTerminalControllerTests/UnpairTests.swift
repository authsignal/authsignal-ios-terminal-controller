import XCTest

@testable import AuthsignalTerminalController

final class UnpairTests: TerminalControllerTestCase {
  func testUnpairSendsADeviceProof() async throws {
    let key = FakeDeviceKey()
    MockServer.handle(authsignalAPI(otherwise: { _ in (204, "", nil) }))
    let terminal = client(key)
    try await terminal.pair(code: code)
    let confirmed = try await terminal.unpair()
    XCTAssertTrue(confirmed)
    XCTAssertNil(terminal.pairing)

    let unpair = try XCTUnwrap(MockServer.requests.last)
    XCTAssertEqual(unpair.method, "DELETE")
    XCTAssertEqual(unpair.header("Authorization"), "Bearer t2", "the token issued after pairing")
    let proof = try XCTUnwrap(unpair.header("X-Authsignal-Device-Proof")?.replacingOccurrences(of: "Bearer ", with: ""))
    XCTAssertEqual(try key.verify(proof)["aud"] as? String, "authsignal:terminal:controller:unpair")
  }

  func testUnpairRefusedForItsProofIsNotConfirmed() async throws {
    MockServer.handle(
      authsignalAPI(otherwise: { _ in (401, #"{"error":"unauthorized","errorCode":"assertion_invalid"}"#, nil) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let confirmed = try await terminal.unpair()
    XCTAssertFalse(confirmed)
    XCTAssertNil(terminal.pairing)
  }

  func testUnpairWithARejectedTokenGetsANewOneBeforeConfirming() async throws {
    var deletes = 0
    MockServer.handle(
      authsignalAPI(otherwise: { _ in
        deletes += 1
        return deletes == 1 ? (401, #"{"error":"unauthorized","errorCode":"unauthorized"}"#, nil) : (204, "", nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let confirmed = try await terminal.unpair()
    XCTAssertTrue(confirmed)
    XCTAssertEqual(deletes, 2)
    XCTAssertEqual(MockServer.requests.filter { $0.url.path.hasSuffix("/token") }.count, 2)
  }

  func testUnpairIsNotConfirmedByAnUnknownRefusal() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in (404, "Not Found", nil) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let confirmed = try await terminal.unpair()
    XCTAssertFalse(confirmed)
    XCTAssertNil(terminal.pairing)
  }

  func testUnpairOfARemovedControllerIsConfirmed() async throws {
    var paired = false
    MockServer.handle { request in
      if request.url!.path.hasSuffix("/claim") {
        paired = true
        return (200, self.claimBody, nil)
      }
      return paired ? (404, #"{"error":"not_found","errorCode":"controller_removed"}"#, nil) : (500, "", nil)
    }
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    var events = terminal.events.makeAsyncIterator()
    let confirmed = try await terminal.unpair()
    XCTAssertTrue(confirmed)
    let event = await events.next()
    XCTAssertEqual(event, .unpaired, "unpairing a deleted controller reports unpaired, not removed")
  }

  func testUnpairWithAPendingCheckRemovesBoth() async throws {
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        request.httpMethod == "POST" ? (202, self.checkBody("v1", "PENDING"), nil) : (204, "", nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    let confirmed = try await terminal.unpair()
    XCTAssertTrue(confirmed)
    XCTAssertNil(terminal.pendingCheck)
    XCTAssertNil(try PairingStore(.memory(storage)).pending())
  }

  func testUnpairOfNothingThrowsNotPaired() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in (204, "", nil) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let elsewhere = TerminalController(
      baseURL: URL(string: "https://other.example.com")!, deviceKey: FakeDeviceKey(), session: MockServer.session,
      storage: .memory(storage))
    await assertThrows(try await elsewhere.unpair()) {
      guard case TerminalError.notPaired = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertNotNil(terminal.pairing, "a client for another base URL leaves the pairing alone")
    _ = try await terminal.unpair()
    await assertThrows(try await terminal.unpair()) {
      guard case TerminalError.notPaired = $0 else { return XCTFail("\($0)") }
    }
  }

  func testCancellingUnpairKeepsThePairing() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in MockServer.held(204, "") }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let unpair = Task { try await terminal.unpair() }
    try await waitUntil { MockServer.requests.contains { $0.method == "DELETE" } }
    unpair.cancel()
    await assertThrows(try await unpair.value) { XCTAssertTrue($0 is CancellationError, "\($0)") }
    MockServer.release()
    XCTAssertEqual(terminal.pairing?.controllerId, controllerId)
  }
}
