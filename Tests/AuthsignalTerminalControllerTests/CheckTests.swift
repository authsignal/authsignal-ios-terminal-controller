import XCTest

@testable import AuthsignalTerminalController

final class CheckTests: TerminalControllerTestCase {
  func testStartedCheckSurvivesRelaunchAndResumesTheSameCheck() async throws {
    var posts = 0
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        if request.httpMethod == "POST" {
          posts += 1
          return (202, self.checkBody("v1", "PENDING"), nil)
        }
        return (200, self.checkBody("v1", "IN_PROGRESS"), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let started = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    XCTAssertEqual(started.id, "v1")
    XCTAssertEqual(started.status, .pending)

    let relaunched = relaunch()
    XCTAssertEqual(
      relaunched.pendingCheck, PendingTerminalCheck(readerId: "reader-1", reference: "sale-1", checkId: "v1"))
    await assertThrows(try await relaunched.startCheck(on: "reader-1", reference: "sale-2")) {
      guard case TerminalError.checkPending = $0 else { return XCTFail("\($0)") }
    }
    let resumed = try await relaunched.startCheck(on: "reader-1", reference: "sale-1")
    XCTAssertEqual(resumed.id, "v1")
    XCTAssertEqual(resumed.status, .inProgress)
    XCTAssertEqual(posts, 1, "a check the reader has picked up is never sent again")
  }

  func testResumingACheckTheReaderHasNotPickedUpSendsItAgain() async throws {
    var posts = 0
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        if request.httpMethod == "POST" { posts += 1 }
        return (posts == 0 ? 202 : 200, self.checkBody("v1", "PENDING"), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    _ = try await relaunch().startCheck(on: "reader-1", reference: "sale-1")
    XCTAssertEqual(posts, 2, "a pending check is sent again so the reader wakes")
    XCTAssertEqual(MockServer.requests.last?.json["reference"] as? String, "sale-1")
  }

  func testResumingAnExpiredCheckThrowsCheckNotFoundAndStartsNothing() async throws {
    var posts = 0
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        if request.httpMethod == "POST" {
          posts += 1
          return (202, self.checkBody("v1", "PENDING"), nil)
        }
        return (404, #"{"error":"not_found","errorCode":"verification_not_found"}"#, nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    await assertThrows(try await terminal.startCheck(on: "reader-1", reference: "sale-1")) {
      guard case TerminalError.checkNotFound = $0 else { return XCTFail("\($0)") }
    }
    XCTAssertEqual(posts, 1)
    XCTAssertNil(terminal.pendingCheck)
  }

  func testAResumeThatMeetsANewCheckCancelsItAndReturnsTheOriginal() async throws {
    var posts = 0
    var gets = 0
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        let path = request.url!.path
        if path.hasSuffix("/v2/cancel") { return (200, self.checkBody("v2", "CANCELLED"), nil) }
        if request.httpMethod == "POST" {
          posts += 1
          return (posts == 1 ? 202 : 201, self.checkBody("v\(posts)", "PENDING"), nil)
        }
        gets += 1
        return (200, self.checkBody("v1", gets == 1 ? "PENDING" : "COMPLETED", approved: true), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    let resumed = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    XCTAssertEqual(resumed.id, "v1")
    XCTAssertEqual(resumed.status, .completed)
    XCTAssertTrue(MockServer.requests.contains { $0.url.path.hasSuffix("/v2/cancel") })
    XCTAssertNil(terminal.pendingCheck)
  }

  func testAResumeWhoseWakeFailsReturnsTheCheckAsFetched() async throws {
    var posts = 0
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        if request.httpMethod == "POST" {
          posts += 1
          return posts == 1 ? (202, self.checkBody("v1", "PENDING"), nil) : MockServer.connectionLost
        }
        return (200, self.checkBody("v1", "PENDING"), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    let resumed = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    XCTAssertEqual(resumed.id, "v1")
    XCTAssertEqual(resumed.status, .pending)
    XCTAssertEqual(terminal.pendingCheck?.checkId, "v1")
  }

  func testAResumeOnARemovedReaderSaysSo() async throws {
    var posts = 0
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        if request.httpMethod == "POST" {
          posts += 1
          return posts == 1
            ? (202, self.checkBody("v1", "PENDING"), nil)
            : (404, #"{"error":"not_found","errorCode":"terminal_not_found"}"#, nil)
        }
        if request.url!.path.hasSuffix("/controller") { return (200, self.profileBody, nil) }
        return (200, self.checkBody("v1", "PENDING"), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    await assertThrows(try await terminal.startCheck(on: "reader-1", reference: "sale-1")) {
      guard case TerminalError.readerUnavailable(let readers) = $0 else { return XCTFail("\($0)") }
      XCTAssertEqual(readers?.first?.id, "reader-1")
    }
    XCTAssertNil(terminal.pendingCheck, "the sale can move to another reader")
    XCTAssertTrue(MockServer.requests.contains { $0.url.path.hasSuffix("/v1/cancel") })
  }

  func testAFinishedOrExpiredCheckForAnotherSaleDoesNotBlockTheNext() async throws {
    var posts = 0
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        if request.httpMethod == "POST" {
          posts += 1
          return (202, self.checkBody("v\(posts)", "PENDING"), nil)
        }
        if request.url!.path.hasSuffix("/v1") { return (200, self.checkBody("v1", "COMPLETED"), nil) }
        return (404, #"{"error":"not_found","errorCode":"verification_not_found"}"#, nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    let second = try await terminal.startCheck(on: "reader-1", reference: "sale-2")
    XCTAssertEqual(second.id, "v2")
    let third = try await terminal.startCheck(on: "reader-1", reference: "sale-3")
    XCTAssertEqual(third.id, "v3")
    XCTAssertEqual(
      terminal.pendingCheck, PendingTerminalCheck(readerId: "reader-1", reference: "sale-3", checkId: "v3"))
  }

  func testAStartWhoseResultIsUnknownDoesNotBlockTheNextSale() async throws {
    var posts = 0
    MockServer.handle(
      authsignalAPI(otherwise: { _ in
        posts += 1
        return posts == 1 ? MockServer.connectionLost : (202, self.checkBody("v2", "PENDING"), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    await assertThrows(try await terminal.startCheck(on: "reader-1", reference: "sale-1")) {
      guard case TerminalError.unavailable(let error as URLError) = $0 else { return XCTFail("\($0)") }
      XCTAssertEqual(error.code, .networkConnectionLost)
    }
    XCTAssertEqual(terminal.pendingCheck, PendingTerminalCheck(readerId: "reader-1", reference: "sale-1", checkId: nil))
    let next = try await terminal.startCheck(on: "reader-1", reference: "sale-2")
    XCTAssertEqual(next.id, "v2")
    XCTAssertEqual(terminal.pendingCheck?.reference, "sale-2")
  }

  func testAStartThatNeverReachedAuthsignalLeavesNothingPending() async throws {
    MockServer.handle { request in
      request.url!.path.hasSuffix("/claim") ? (200, self.claimBody, nil) : (503, #"{"error":"unavailable"}"#, nil)
    }
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    await assertThrows(try await terminal.startCheck(on: "reader-1", reference: "sale-1")) { _ in }
    XCTAssertNil(terminal.pendingCheck)
    XCTAssertFalse(MockServer.requests.contains { $0.url.path.hasSuffix("/proximity-verifications") })
  }

  func testDiscardingAPendingCheckThatCantBeDeletedThrows() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in (202, self.checkBody("v1", "PENDING"), nil) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    storage.deleteFailure = errSecInteractionNotAllowed
    await assertThrows(try await terminal.discardPendingCheck()) {
      guard case TerminalError.unavailable(let error) = $0, error is KeychainError else { return XCTFail("\($0)") }
    }
    storage.deleteFailure = nil
    XCTAssertNotNil(client(FakeDeviceKey()).pendingCheck)
    try await terminal.discardPendingCheck()
    XCTAssertNil(client(FakeDeviceKey()).pendingCheck)
  }

  func testResumingACheckThatFinishedWhileClosedReturnsItWithoutStartingAnother() async throws {
    var posts = 0
    var finished = false
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        if request.httpMethod == "POST" {
          posts += 1
          return (202, self.checkBody("v1", "PENDING"), nil)
        }
        return (200, self.checkBody("v1", finished ? "COMPLETED" : "PENDING", approved: true), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    _ = try await terminal.startCheck(on: "reader-1", reference: "sale-1")
    finished = true

    let relaunched = relaunch()
    let check = try await relaunched.startCheck(on: "reader-1", reference: "sale-1")
    XCTAssertEqual(check.status, .completed)
    XCTAssertTrue(check.isApproved)
    XCTAssertEqual(posts, 1, "the customer is not asked again")
    XCTAssertNil(relaunched.pendingCheck)
  }

  func testBusyReaderIsReaderBusyAndStartsNothing() async throws {
    MockServer.handle(
      authsignalAPI(otherwise: { _ in
        (
          409, #"{"error":"verification_in_progress","errorCode":"verification_in_progress","errorDescription":""}"#,
          nil
        )
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    await assertThrows(try await terminal.startCheck(on: "reader-1", reference: "sale-1")) {
      guard case TerminalError.readerBusy = $0 else { return XCTFail("\($0)") }
      XCTAssertFalse(($0 as? LocalizedError)?.errorDescription?.isEmpty ?? true)
    }
    XCTAssertNil(terminal.pendingCheck)
  }

  func testEmptyServerMessageIsNotShown() {
    let body = Data(#"{"error":"terminal_busy","errorCode":"terminal_busy","errorDescription":""}"#.utf8)
    let error = HTTPResponse(status: 409, data: body).serverError
    XCTAssertNil(error.message)
    XCTAssertEqual(error.errorDescription, "Authsignal couldn't complete the request (409).")
  }

  func testMissingReaderListsTheCurrentReaders() async throws {
    MockServer.handle(
      authsignalAPI(otherwise: { request in
        request.httpMethod == "POST"
          ? (404, #"{"error":"not_found","errorCode":"terminal_not_found"}"#, nil) : (200, self.profileBody, nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    await assertThrows(try await terminal.startCheck(on: "gone", reference: "sale-1")) {
      guard case TerminalError.readerUnavailable(let readers) = $0 else { return XCTFail("\($0)") }
      XCTAssertEqual(readers?.map(\.id), ["reader-1"])
    }
    XCTAssertNil(terminal.pendingCheck)
  }

  func testCheckUpdatesRideOutANetworkErrorAndYieldOnlyChanges() async throws {
    let statuses = ["ERROR", "PENDING", "IN_PROGRESS", "COMPLETED"]
    var polls = 0
    MockServer.handle(
      authsignalAPI(otherwise: { _ in
        let status = statuses[min(polls, statuses.count - 1)]
        polls += 1
        return status == "ERROR" ? MockServer.connectionLost : (200, self.checkBody("v1", status), nil)
      }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    var seen: [TerminalCheck.Status] = []
    for try await check in terminal.checkUpdates(for: pendingCheck(expiresAt: Date().addingTimeInterval(120))) {
      seen.append(check.status)
    }
    XCTAssertEqual(seen, [.pending, .inProgress, .completed])
  }

  func testCheckUpdatesGiveUpAMinuteAfterTheCheckExpires() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in MockServer.connectionLost }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    var seen = 0
    await assertThrows(
      try await {
        for try await _ in terminal.checkUpdates(for: self.pendingCheck(expiresAt: Date().addingTimeInterval(-61))) {
          seen += 1
        }
      }()
    ) {
      guard case TerminalError.unavailable(let error as URLError) = $0 else { return XCTFail("\($0)") }
      XCTAssertEqual(error.code, .networkConnectionLost)
    }
    XCTAssertEqual(seen, 1, "the check it started from")
  }

  func testCheckUpdatesPollOnlyWhileIterated() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in (200, self.checkBody("v1", "IN_PROGRESS"), nil) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let before = MockServer.requests.count
    let updates = terminal.checkUpdates(for: pendingCheck(expiresAt: Date().addingTimeInterval(120)))
    try await Task.sleep(nanoseconds: 1_300_000_000)
    XCTAssertEqual(MockServer.requests.count, before)
    withExtendedLifetime(updates) {}
  }

  func testDiscardWaitsForAStartingCheck() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in MockServer.held(202, self.checkBody("v1", "PENDING")) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let start = Task { try await terminal.startCheck(on: "reader-1", reference: "sale-1") }
    try await waitUntil { MockServer.requests.contains { $0.url.path.hasSuffix("/proximity-verifications") } }
    let discard = Task { try await terminal.discardPendingCheck() }
    MockServer.release()
    _ = try await start.value
    try await discard.value
    XCTAssertNil(terminal.pendingCheck, "the discard ran after the start finished, not in the middle of it")
  }

  func testACallCancelledWhileQueuedNeverRuns() async throws {
    MockServer.handle(authsignalAPI(otherwise: { _ in MockServer.held(202, self.checkBody("v1", "PENDING")) }))
    let terminal = client(FakeDeviceKey())
    try await terminal.pair(code: code)
    let start = Task { try await terminal.startCheck(on: "reader-1", reference: "sale-1") }
    try await waitUntil { MockServer.requests.contains { $0.url.path.hasSuffix("/proximity-verifications") } }
    let unpair = Task { try await terminal.unpair() }
    let discard = Task { try await terminal.discardPendingCheck() }
    unpair.cancel()
    discard.cancel()
    await assertThrows(try await unpair.value) { XCTAssertTrue($0 is CancellationError, "\($0)") }
    await assertThrows(try await discard.value) { XCTAssertTrue($0 is CancellationError, "\($0)") }
    MockServer.release()
    _ = try await start.value
    XCTAssertNotNil(terminal.pairing)
    XCTAssertEqual(terminal.pendingCheck?.checkId, "v1")
    XCTAssertFalse(MockServer.requests.contains { $0.method == "DELETE" })
  }

  func testPendingCheckIsNotSavedOnceThePairingIsGone() throws {
    let store = PairingStore(.memory(storage))
    let pending = PendingTerminalCheck(readerId: "reader-1", reference: "sale-1", checkId: nil)
    XCTAssertFalse(try store.setPending(pending, controllerId: controllerId))
    XCTAssertNil(try store.pending())
  }
}
