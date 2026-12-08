import XCTest

@testable import AuthsignalTerminalController

final class ResultTests: TerminalControllerTestCase {
  func testCompletedCheckDecodesAsAuthsignalSendsIt() throws {
    let check = try JSONDecoder().decode(
      TerminalCheck.self, from: Data(checkBody("v1", "COMPLETED", approved: true).utf8))
    XCTAssertTrue(check.isFinished)
    XCTAssertTrue(check.isApproved)
    XCTAssertNil(check.optionId)
    XCTAssertEqual(check.expiresAt, ISODate.parse("2030-11-30T00:02:00.000Z"))
    XCTAssertEqual(check.result?.actionState, .challengeSucceeded)
    XCTAssertEqual(check.result?.claims["age_over_18"]?.boolValue, true)
    let credential = try XCTUnwrap(check.result?.credentials.first)
    XCTAssertEqual(credential.claims["org.iso.18013.5.1"]?["age_over_18"], .bool(true))
    XCTAssertEqual(credential.issuer?.name, "NZ Transport Agency")
    XCTAssertEqual(credential.revocationStatus, .notRevoked)
    XCTAssertEqual(credential.credentialValidUntil, ISODate.parse("2031-01-01T00:00:00Z"))
  }

  func testOnlyAFullyVerifiedCompletedCheckIsApproved() throws {
    func decode(_ json: String) throws -> TerminalCheck {
      try JSONDecoder().decode(TerminalCheck.self, from: Data(json.utf8))
    }
    let approved = checkBody("v1", "COMPLETED", approved: true)
    XCTAssertTrue(try decode(approved).isApproved)
    XCTAssertFalse(try decode(approved.replacingOccurrences(of: "\"COMPLETED\"", with: "\"FAILED\"")).isApproved)
    XCTAssertFalse(
      try decode(approved.replacingOccurrences(of: "CHALLENGE_SUCCEEDED", with: "CHALLENGE_FAILED")).isApproved)
    XCTAssertFalse(
      try decode(approved.replacingOccurrences(of: #""trusted": true"#, with: #""trusted": false"#)).isApproved)
    XCTAssertFalse(try decode(approved.replacingOccurrences(of: "NOT_REVOKED", with: "REVOKED")).isApproved)
    XCTAssertFalse(
      try decode(
        approved.replacingOccurrences(of: #""deviceAuthVerified": true"#, with: #""deviceAuthVerified": false"#)
      ).isApproved)
    XCTAssertFalse(try decode(checkBody("v1", "COMPLETED")).isApproved, "no credentials is never approved")
  }

  func testACompletedCheckWithAnUnreadableCredentialIsNotApproved() throws {
    let json = checkBody("v1", "COMPLETED", approved: true)
      .replacingOccurrences(of: #""credentials": ["#, with: #""credentials": [{"claimsVerified": "no"}, "#)
    let check = try JSONDecoder().decode(TerminalCheck.self, from: Data(json.utf8))
    XCTAssertEqual(check.result?.credentials.count, 1)
    XCTAssertFalse(check.isApproved, "a credential that can't be read can't be vouched for")
  }

  func testAnOddCredentialDoesNotFailTheCheck() throws {
    let json = checkBody("v1", "FAILED", approved: true)
      .replacingOccurrences(of: #""credentials": ["#, with: #""credentials": [{"docType": 7}, "#)
    let check = try JSONDecoder().decode(TerminalCheck.self, from: Data(json.utf8))
    XCTAssertEqual(check.status, .failed)
    XCTAssertEqual(check.result?.credentials.count, 1, "the unreadable credential is left out")
    XCTAssertFalse(check.isApproved)
  }

  func testAReaderReportsConnectionAndActivitySeparately() throws {
    func decode(_ json: String) throws -> TerminalReader {
      try JSONDecoder().decode(TerminalReader.self, from: Data(json.utf8))
    }
    let reader = try decode(#"{"terminalId":"reader-1","connectionStatus":"offline","activity":"busy"}"#)
    XCTAssertEqual(reader.connectionStatus, .offline)
    XCTAssertEqual(reader.activity, .busy)
    XCTAssertEqual(try decode(#"{"terminalId":"reader-1","activity":"updating"}"#).activity.rawValue, "updating")

    let older = try decode(#"{"terminalId":"reader-1","online":true,"busy":true}"#)
    XCTAssertEqual(older.connectionStatus, .online, "older servers send booleans")
    XCTAssertEqual(older.activity, .busy)
    XCTAssertEqual(try decode(#"{"terminalId":"reader-1","online":true}"#).activity, .idle)
  }

  @available(*, deprecated)
  func testOlderAppsTreatAnUnknownActivityAsBusy() throws {
    let json = #"{"terminalId":"reader-1","activity":"updating","busy":false}"#
    let reader = try JSONDecoder().decode(TerminalReader.self, from: Data(json.utf8))
    XCTAssertTrue(reader.busy)
  }
}
