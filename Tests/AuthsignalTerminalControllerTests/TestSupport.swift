import CryptoKit
import XCTest

@testable import AuthsignalTerminalController

class TerminalControllerTestCase: XCTestCase {
  let base = URL(string: "https://api.example.com")!
  let controllerId = "0b8f2a3c-1d2e-4f5a-8b6c-7d8e9f0a1b2c"
  let code = "ABCD-EFGH-JK"
  var storage = PairingStore.MemoryItems()

  override func setUp() {
    storage = PairingStore.MemoryItems()
    MockServer.reset()
  }

  var claimBody: String {
    #"{"controllerId":"\#(controllerId)","name":"Till 1","location":{"terminalLocationId":"loc","name":"Front counter"},"tenantName":"Cafe"}"#
  }
  let profileBody =
    #"{"controllerId":"c","name":"Till 1","tenantName":"Cafe","location":{"terminalLocationId":"loc","name":"Front counter"},"terminals":[{"terminalId":"reader-1","name":"Counter reader","connectionStatus":"online","activity":"idle","lastSeenAt":"2026-11-23T00:00:00.000Z"}]}"#

  func token(_ value: String, _ expiresIn: Int) -> String {
    #"{"accessToken":"\#(value)","expiresAt":"2030-01-01T00:00:00Z","expiresIn":\#(expiresIn)}"#
  }

  func checkBody(_ id: String, _ status: String, approved: Bool = false) -> String {
    let result =
      approved
      ? """
      , "result": {
          "state": "RESPONSE_RECEIVED", "actionState": "CHALLENGE_SUCCEEDED", "errorDescription": null,
          "claims": {"age_over_18": true, "family_name": "Smith"},
          "credentials": [{
            "docType": "org.iso.18013.5.1.mDL",
            "claims": {"org.iso.18013.5.1": {"age_over_18": true, "family_name": "Smith"}},
            "issuer": {"trusted": true, "issuerId": "nzta", "name": "NZ Transport Agency", "authority": "NZTA", "country": "NZ"},
            "claimsVerified": true, "deviceAuthVerified": true, "deviceAuthMechanism": "DEVICE_SIGNATURE",
            "revocationStatus": "NOT_REVOKED",
            "validity": {"signed": "2026-01-01T00:00:00Z", "validFrom": "2026-01-01T00:00:00Z", "validUntil": "2031-01-01T00:00:00Z"}
          }]
        }
      """ : ""
    return """
      {
        "verificationId": "\(id)", "terminalId": "reader-1", "optionId": null, "optionName": null,
        "reference": "sale-1", "status": "\(status)", "createdAt": "2026-11-30T00:00:00.000Z",
        "expiresAt": "2030-11-30T00:02:00.000Z", "resultExpiresAt": "2030-11-30T00:10:00.000Z"\(result)
      }
      """
  }

  /// Answers claim and token requests as Authsignal does, and everything else with `otherwise`. `claim` returns the claim
  /// response body, or nil for Authsignal's 404.
  func authsignalAPI(
    claim: (() -> String?)? = nil, otherwise: @escaping MockServer.Handler = { _ in (200, "{}", nil) }
  ) -> MockServer.Handler {
    let claimBody = claimBody
    return { request in
      let path = request.url!.path
      if path == "/v1/terminal/controllers/claim" {
        guard let body = claim.map({ $0() }) ?? claimBody else {
          return (404, #"{"error":"not_found","errorCode":"not_found"}"#, nil)
        }
        return (200, body, nil)
      }
      if path.hasPrefix("/v1/terminal/controllers/"), path.hasSuffix("/token") {
        return (200, self.token("t\(MockServer.requests.count)", 600), nil)
      }
      return otherwise(request)
    }
  }

  func pendingCheck(expiresAt: Date) -> TerminalCheck {
    TerminalCheck(
      id: "v1", readerId: "reader-1", reference: "sale-1", status: .pending, expiresAt: expiresAt,
      resultExpiresAt: expiresAt.addingTimeInterval(600))
  }

  func waitUntil(_ condition: @escaping () -> Bool) async throws {
    for _ in 0..<500 {
      if condition() { return }
      try await Task.sleep(nanoseconds: 10_000_000)
    }
    XCTFail("timed out")
  }

  /// A client as after a relaunch: the same stored items, with nothing shared in memory.
  func relaunch() -> TerminalController {
    let items = PairingStore.MemoryItems()
    items.items = storage.items
    storage = items
    return client(FakeDeviceKey())
  }

  func client(_ key: FakeDeviceKey) -> TerminalController {
    TerminalController(baseURL: base, deviceKey: key, session: MockServer.session, storage: .memory(storage))
  }

  func assertThrows<T>(
    _ expression: @autoclosure () async throws -> T, file: StaticString = #filePath, line: UInt = #line,
    _ check: (Error) -> Void
  ) async {
    do {
      _ = try await expression()
      XCTFail("expected an error", file: file, line: line)
    } catch { check(error) }
  }
}

extension TerminalEvent {
  var isPaired: Bool {
    if case .paired = self { return true }
    return false
  }
}

final class FakeDeviceKey: DeviceKey, @unchecked Sendable {
  var supported = true
  var keyLost = false
  var generated = 0
  private let key = P256.Signing.PrivateKey()
  var isSupported: Bool { supported }
  var protection: String { "software" }

  var jwk: [String: String] { key.publicKey.jwk }

  func generateKey() throws -> String {
    generated += 1
    return "key-\(generated)"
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
  init?(base64URL: String) {
    var value = base64URL.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    value += String(repeating: "=", count: (4 - value.count % 4) % 4)
    self.init(base64Encoded: value)
  }
}

struct Recorded {
  let method: String
  let url: URL
  let headers: [String: String]
  let body: Data

  func header(_ name: String) -> String? { headers.first { $0.key.lowercased() == name.lowercased() }?.value }
  var json: [String: Any] { (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:] }
}

final class MockServer: URLProtocol {
  /// A status, a body and an optional `Date` header.
  typealias Reply = (status: Int, body: String, date: Date?)
  typealias Handler = (URLRequest) -> Reply

  /// A reply that fails with a lost connection instead of responding.
  static let connectionLost: Reply = (lostConnection, "", nil)

  /// A reply held back until ``release()``.
  static func held(_ status: Int, _ body: String) -> Reply { (status + heldOffset, body, nil) }

  private static let lostConnection = 0
  private static let heldOffset = 1000
  private static let lock = NSLock()
  nonisolated(unsafe) private static var _handler: Handler = { _ in (500, "", nil) }
  nonisolated(unsafe) private static var _requests: [Recorded] = []
  nonisolated(unsafe) private static var _gate = DispatchSemaphore(value: 0)
  static var requests: [Recorded] { lock.withLock { _requests } }
  static let session: URLSession = {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [MockServer.self]
    return Transport.makeSession(configuration)
  }()

  static func reset() {
    lock.withLock {
      _requests = []
      _handler = { _ in (500, "", nil) }
      _gate = DispatchSemaphore(value: 0)
    }
  }

  static func handle(_ handler: @escaping Handler) { lock.withLock { _handler = handler } }

  /// Sends every held response, and any held later.
  static func release() {
    let gate = lock.withLock { _gate }
    for _ in 0..<100 { gate.signal() }
  }

  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  override func startLoading() {
    let (handler, gate) = Self.lock.withLock {
      Self._requests.append(
        Recorded(
          method: request.httpMethod ?? "GET", url: request.url!, headers: request.allHTTPHeaderFields ?? [:],
          body: request.bodyData))
      return (Self._handler, Self._gate)
    }
    let (status, body, date) = handler(request)
    if status == Self.lostConnection {
      client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
      return
    }
    if status >= Self.heldOffset {
      DispatchQueue.global().async {
        gate.wait()
        self.respond(status - Self.heldOffset, body, date)
      }
      return
    }
    respond(status, body, date)
  }

  private func respond(_ status: Int, _ body: String, _ date: Date?) {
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
  var bodyData: Data {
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
