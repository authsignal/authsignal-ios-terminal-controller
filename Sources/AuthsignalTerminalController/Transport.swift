import Foundation

struct HTTPResponse {
  let status: Int
  let data: Data

  var isSuccess: Bool { (200..<300).contains(status) }

  var serverError: TerminalServerError {
    let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    let ours = body?["error"] is String
    return TerminalServerError(
      status: status, error: ours ? body?["error"] as? String : nil,
      errorCode: ours ? body?["errorCode"] as? String : nil,
      message: ours ? body?["errorDescription"] as? String : nil)
  }

  func decode<T: Decodable>(_ type: T.Type) throws -> T {
    do {
      return try JSONDecoder().decode(type, from: data)
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
  }
}

struct Transport: Sendable {
  let baseURL: URL
  let session: URLSession
  let clock: ServerClock

  func send(
    _ method: String, _ path: String, authorization: String?, headers: [String: String] = [:],
    body: [String: Any]?
  ) async throws -> HTTPResponse {
    var request = URLRequest(url: baseURL.appendingPathComponent("v1/terminal/" + path))
    request.httpMethod = method
    request.timeoutInterval = 20
    request.cachePolicy = .reloadIgnoringLocalCacheData
    if let authorization { request.setValue(authorization, forHTTPHeaderField: "Authorization") }
    for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
    if let body {
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
      request.httpBody = try JSONSerialization.data(withJSONObject: body)
    }
    let data: Data
    let response: URLResponse
    do {
      (data, response) = try await session.data(for: request)
    } catch {
      throw TerminalError.unavailable(underlying: error)
    }
    guard let http = response as? HTTPURLResponse else {
      throw TerminalError.unavailable(underlying: URLError(.badServerResponse))
    }
    if let date = http.value(forHTTPHeaderField: "Date") { clock.observe(serverDate: date) }
    return HTTPResponse(status: http.statusCode, data: data)
  }

  /// An ID as one raw path segment. IDs are UUID-like, so anything else is refused, not encoded.
  static func segment(_ value: String) -> String {
    let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
    return !value.isEmpty && value.unicodeScalars.allSatisfy(safe.contains) ? value : "invalid"
  }

  static func makeSession(_ configuration: URLSessionConfiguration = .ephemeral) -> URLSession {
    URLSession(configuration: configuration, delegate: RejectRedirects(), delegateQueue: nil)
  }
}

/// Local time corrected by the offset from the last `Date` response header.
final class ServerClock: @unchecked Sendable {
  private let lock = NSLock()
  private var offset: TimeInterval = 0
  private static let formatter: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(identifier: "GMT")
    formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
    return formatter
  }()

  var now: Date { Date().addingTimeInterval(lock.locked { offset }) }

  func observe(serverDate header: String) {
    guard let date = lock.locked({ Self.formatter.date(from: header) }) else { return }
    lock.locked { offset = date.timeIntervalSinceNow }
  }
}

private final class RejectRedirects: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest
  ) async -> URLRequest? { nil }
}
