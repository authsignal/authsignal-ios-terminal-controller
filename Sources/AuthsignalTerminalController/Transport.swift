import Foundation

struct HTTPResponse {
  let status: Int
  let data: Data

  var isSuccess: Bool { (200..<300).contains(status) }

  var serverError: TerminalServerError {
    let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    let ours = body?["error"] is String
    let message = (body?["errorDescription"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
    return TerminalServerError(
      status: status, error: ours ? body?["error"] as? String : nil,
      errorCode: ours ? body?["errorCode"] as? String : nil,
      message: ours && message?.isEmpty == false ? message : nil)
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
    guard Self.isSecure(baseURL) else {
      throw TerminalError.unavailable(underlying: URLError(.appTransportSecurityRequiresSecureConnection))
    }
    var request = URLRequest(url: baseURL.appendingPathComponent("v1/terminal/" + path))
    request.httpMethod = method
    request.timeoutInterval = 20
    request.cachePolicy = .reloadIgnoringLocalCacheData
    request.setValue("AuthsignalTerminalController/\(TerminalController.sdkVersion)", forHTTPHeaderField: "User-Agent")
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
      if Task.isCancelled || error is CancellationError || (error as? URLError)?.code == .cancelled {
        throw CancellationError()
      }
      throw TerminalError.unavailable(underlying: error)
    }
    guard let http = response as? HTTPURLResponse else {
      throw TerminalError.unavailable(underlying: URLError(.badServerResponse))
    }
    if let date = http.value(forHTTPHeaderField: "Date") { clock.observe(serverDate: date) }
    return HTTPResponse(status: http.statusCode, data: data)
  }

  /// The base URL with a lower-case scheme and host, and without a query, fragment, trailing slashes
  /// or a trailing `/v1`, which the SDK adds itself.
  static func normalized(_ url: URL) -> URL {
    guard var components = URLComponents(url: url, resolvingAgainstBaseURL: true) else { return url }
    var path = components.path
    while path.hasSuffix("/") { path.removeLast() }
    if path.lowercased().hasSuffix("/v1") { path.removeLast(3) }
    while path.hasSuffix("/") { path.removeLast() }
    components.path = path
    components.query = nil
    components.fragment = nil
    components.scheme = components.scheme?.lowercased()
    components.host = components.host?.lowercased()
    if (components.scheme, components.port) == ("https", 443) || (components.scheme, components.port) == ("http", 80) {
      components.port = nil
    }
    return components.url ?? url
  }

  /// HTTPS, or plain HTTP only to this machine.
  static func isSecure(_ url: URL) -> Bool {
    switch url.scheme?.lowercased() {
    case "https": return true
    case "http": return ["localhost", "127.0.0.1"].contains(url.host?.lowercased() ?? "")
    default: return false
    }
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
  private let formatter: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(identifier: "GMT")
    formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
    return formatter
  }()

  var now: Date { Date().addingTimeInterval(lock.locked { offset }) }

  func observe(serverDate header: String) {
    lock.locked {
      guard let date = formatter.date(from: header) else { return }
      offset = date.timeIntervalSinceNow
    }
  }
}

private final class RejectRedirects: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest
  ) async -> URLRequest? { nil }
}
