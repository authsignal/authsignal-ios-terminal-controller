import Foundation

/// Caches the controller access token and coalesces refreshes.
actor AccessTokens {
  private var cached: (controllerId: String, token: String, expiresAt: Date)?
  private var inflight: (controllerId: String, task: Task<IssuedToken, Error>)?

  /// A token with at least 60 seconds left. `rejected` is a token the API refused; it is not returned again.
  func token(
    for controllerId: String, rejected: String? = nil,
    issue: @escaping @Sendable () async throws -> IssuedToken
  ) async throws -> String {
    if let cached, cached.controllerId == controllerId, cached.token != rejected,
      cached.expiresAt.timeIntervalSinceNow > 60
    {
      return cached.token
    }
    if let inflight, inflight.controllerId == controllerId {
      return try await inflight.task.value.accessToken
    }
    let requested = Date()
    let task = Task { try await issue() }
    inflight = (controllerId, task)
    defer { if inflight?.task == task { inflight = nil } }
    let issued = try await task.value
    if inflight?.task == task {
      cached = (controllerId, issued.accessToken, requested.addingTimeInterval(TimeInterval(issued.expiresIn)))
    }
    return issued.accessToken
  }

  func reset() {
    cached = nil
    inflight = nil
  }
}

struct IssuedToken: Decodable, Sendable {
  let accessToken: String
  let expiresIn: Int
}
