import Foundation

/// This device's pairing with a terminal location.
public struct TerminalPairing: Codable, Equatable, Sendable {
  public let controllerId: String
  /// The controller name shown in the Authsignal Portal.
  public let name: String
  public let location: Location
  public let tenantName: String?
  /// The API base URL the pairing was made with.
  public let baseURL: URL
  let keyId: String

  public struct Location: Codable, Equatable, Sendable {
    public let terminalLocationId: String
    public let name: String
  }
}

/// A reader, an Authsignal Identity Terminal, in the paired location.
public struct TerminalReader: Decodable, Equatable, Identifiable, Sendable {
  public let terminalId: String
  public let name: String?
  /// True when the reader contacted Authsignal in the last 90 seconds.
  public let online: Bool
  public let lastSeenAt: String?

  public var id: String { terminalId }

  enum CodingKeys: String, CodingKey { case terminalId, name, online, lastSeenAt }

  public init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    terminalId = try c.decode(String.self, forKey: .terminalId)
    name = try c.decodeIfPresent(String.self, forKey: .name)
    online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
    lastSeenAt = try c.decodeIfPresent(String.self, forKey: .lastSeenAt)
  }
}

/// A proximity check sent to a reader.
public struct TerminalCheck: Decodable, Sendable {
  public let id: String
  public let readerId: String
  public let optionId: String?
  public let optionName: String?
  public let reference: String?
  /// `PENDING`, `IN_PROGRESS`, `VERIFYING`, `COMPLETED`, `FAILED`, `CANCELLED` or `EXPIRED`.
  public let status: String
  public let expiresAt: String
  public let resultExpiresAt: String
  public let result: Result?

  public struct Result: Decodable, Sendable {
    public let state: String
    public let actionState: String?
    public let error: String?
    public let errorDescription: String?
    public let credentials: [VerifiedCredential]
  }

  /// True when the status will not change again.
  public var isFinished: Bool { ["COMPLETED", "FAILED", "CANCELLED", "EXPIRED"].contains(status) }

  enum CodingKeys: String, CodingKey {
    case id = "verificationId", readerId = "terminalId"
    case optionId, optionName, reference, status, expiresAt, resultExpiresAt, result
  }
}

/// A check that was started and has not finished. It survives relaunch.
public struct PendingTerminalCheck: Codable, Equatable, Sendable {
  public let readerId: String
  public let reference: String
  /// Nil until Authsignal confirms the check was created.
  public internal(set) var checkId: String?
}

/// Changes to the pairing.
public enum TerminalEvent: Equatable, Sendable {
  case paired(TerminalPairing)
  case unpaired
  /// The controller was deleted in the Authsignal Portal. The pairing is gone from this device.
  case removed(location: TerminalPairing.Location)
  /// The device key cannot be loaded (for example, a pairing made by an earlier SDK version). The
  /// pairing is gone from this device. Pair again.
  case keyLost(location: TerminalPairing.Location)
}

/// Errors from ``TerminalController``.
public enum TerminalError: LocalizedError {
  /// The device has no Secure Enclave (for example, the iOS Simulator).
  case unsupportedDevice
  /// The pairing code is wrong, expired or already used.
  case invalidCode
  /// This device is not paired.
  case notPaired
  /// Finish or cancel the pending check first.
  case checkPending
  /// The controller was deleted in the Authsignal Portal.
  case removed
  /// The device key cannot be loaded, so the pairing was removed from this device. Pair again.
  case keyLost
  /// The reader is not in the paired location. `readers` is the current list.
  case readerUnavailable(readers: [TerminalReader])
  /// The check does not exist or has expired.
  case checkNotFound
  /// Authsignal could not be reached or refused the request. See ``TerminalServerError``.
  case unavailable(underlying: Error)

  public var errorDescription: String? {
    switch self {
    case .unsupportedDevice: return "This device cannot be paired."
    case .invalidCode: return "The code is wrong or has expired."
    case .notPaired: return "This device is not paired."
    case .checkPending: return "A check is still in progress."
    case .removed: return "This device was removed from its location."
    case .keyLost: return "This device must be paired again."
    case .readerUnavailable: return "The reader is not available."
    case .checkNotFound: return "The check has expired."
    case .unavailable(let underlying): return underlying.localizedDescription
    }
  }
}

/// A non-success response from Authsignal.
public struct TerminalServerError: LocalizedError, Sendable {
  public let status: Int
  /// The body's `error` field, only when the body is Authsignal's JSON error.
  public let error: String?
  /// The body's `errorCode` field, only when the body is Authsignal's JSON error.
  public let errorCode: String?
  /// The body's `errorDescription` field.
  public let message: String?

  public var errorDescription: String? {
    message ?? "Authsignal could not complete the request (\(status))."
  }
}
