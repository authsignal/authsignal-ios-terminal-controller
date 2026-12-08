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

  public init(controllerId: String, name: String, location: Location, tenantName: String?, baseURL: URL) {
    self.controllerId = controllerId
    self.name = name
    self.location = location
    self.tenantName = tenantName
    self.baseURL = baseURL
  }

  public struct Location: Codable, Equatable, Sendable {
    public let terminalLocationId: String
    public let name: String

    public init(terminalLocationId: String, name: String) {
      self.terminalLocationId = terminalLocationId
      self.name = name
    }
  }
}

/// An Authsignal region. Use the region your tenant is in: a pairing code only works in its own region.
public struct TerminalRegion: Hashable, Sendable {
  public let baseURL: URL

  public init(baseURL: URL) { self.baseURL = baseURL }

  public static let us = TerminalRegion(baseURL: URL(string: "https://api.authsignal.com")!)
  public static let au = TerminalRegion(baseURL: URL(string: "https://au.api.authsignal.com")!)
  public static let eu = TerminalRegion(baseURL: URL(string: "https://eu.api.authsignal.com")!)
  public static let ca = TerminalRegion(baseURL: URL(string: "https://ca.api.authsignal.com")!)
  public static let uk = TerminalRegion(baseURL: URL(string: "https://uk.api.authsignal.com")!)
}

/// A reader, an Authsignal Identity Terminal, in the paired location.
public struct TerminalReader: Decodable, Equatable, Identifiable, Sendable {
  /// The reader's ID. Pass it to ``TerminalController/startCheck(on:reference:)``.
  public let id: String
  public let name: String?
  /// ``ConnectionStatus/online`` when the reader contacted Authsignal in the last 90 seconds. A check
  /// sent to an offline reader waits until it expires.
  public let connectionStatus: ConnectionStatus
  /// ``Activity/busy`` when the reader is running a check. Treat any value other than
  /// ``Activity/idle`` as unavailable.
  ///
  /// Starting a check for another sale on a busy reader replaces that check if the customer hasn't
  /// started presenting, and throws ``TerminalError/readerBusy`` if they have. While this device's
  /// own check is pending, ``TerminalController/startCheck(on:reference:)`` throws
  /// ``TerminalError/checkPending`` instead.
  public let activity: Activity
  public let lastSeenAt: Date?

  @available(*, deprecated, message: "Use connectionStatus == .online")
  public var online: Bool { connectionStatus == .online }

  @available(*, deprecated, message: "Use activity != .idle")
  public var busy: Bool { activity != .idle }

  public init(
    id: String, name: String?, connectionStatus: ConnectionStatus, activity: Activity = .idle, lastSeenAt: Date?
  ) {
    self.id = id
    self.name = name
    self.connectionStatus = connectionStatus
    self.activity = activity
    self.lastSeenAt = lastSeenAt
  }

  @available(*, deprecated, message: "Use init(id:name:connectionStatus:activity:lastSeenAt:)")
  public init(id: String, name: String?, online: Bool, busy: Bool = false, lastSeenAt: Date?) {
    self.init(
      id: id, name: name, connectionStatus: online ? .online : .offline, activity: busy ? .busy : .idle,
      lastSeenAt: lastSeenAt)
  }

  public struct ConnectionStatus: RawRepresentable, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public var description: String { rawValue }

    public static let online = ConnectionStatus(rawValue: "online")
    public static let offline = ConnectionStatus(rawValue: "offline")
  }

  public struct Activity: RawRepresentable, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public var description: String { rawValue }

    public static let idle = Activity(rawValue: "idle")
    /// Running a check, for this device or another one.
    public static let busy = Activity(rawValue: "busy")
  }

  enum CodingKeys: String, CodingKey {
    case id = "terminalId"
    case name, connectionStatus, activity, online, busy, lastSeenAt
  }

  public init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    id = try c.decode(String.self, forKey: .id)
    name = try c.decodeIfPresent(String.self, forKey: .name)
    connectionStatus =
      try c.decodeIfPresent(ConnectionStatus.self, forKey: .connectionStatus)
      ?? (try c.decodeIfPresent(Bool.self, forKey: .online) == true ? .online : .offline)
    activity =
      try c.decodeIfPresent(Activity.self, forKey: .activity)
      ?? (try c.decodeIfPresent(Bool.self, forKey: .busy) == true ? .busy : .idle)
    lastSeenAt = c.lenientDate(.lastSeenAt)
  }
}

/// A check sent to a reader.
public struct TerminalCheck: Decodable, Equatable, Identifiable, Sendable {
  public let id: String
  public let readerId: String
  /// The option the customer picked on the reader, when the location's action offers several.
  public let optionId: String?
  public let optionName: String?
  public let reference: String?
  public let status: Status
  public let createdAt: Date?
  /// When the customer must have presented their credential by.
  public let expiresAt: Date
  /// When Authsignal stops returning this check. ``TerminalController/check(id:)`` then throws
  /// ``TerminalError/checkNotFound``.
  public let resultExpiresAt: Date
  /// Set once the check is `completed` or `failed`.
  public let result: CheckResult?

  public init(
    id: String, readerId: String, optionId: String? = nil, optionName: String? = nil, reference: String?,
    status: Status, createdAt: Date? = nil, expiresAt: Date, resultExpiresAt: Date, result: CheckResult? = nil
  ) {
    self.id = id
    self.readerId = readerId
    self.optionId = optionId
    self.optionName = optionName
    self.reference = reference
    self.status = status
    self.createdAt = createdAt
    self.expiresAt = expiresAt
    self.resultExpiresAt = resultExpiresAt
    self.result = result
  }

  /// True when the status will not change again.
  public var isFinished: Bool { status.isFinished }

  /// True only when the check completed, the location's action succeeded, and every presented
  /// credential could be read and passed Authsignal's checks: claims and device authentication
  /// verified, a trusted issuer, and not reported revoked.
  ///
  /// It does not check what the credential says. Apply your own rule to ``CheckResult/claims``, such
  /// as `age_over_18`. A credential whose revocation status is `unknown` (the issuer's status list
  /// couldn't be fetched) still passes, as it does in Authsignal; check
  /// ``PresentedCredential/revocationStatus`` to require `notRevoked`.
  public var isApproved: Bool {
    guard status == .completed, let result, result.state == .responseReceived,
      result.actionState == .challengeSucceeded, !result.credentials.isEmpty, result.unreadableCredentials == 0
    else { return false }
    return result.credentials.allSatisfy(\.isVerified)
  }

  public struct Status: RawRepresentable, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public var description: String { rawValue }

    /// Waiting for the reader to pick the check up.
    public static let pending = Status(rawValue: "PENDING")
    /// The reader is asking the customer for their credential.
    public static let inProgress = Status(rawValue: "IN_PROGRESS")
    /// Authsignal is verifying the presented credential.
    public static let verifying = Status(rawValue: "VERIFYING")
    public static let completed = Status(rawValue: "COMPLETED")
    public static let failed = Status(rawValue: "FAILED")
    public static let cancelled = Status(rawValue: "CANCELLED")
    public static let expired = Status(rawValue: "EXPIRED")

    public var isFinished: Bool { [.completed, .failed, .cancelled, .expired].contains(self) }
  }

  public struct CheckResult: Decodable, Equatable, Sendable {
    public let state: State
    /// The outcome of the location's action. A Block outcome completes the check with
    /// `challengeFailed`.
    public let actionState: ActionState?
    public let error: String?
    public let errorDescription: String?
    /// The disclosed claims by name, such as `age_over_18`, across all credentials. Empty unless the
    /// response was received.
    public let claims: [String: ClaimValue]
    /// The credentials the customer presented. On a `failed` check these are the rejected
    /// credentials, so check ``TerminalCheck/isApproved`` before trusting any claim.
    public let credentials: [PresentedCredential]
    /// Credentials in the response that this SDK version couldn't read. Any makes ``TerminalCheck/isApproved`` false.
    let unreadableCredentials: Int

    public init(
      state: State, actionState: ActionState?, error: String? = nil, errorDescription: String? = nil,
      claims: [String: ClaimValue] = [:], credentials: [PresentedCredential]
    ) {
      unreadableCredentials = 0
      self.state = state
      self.actionState = actionState
      self.error = error
      self.errorDescription = errorDescription
      self.claims = claims
      self.credentials = credentials
    }

    enum CodingKeys: String, CodingKey { case state, actionState, error, errorDescription, claims, credentials }

    public init(from decoder: Decoder) throws {
      let c = try decoder.container(keyedBy: CodingKeys.self)
      state = try c.decode(State.self, forKey: .state)
      actionState = try c.decodeIfPresent(ActionState.self, forKey: .actionState)
      error = try c.decodeIfPresent(String.self, forKey: .error)
      errorDescription = try c.decodeIfPresent(String.self, forKey: .errorDescription)
      claims = (try? c.decodeIfPresent([String: ClaimValue].self, forKey: .claims)) ?? [:]
      let lenient = try? c.decodeIfPresent([Lenient<PresentedCredential>].self, forKey: .credentials)
      credentials = lenient?.compactMap(\.value) ?? []
      if let lenient {
        unreadableCredentials = lenient.count - credentials.count
      } else {
        let presentButNotAList = c.contains(.credentials) && (try? c.decodeNil(forKey: .credentials)) == false
        unreadableCredentials = presentButNotAList ? 1 : 0
      }
    }

    public struct State: RawRepresentable, Hashable, Codable, Sendable, CustomStringConvertible {
      public let rawValue: String
      public init(rawValue: String) { self.rawValue = rawValue }
      public var description: String { rawValue }

      public static let responseReceived = State(rawValue: "RESPONSE_RECEIVED")
      public static let responseFailed = State(rawValue: "RESPONSE_FAILED")
    }

    public struct ActionState: RawRepresentable, Hashable, Codable, Sendable, CustomStringConvertible {
      public let rawValue: String
      public init(rawValue: String) { self.rawValue = rawValue }
      public var description: String { rawValue }

      public static let challengeSucceeded = ActionState(rawValue: "CHALLENGE_SUCCEEDED")
      public static let challengeFailed = ActionState(rawValue: "CHALLENGE_FAILED")
      public static let challengeRequired = ActionState(rawValue: "CHALLENGE_REQUIRED")
      public static let reviewRequired = ActionState(rawValue: "REVIEW_REQUIRED")
    }
  }

  enum CodingKeys: String, CodingKey {
    case id = "verificationId"
    case readerId = "terminalId"
    case optionId, optionName, reference, status, createdAt, expiresAt, resultExpiresAt, result
  }

  public init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    id = try c.decode(String.self, forKey: .id)
    readerId = try c.decode(String.self, forKey: .readerId)
    optionId = try c.decodeIfPresent(String.self, forKey: .optionId)
    optionName = try c.decodeIfPresent(String.self, forKey: .optionName)
    reference = try c.decodeIfPresent(String.self, forKey: .reference)
    status = try c.decode(Status.self, forKey: .status)
    createdAt = c.lenientDate(.createdAt)
    expiresAt = try c.date(.expiresAt)
    resultExpiresAt = try c.date(.resultExpiresAt)
    result = try c.decodeIfPresent(CheckResult.self, forKey: .result)
  }
}

/// A check that was started and has not finished. It survives relaunch.
public struct PendingTerminalCheck: Codable, Equatable, Sendable {
  public let readerId: String
  public let reference: String
  /// Nil until Authsignal confirms the check was created.
  public let checkId: String?

  public init(readerId: String, reference: String, checkId: String?) {
    self.readerId = readerId
    self.reference = reference
    self.checkId = checkId
  }
}

/// Changes to the pairing. New cases may be added in a minor version, so switch with a `default`.
public enum TerminalEvent: Equatable, Sendable {
  case paired(TerminalPairing)
  case unpaired
  /// The controller was deleted in the Authsignal Portal. The pairing is gone from this device.
  case removed(location: TerminalPairing.Location)
  /// The device key can't be used any more, for example after a restore to another device. The
  /// pairing is gone from this device. Pair again.
  case keyLost(location: TerminalPairing.Location)
  /// After pairing again, Authsignal couldn't be reached to delete the previous controller. It still
  /// shows in the Authsignal Portal: delete it there.
  case previousControllerNotDeleted(TerminalPairing)
}

/// Errors from ``TerminalController``. New cases may be added in a minor version, so switch with a
/// `default`.
public enum TerminalError: LocalizedError {
  /// The device has no Secure Enclave.
  case unsupportedDevice
  /// The pairing code is wrong, expired or already used.
  case invalidCode
  /// This device is not paired.
  case notPaired
  /// A confirmed check for another sale is still running. Resume it, or cancel it and discard it.
  case checkPending
  /// The reader is busy with another sale's check, usually because the customer is already presenting.
  /// Try again when it finishes, or use another reader.
  case readerBusy
  /// The controller was deleted in the Authsignal Portal.
  case removed
  /// The device key can't be used any more, for example after a restore to another device. The pairing
  /// is gone from this device. Pair again.
  case keyLost
  /// The reader is not in the paired location. `readers` is the current list, or nil when it couldn't
  /// be fetched.
  case readerUnavailable(readers: [TerminalReader]?)
  /// The check does not exist or its result has expired.
  case checkNotFound
  /// Authsignal could not be reached or refused the request. `underlying` is a ``TerminalServerError``
  /// for a refusal, or the network error.
  case unavailable(underlying: Error)

  public var errorDescription: String? {
    switch self {
    case .unsupportedDevice: return "This device can't be paired."
    case .invalidCode: return "The code is wrong or has expired."
    case .notPaired: return "This device isn't paired."
    case .checkPending: return "A check is still in progress."
    case .readerBusy: return "The reader is busy with another check."
    case .removed: return "This device was removed from its location."
    case .keyLost: return "This device must be paired again."
    case .readerUnavailable: return "The reader isn't available."
    case .checkNotFound: return "The check has expired."
    case .unavailable(let underlying): return underlying.localizedDescription
    }
  }
}

/// A non-success response from Authsignal.
public struct TerminalServerError: LocalizedError, Equatable, Sendable {
  public let status: Int
  /// The body's `error` field, only when the body is Authsignal's JSON error.
  public let error: String?
  /// The body's `errorCode` field, only when the body is Authsignal's JSON error.
  public let errorCode: String?
  /// The body's `errorDescription` field, when it isn't empty.
  public let message: String?

  public init(status: Int, error: String?, errorCode: String?, message: String?) {
    self.status = status
    self.error = error
    self.errorCode = errorCode
    self.message = message
  }

  public var errorDescription: String? {
    message ?? "Authsignal couldn't complete the request (\(status))."
  }
}

/// Decodes to nil instead of failing, so one odd element doesn't fail the whole response.
struct Lenient<T: Decodable>: Decodable {
  let value: T?
  init(from decoder: Decoder) throws { value = try? T(from: decoder) }
}

enum ISODate {
  static func parse(_ value: String) -> Date? {
    (try? Date(value, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
      ?? (try? Date(value, strategy: .iso8601))
  }
}

extension KeyedDecodingContainer {
  func date(_ key: Key) throws -> Date {
    let value = try decode(String.self, forKey: key)
    guard let date = ISODate.parse(value) else {
      throw DecodingError.dataCorruptedError(forKey: key, in: self, debugDescription: "not an ISO 8601 date")
    }
    return date
  }

  func lenientDate(_ key: Key) -> Date? {
    (try? decodeIfPresent(String.self, forKey: key)).flatMap(ISODate.parse)
  }
}
