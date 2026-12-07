import Foundation

/// A credential the customer presented to the reader, with the results of Authsignal's checks on it.
public struct PresentedCredential: Decodable, Equatable, Sendable {
  public let docType: String
  /// namespace → element → value, as Authsignal decoded them.
  public let claims: [String: [String: ClaimValue]]
  public let issuer: CredentialIssuer?
  public let deviceAuthVerified: Bool?
  public let deviceAuthMechanism: DeviceAuthMechanism?
  public let claimsVerified: Bool?
  public let revocationStatus: RevocationStatus?
  public let credentialValidFrom: Date?
  public let credentialValidUntil: Date?
  /// Elements the wallet released that the request did not ask for.
  public let overDisclosedClaims: [String]?

  public init(
    docType: String, claims: [String: [String: ClaimValue]], issuer: CredentialIssuer?, deviceAuthVerified: Bool?,
    deviceAuthMechanism: DeviceAuthMechanism? = nil, claimsVerified: Bool?, revocationStatus: RevocationStatus?,
    credentialValidFrom: Date? = nil, credentialValidUntil: Date? = nil, overDisclosedClaims: [String]? = nil
  ) {
    self.docType = docType
    self.claims = claims
    self.issuer = issuer
    self.deviceAuthVerified = deviceAuthVerified
    self.deviceAuthMechanism = deviceAuthMechanism
    self.claimsVerified = claimsVerified
    self.revocationStatus = revocationStatus
    self.credentialValidFrom = credentialValidFrom
    self.credentialValidUntil = credentialValidUntil
    self.overDisclosedClaims = overDisclosedClaims
  }

  /// True when the claims and device authentication verified, the issuer is trusted, and the
  /// credential is not revoked.
  public var isVerified: Bool {
    claimsVerified == true && deviceAuthVerified == true && issuer?.trusted == true && revocationStatus != .revoked
  }

  public struct RevocationStatus: RawRepresentable, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public var description: String { rawValue }

    public static let notRevoked = RevocationStatus(rawValue: "NOT_REVOKED")
    public static let revoked = RevocationStatus(rawValue: "REVOKED")
    public static let unknown = RevocationStatus(rawValue: "UNKNOWN")
  }

  public struct DeviceAuthMechanism: RawRepresentable, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public var description: String { rawValue }

    public static let deviceSignature = DeviceAuthMechanism(rawValue: "DEVICE_SIGNATURE")
    public static let deviceMac = DeviceAuthMechanism(rawValue: "DEVICE_MAC")
  }

  private enum CodingKeys: String, CodingKey {
    case docType, claims, issuer, deviceAuthVerified, deviceAuthMechanism, claimsVerified,
      revocationStatus, overDisclosedClaims, validity
  }

  private enum ValidityKeys: String, CodingKey { case validFrom, validUntil }

  public init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    docType = try c.decodeIfPresent(String.self, forKey: .docType) ?? ""
    claims = (try? c.decodeIfPresent([String: [String: ClaimValue]].self, forKey: .claims)) ?? [:]
    issuer = try? c.decodeIfPresent(CredentialIssuer.self, forKey: .issuer)
    deviceAuthVerified = try c.decodeIfPresent(Bool.self, forKey: .deviceAuthVerified)
    deviceAuthMechanism = try c.decodeIfPresent(DeviceAuthMechanism.self, forKey: .deviceAuthMechanism)
    claimsVerified = try c.decodeIfPresent(Bool.self, forKey: .claimsVerified)
    revocationStatus = try c.decodeIfPresent(RevocationStatus.self, forKey: .revocationStatus)
    overDisclosedClaims = try? c.decodeIfPresent([String].self, forKey: .overDisclosedClaims)
    let validity = try? c.nestedContainer(keyedBy: ValidityKeys.self, forKey: .validity)
    credentialValidFrom = validity?.lenientDate(.validFrom)
    credentialValidUntil = validity?.lenientDate(.validUntil)
  }
}

/// Who issued a credential, and whether the tenant trusts them.
public struct CredentialIssuer: Decodable, Equatable, Sendable {
  public let trusted: Bool
  /// Authsignal's ID for a trusted issuer.
  public let issuerId: String?
  /// The issuer's display name, such as "Arizona MVD", when Authsignal knows it.
  public let name: String?
  public let authority: String?
  public let country: String?
  public let stateOrProvince: String?
  public let organization: String?

  public init(
    trusted: Bool, issuerId: String? = nil, name: String? = nil, authority: String? = nil, country: String? = nil,
    stateOrProvince: String? = nil, organization: String? = nil
  ) {
    self.trusted = trusted
    self.issuerId = issuerId
    self.name = name
    self.authority = authority
    self.country = country
    self.stateOrProvince = stateOrProvince
    self.organization = organization
  }
}

// MARK: - JSON values

/// A claim value. An mdoc element can be a string, a number, a boolean, a date (as an ISO 8601
/// string), a nested structure, or binary data such as a portrait (as a base64 data URL string).
public enum ClaimValue: Decodable, Equatable, Sendable {
  case string(String)
  case number(Double)
  case bool(Bool)
  case array([ClaimValue])
  case object([String: ClaimValue])
  case null

  public init(from decoder: Decoder) throws {
    let container = try decoder.singleValueContainer()
    if container.decodeNil() {
      self = .null
    } else if let value = try? container.decode(Bool.self) {
      self = .bool(value)
    } else if let value = try? container.decode(Double.self) {
      self = .number(value)
    } else if let value = try? container.decode(String.self) {
      self = .string(value)
    } else if let value = try? container.decode([ClaimValue].self) {
      self = .array(value)
    } else if let value = try? container.decode([String: ClaimValue].self) {
      self = .object(value)
    } else {
      throw DecodingError.dataCorruptedError(in: container, debugDescription: "unsupported JSON value")
    }
  }

  /// The value when it is a boolean.
  public var boolValue: Bool? { if case .bool(let value) = self { return value } else { return nil } }

  /// The value when it is a string.
  public var stringValue: String? { if case .string(let value) = self { return value } else { return nil } }

  /// Rendered for display. Whole numbers have no trailing `.0`.
  public var rendered: String {
    switch self {
    case .string(let value): return value
    case .number(let value):
      return value == value.rounded() && abs(value) < 1e15 ? String(Int(value)) : String(value)
    case .bool(let value): return value ? "true" : "false"
    case .array(let values): return "[" + values.map(\.rendered).joined(separator: ", ") + "]"
    case .object(let values):
      return "{"
        + values.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value.rendered)" }.joined(separator: ", ")
        + "}"
    case .null: return "null"
    }
  }
}
