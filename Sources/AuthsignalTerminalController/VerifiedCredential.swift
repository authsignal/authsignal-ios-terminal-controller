import Foundation

/// A credential the reader received and Authsignal verified.
public struct VerifiedCredential: Decodable, Sendable {
  public let docType: String
  /// namespace → element → value, as the backend decoded them.
  public let claims: [String: [String: JSONValue]]
  public let issuer: VerifiedIssuer?
  public let deviceAuthVerified: Bool?
  /// `DEVICE_SIGNATURE` or `DEVICE_MAC`. Which one a real wallet actually used is worth reading —
  /// only proximity can check a `DeviceMac` at all.
  public let deviceAuthMechanism: String?
  public let claimsVerified: Bool?
  /// `NOT_REVOKED`, `REVOKED`, or `UNKNOWN`.
  public let revocationStatus: String?
  public let credentialValidFrom: String?
  public let credentialValidUntil: String?
  public let dscValidFrom: String?
  public let dscValidUntil: String?
  /// Elements the wallet released that the request did not ask for.
  public let overDisclosedClaims: [String]?

  private enum CodingKeys: String, CodingKey {
    case docType, claims, issuer, deviceAuthVerified, deviceAuthMechanism, claimsVerified,
      revocationStatus, overDisclosedClaims, validity, documentSigner
    case credentialValidFrom, credentialValidUntil, dscValidFrom, dscValidUntil
  }

  private struct Validity: Decodable {
    let validFrom: String?
    let validUntil: String?
  }

  public init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    docType = try c.decode(String.self, forKey: .docType)
    claims = try c.decode([String: [String: JSONValue]].self, forKey: .claims)
    issuer = try c.decodeIfPresent(VerifiedIssuer.self, forKey: .issuer)
    deviceAuthVerified = try c.decodeIfPresent(Bool.self, forKey: .deviceAuthVerified)
    deviceAuthMechanism = try c.decodeIfPresent(String.self, forKey: .deviceAuthMechanism)
    claimsVerified = try c.decodeIfPresent(Bool.self, forKey: .claimsVerified)
    revocationStatus = try c.decodeIfPresent(String.self, forKey: .revocationStatus)
    overDisclosedClaims = try c.decodeIfPresent([String].self, forKey: .overDisclosedClaims)
    let validity = try c.decodeIfPresent(Validity.self, forKey: .validity)
    let signer = try c.decodeIfPresent(Validity.self, forKey: .documentSigner)
    credentialValidFrom =
      try validity?.validFrom ?? c.decodeIfPresent(String.self, forKey: .credentialValidFrom)
    credentialValidUntil =
      try validity?.validUntil ?? c.decodeIfPresent(String.self, forKey: .credentialValidUntil)
    dscValidFrom = try signer?.validFrom ?? c.decodeIfPresent(String.self, forKey: .dscValidFrom)
    dscValidUntil = try signer?.validUntil ?? c.decodeIfPresent(String.self, forKey: .dscValidUntil)
  }
}

/// Who issued a verified credential, and whether the tenant trusts them.
public struct VerifiedIssuer: Decodable, Sendable {
  public let trusted: Bool
  public let authority: String?
  public let country: String?
  public let fingerprint: String?
}

// MARK: - JSON values

/// A decoded JSON value of unknown shape.
///
/// Claim values are `unknown` server-side — an mdoc element can be a string, a number, a boolean, a
/// date, a nested structure, or a byte string that was a portrait. Rendering them needs the value,
/// not a guess at its type.
public enum JSONValue: Decodable, Equatable, Sendable {
  case string(String)
  case number(Double)
  case bool(Bool)
  case array([JSONValue])
  case object([String: JSONValue])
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
    } else if let value = try? container.decode([JSONValue].self) {
      self = .array(value)
    } else if let value = try? container.decode([String: JSONValue].self) {
      self = .object(value)
    } else {
      throw DecodingError.dataCorruptedError(
        in: container, debugDescription: "unsupported JSON value")
    }
  }

  /// Rendered for display. Integers lose their trailing `.0`, because an `age_over_18` shown as
  /// `1.0` reads as a bug.
  public var rendered: String {
    switch self {
    case .string(let value): return value
    case .number(let value):
      return value == value.rounded() && abs(value) < 1e15
        ? String(Int(value)) : String(value)
    case .bool(let value): return value ? "true" : "false"
    case .array(let values): return "[" + values.map(\.rendered).joined(separator: ", ") + "]"
    case .object(let values):
      return "{"
        + values.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value.rendered)" }
        .joined(separator: ", ") + "}"
    case .null: return "null"
    }
  }
}
