import CryptoKit
import Foundation

/// The device's pairing key: a Secure Enclave P-256 key. Authsignal gets its public JWK at pairing,
/// and every token request is an ES256 JWT signed with it.
protocol DeviceKey: Sendable {
  var isSupported: Bool { get }
  /// How the key is protected, as a FIDO key protection value.
  var protection: String { get }
  /// A new key. The returned ID is the key's opaque Secure Enclave blob, usable only on this device.
  func generateKey() throws -> String
  func publicJWK(_ keyId: String) throws -> [String: String]
  /// A raw `r || s` ES256 signature over `data`.
  func sign(_ keyId: String, _ data: Data) throws -> Data
}

struct DeviceKeyLost: Error {}

struct SecureEnclaveDeviceKey: DeviceKey {
  var isSupported: Bool { SecureEnclave.isAvailable }
  var protection: String { "secure_element" }

  func generateKey() throws -> String {
    var error: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error)
    else { throw error!.takeRetainedValue() as Error }
    return try SecureEnclave.P256.Signing.PrivateKey(accessControl: access).dataRepresentation.base64EncodedString()
  }

  func publicJWK(_ keyId: String) throws -> [String: String] {
    let raw = try key(keyId).publicKey.rawRepresentation
    return [
      "kty": "EC", "crv": "P-256",
      "x": raw.prefix(32).base64URLEncoded, "y": raw.suffix(32).base64URLEncoded,
    ]
  }

  func sign(_ keyId: String, _ data: Data) throws -> Data {
    try key(keyId).signature(for: data).rawRepresentation
  }

  private func key(_ keyId: String) throws -> SecureEnclave.P256.Signing.PrivateKey {
    guard let blob = Data(base64Encoded: keyId),
      let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
    else { throw DeviceKeyLost() }
    return key
  }
}

extension Data {
  var base64URLEncoded: String {
    base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}
