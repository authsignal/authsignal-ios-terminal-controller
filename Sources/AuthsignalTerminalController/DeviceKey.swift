import CryptoKit
import Foundation

/// The device's pairing key. Authsignal gets its public JWK at pairing, and every token request is an
/// ES256 JWT signed with it.
protocol DeviceKey: Sendable {
  var isSupported: Bool { get }
  /// How the key is protected, as a FIDO key protection value.
  var protection: String { get }
  /// A new key. The returned ID is the key's opaque blob, usable only on this device.
  func generateKey() throws -> String
  func publicJWK(_ keyId: String) throws -> [String: String]
  /// A raw `r || s` ES256 signature over `data`.
  func sign(_ keyId: String, _ data: Data) throws -> Data
}

struct DeviceKeyLost: Error {}

extension P256.Signing.PublicKey {
  var jwk: [String: String] {
    let raw = rawRepresentation
    return [
      "kty": "EC", "crv": "P-256",
      "x": raw.prefix(32).base64URLEncoded, "y": raw.suffix(32).base64URLEncoded,
    ]
  }
}

/// A Secure Enclave P-256 key.
struct SecureEnclaveDeviceKey: DeviceKey {
  var isSupported: Bool { SecureEnclave.isAvailable }
  var protection: String { "secure_element" }

  func generateKey() throws -> String {
    var error: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error)
    else { throw error.map { $0.takeRetainedValue() as Error } ?? DeviceKeyLost() }
    return try SecureEnclave.P256.Signing.PrivateKey(accessControl: access).dataRepresentation.base64EncodedString()
  }

  func publicJWK(_ keyId: String) throws -> [String: String] { try key(keyId).publicKey.jwk }

  func sign(_ keyId: String, _ data: Data) throws -> Data {
    try key(keyId).signature(for: data).rawRepresentation
  }

  /// The key, or ``DeviceKeyLost`` when this device's Secure Enclave can't use the blob, for example
  /// after a restore to another device. A locked-device error is passed on, because it is temporary.
  private func key(_ keyId: String) throws -> SecureEnclave.P256.Signing.PrivateKey {
    guard let blob = Data(base64Encoded: keyId) else { throw DeviceKeyLost() }
    do {
      return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
    } catch let error as NSError where error.code == Int(errSecInteractionNotAllowed) {
      throw error
    } catch {
      throw DeviceKeyLost()
    }
  }
}

#if targetEnvironment(simulator)
  /// A software P-256 key, so pairing works in the Simulator, which has no Secure Enclave. Authsignal
  /// records it as `keyProtection: "software"`. Device builds never use it.
  struct SoftwareDeviceKey: DeviceKey {
    var isSupported: Bool { true }
    var protection: String { "software" }

    func generateKey() throws -> String { P256.Signing.PrivateKey().rawRepresentation.base64EncodedString() }

    func publicJWK(_ keyId: String) throws -> [String: String] { try key(keyId).publicKey.jwk }

    func sign(_ keyId: String, _ data: Data) throws -> Data {
      try key(keyId).signature(for: data).rawRepresentation
    }

    private func key(_ keyId: String) throws -> P256.Signing.PrivateKey {
      guard let raw = Data(base64Encoded: keyId), let key = try? P256.Signing.PrivateKey(rawRepresentation: raw)
      else { throw DeviceKeyLost() }
      return key
    }
  }
#endif

extension Data {
  var base64URLEncoded: String {
    base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }
}
