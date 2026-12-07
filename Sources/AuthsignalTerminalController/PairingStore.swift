import Foundation
import Security

/// The pairing as stored: the public pairing plus the device key's ID, in one flat record. The record's
/// shape is the Keychain format, so it is spelled out here rather than taken from the public types.
struct StoredPairing: Codable, Equatable {
  let pairing: TerminalPairing
  let keyId: String

  init(pairing: TerminalPairing, keyId: String) {
    self.pairing = pairing
    self.keyId = keyId
  }

  private enum CodingKeys: String, CodingKey { case controllerId, name, location, tenantName, baseURL, keyId }
  private enum LocationKeys: String, CodingKey { case terminalLocationId, name }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    let location = try c.nestedContainer(keyedBy: LocationKeys.self, forKey: .location)
    pairing = TerminalPairing(
      controllerId: try c.decode(String.self, forKey: .controllerId),
      name: try c.decode(String.self, forKey: .name),
      location: .init(
        terminalLocationId: try location.decode(String.self, forKey: .terminalLocationId),
        name: try location.decode(String.self, forKey: .name)),
      tenantName: try c.decodeIfPresent(String.self, forKey: .tenantName),
      baseURL: try c.decode(URL.self, forKey: .baseURL))
    keyId = try c.decode(String.self, forKey: .keyId)
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    try c.encode(pairing.controllerId, forKey: .controllerId)
    try c.encode(pairing.name, forKey: .name)
    var location = c.nestedContainer(keyedBy: LocationKeys.self, forKey: .location)
    try location.encode(pairing.location.terminalLocationId, forKey: .terminalLocationId)
    try location.encode(pairing.location.name, forKey: .name)
    try c.encodeIfPresent(pairing.tenantName, forKey: .tenantName)
    try c.encode(pairing.baseURL, forKey: .baseURL)
    try c.encode(keyId, forKey: .keyId)
  }
}

final class PairingStore: @unchecked Sendable {
  /// Where items live. Hostless iOS test bundles get errSecMissingEntitlement from the Keychain,
  /// so tests pass a shared in-memory dictionary instead.
  enum Backend {
    case keychain(service: String)
    case memory(MemoryItems)
  }

  final class MemoryItems: @unchecked Sendable {
    var items: [String: Data] = [:]
    /// A Keychain status every read fails with, such as errSecInteractionNotAllowed before first unlock.
    var readFailure: OSStatus?
    /// A Keychain status every delete fails with.
    var deleteFailure: OSStatus?
  }

  private let backend: Backend
  private let lock = NSLock()

  init(_ backend: Backend) {
    self.backend = backend
  }

  /// A claim whose result is not known yet. It is sent again with the same key.
  func claim() throws -> PendingClaim? { try lock.locked { try read("claim") } }

  func setClaim(_ claim: PendingClaim?) throws {
    try lock.locked {
      if let claim { try save(claim, account: "claim") } else { try remove("claim") }
    }
  }

  /// The stored pairing, read from the Keychain each time so every client sees the same one. Throws
  /// when the Keychain can't be read, so a caller about to change something never takes "unreadable"
  /// for "absent".
  func pairing() throws -> StoredPairing? { try lock.locked { try read("pairing") } }

  func pending() throws -> PendingTerminalCheck? { try lock.locked { try read("pendingCheck") } }

  /// Saves the pairing, then drops the pending check, which belonged to the previous pairing.
  func setPairing(_ pairing: StoredPairing) throws {
    try lock.locked {
      try save(pairing, account: "pairing")
      try? remove("pendingCheck")
    }
  }

  /// Saves the pending check only while `controllerId` is still the stored pairing.
  func setPending(_ pending: PendingTerminalCheck, controllerId: String) throws -> Bool {
    try lock.locked {
      guard (try read("pairing") as StoredPairing?)?.pairing.controllerId == controllerId else { return false }
      try save(pending, account: "pendingCheck")
      return true
    }
  }

  /// Clears the pending check when `shouldClear` accepts it.
  func clearPending(where shouldClear: (PendingTerminalCheck) -> Bool = { _ in true }) throws {
    try lock.locked {
      guard let current: PendingTerminalCheck = try read("pendingCheck"), shouldClear(current) else { return }
      try remove("pendingCheck")
    }
  }

  /// Removes the pairing and pending check only while `controllerId` is still the stored pairing.
  @discardableResult
  func remove(controllerId: String) throws -> Bool {
    try lock.locked {
      guard (try read("pairing") as StoredPairing?)?.pairing.controllerId == controllerId else { return false }
      try remove("pendingCheck")
      try remove("pairing")
      return true
    }
  }

  /// The item, or nil when it is absent or can't be decoded. A Keychain error is thrown.
  private func read<T: Decodable>(_ account: String) throws -> T? {
    do {
      return try load(T.self, account: account)
    } catch let error as KeychainError {
      throw error
    } catch {
      return nil
    }
  }

  private func save<T: Encodable>(_ value: T, account: String) throws {
    let data = try JSONEncoder().encode(value)
    guard case .keychain(let service) = backend else {
      memory[account] = data
      return
    }
    let query = query(service, account)
    let values: [String: Any] = [
      kSecValueData as String: data,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]
    var status = SecItemUpdate(query as CFDictionary, values as CFDictionary)
    if status == errSecItemNotFound {
      status = SecItemAdd(query.merging(values) { _, new in new } as CFDictionary, nil)
    }
    guard status == errSecSuccess else { throw KeychainError(status: status) }
  }

  private func load<T: Decodable>(_ type: T.Type, account: String) throws -> T? {
    guard case .keychain(let service) = backend else {
      if case .memory(let box) = backend, let status = box.readFailure { throw KeychainError(status: status) }
      return try memory[account].map { try JSONDecoder().decode(type, from: $0) }
    }
    var query = query(service, account)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = result as? Data else { throw KeychainError(status: status) }
    return try JSONDecoder().decode(type, from: data)
  }

  private func remove(_ account: String) throws {
    guard case .keychain(let service) = backend else {
      if case .memory(let box) = backend, let status = box.deleteFailure { throw KeychainError(status: status) }
      memory[account] = nil
      return
    }
    let status = SecItemDelete(query(service, account) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
  }

  private var memory: [String: Data] {
    get { if case .memory(let box) = backend { return box.items } else { return [:] } }
    set { if case .memory(let box) = backend { box.items = newValue } }
  }

  private func query(_ service: String, _ account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
  }
}

struct PendingClaim: Codable, Equatable {
  let code: String
  let keyId: String
  let baseURL: URL
}

struct KeychainError: LocalizedError {
  let status: OSStatus
  var errorDescription: String? { "Couldn't update secure storage (\(status))." }
}
