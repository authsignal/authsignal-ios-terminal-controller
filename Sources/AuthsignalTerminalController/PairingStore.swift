import Foundation
import Security

final class PairingStore: @unchecked Sendable {
  /// Where items live. Hostless iOS test bundles get errSecMissingEntitlement from the Keychain,
  /// so tests pass a shared in-memory dictionary instead.
  enum Backend {
    case keychain(service: String)
    case memory(MemoryItems)
  }

  final class MemoryItems: @unchecked Sendable {
    var items: [String: Data] = [:]
  }

  private let backend: Backend
  private let lock = NSLock()
  private var _pending: PendingTerminalCheck?
  private var _pairing: TerminalPairing?
  private var _claim: PendingClaim?

  init(_ backend: Backend) {
    self.backend = backend
    _pending = try? load(PendingTerminalCheck.self, account: "pendingCheck")
    _pairing = try? load(TerminalPairing.self, account: "pairing")
    _claim = try? load(PendingClaim.self, account: "claim")
  }

  /// A claim whose result is not known yet. It is sent again with the same key.
  var claim: PendingClaim? { lock.locked { _claim } }

  func setClaim(_ claim: PendingClaim?) throws {
    try lock.locked {
      if let claim { try save(claim, account: "claim") } else { try remove("claim") }
      _claim = claim
    }
  }

  var pairing: TerminalPairing? { lock.locked { _pairing } }
  var pending: PendingTerminalCheck? { lock.locked { _pending } }

  func setPairing(_ pairing: TerminalPairing) throws {
    try lock.locked {
      try save(pairing, account: "pairing")
      _pairing = pairing
    }
  }

  func setPending(_ pending: PendingTerminalCheck?) throws {
    try lock.locked {
      if let pending { try save(pending, account: "pendingCheck") } else { try remove("pendingCheck") }
      _pending = pending
    }
  }

  func clearPending(checkId: String) {
    lock.locked {
      guard _pending?.checkId == checkId else { return }
      try? remove("pendingCheck")
      _pending = nil
    }
  }

  /// Removes the pairing and pending check only while `controllerId` is still the stored pairing.
  @discardableResult
  func remove(controllerId: String) -> Bool {
    lock.locked {
      guard _pairing?.controllerId == controllerId else { return false }
      try? remove("pairing")
      try? remove("pendingCheck")
      _pairing = nil
      _pending = nil
      return true
    }
  }

  private func save<T: Encodable>(_ value: T, account: String) throws {
    let data = try JSONEncoder().encode(value)
    guard case .keychain(let service) = backend else { return memory[account] = data }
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
    guard case .keychain(let service) = backend else { return memory[account] = nil }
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
  var errorDescription: String? { "Could not update secure storage (\(status))." }
}

extension NSLock {
  func locked<T>(_ body: () throws -> T) rethrows -> T {
    lock()
    defer { unlock() }
    return try body()
  }
}
