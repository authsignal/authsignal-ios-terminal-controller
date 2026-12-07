import Foundation

/// Everything that belongs to one storage rather than one client: the store, the operation queue,
/// access tokens, event listeners and the controller being deleted. Every ``TerminalController`` on the
/// same storage gets the same one, so a second instance or a recreated view model can't race the first.
final class SharedState: Sendable {
  let store: PairingStore
  let operations = AsyncLock()
  let tokens = AccessTokens()
  let hub = EventHub()
  let controllerBeingDeleted = Locked<String?>(nil)

  private init(_ backend: PairingStore.Backend) { store = PairingStore(backend) }

  private static let registry = Locked<[String: SharedState]>([:])

  static func shared(_ backend: PairingStore.Backend) -> SharedState {
    let key: String
    switch backend {
    case .keychain(let service): key = "keychain:" + service
    case .memory(let box): key = "memory:\(ObjectIdentifier(box).hashValue)"
    }
    return registry.update { states in
      if let state = states[key] { return state }
      let state = SharedState(backend)
      states[key] = state
      return state
    }
  }
}

/// Delivers pairing events to every stream that exists when they happen.
final class EventHub: @unchecked Sendable {
  private let lock = NSLock()
  private var continuations: [UUID: AsyncStream<TerminalEvent>.Continuation] = [:]

  func stream() -> AsyncStream<TerminalEvent> {
    AsyncStream { continuation in
      let id = UUID()
      lock.locked { continuations[id] = continuation }
      continuation.onTermination = { [weak self] _ in
        self?.lock.locked { _ = self?.continuations.removeValue(forKey: id) }
      }
    }
  }

  func emit(_ event: TerminalEvent) {
    for continuation in lock.locked({ Array(continuations.values) }) { continuation.yield(event) }
  }
}
