import Foundation

extension NSLock {
  func locked<T>(_ body: () throws -> T) rethrows -> T {
    lock()
    defer { unlock() }
    return try body()
  }
}

final class Locked<Value>: @unchecked Sendable {
  private let lock = NSLock()
  private var value: Value

  init(_ value: Value) { self.value = value }
  func get() -> Value { lock.locked { value } }
  func set(_ newValue: Value) { lock.locked { value = newValue } }
  func update<T>(_ body: (inout Value) -> T) -> T { lock.locked { body(&value) } }
}

/// Runs operations one at a time, in order, across suspension points. A caller cancelled while it
/// waits, or before its turn starts, gets `CancellationError` and its operation never runs.
final class AsyncLock: @unchecked Sendable {
  private let lock = NSLock()
  private var held = false
  private var waiters: [(id: UUID, continuation: CheckedContinuation<Void, Error>)] = []

  func run<T>(_ body: () async throws -> T) async throws -> T {
    try await acquire()
    defer { release() }
    try Task.checkCancellation()
    return try await body()
  }

  private func acquire() async throws {
    let id = UUID()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        let outcome = lock.locked { () -> Result<Void, Error>? in
          if !held {
            held = true
            return .success(())
          }
          if Task.isCancelled { return .failure(CancellationError()) }
          waiters.append((id, continuation))
          return nil
        }
        if let outcome { continuation.resume(with: outcome) }
      }
    } onCancel: {
      let waiter = lock.locked { () -> CheckedContinuation<Void, Error>? in
        guard let index = waiters.firstIndex(where: { $0.id == id }) else { return nil }
        return waiters.remove(at: index).continuation
      }
      waiter?.resume(throwing: CancellationError())
    }
  }

  private func release() {
    let next = lock.locked { () -> CheckedContinuation<Void, Error>? in
      if waiters.isEmpty {
        held = false
        return nil
      }
      return waiters.removeFirst().continuation
    }
    next?.resume()
  }
}
