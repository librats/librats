import CLibrats
import Foundation

// How a C callback reaches a Swift closure.
//
// Every callback in the C ABI is a plain function pointer plus a `void* user`.
// The function pointers here are non-capturing closure literals (the only kind
// Swift can turn into one); `user` is an unretained pointer to a Handler, which
// carries the closure and where to run it. The node keeps every Handler it
// registers alive in a HandlerStore until rats_destroy() has returned -- after
// that no callback can fire, so none can reach a freed Handler.

/// One registered closure and the queue it runs on.
final class Handler<Event>: @unchecked Sendable {
    private let queue: DispatchQueue?
    private let body: @Sendable (Event) -> Void

    init(queue: DispatchQueue?, body: @escaping @Sendable (Event) -> Void) {
        self.queue = queue
        self.body = body
    }

    /// Run the closure with `event`, which the caller has already copied out of
    /// whatever the library handed it (that is valid only during the callback).
    func deliver(_ event: Event) {
        if let queue {
            queue.async { self.body(event) }
        } else {
            CallbackThread.run { body(event) }
        }
    }

    /// The `void* user` handed to the C ABI. Unretained: the HandlerStore owns it.
    var opaque: UnsafeMutableRawPointer { Unmanaged.passUnretained(self).toOpaque() }

    static func from(_ user: UnsafeMutableRawPointer?) -> Handler<Event>? {
        guard let user else { return nil }
        return Unmanaged<Handler<Event>>.fromOpaque(user).takeUnretainedValue()
    }
}

/// Every handler of one message channel. The library takes no new handler once the
/// node runs, so it gets this one, which hands each message to all of them and can
/// be given more at any time.
final class ChannelHandlers: @unchecked Sendable {
    private let lock = NSLock()
    private var handlers: [Handler<(PeerID, Data)>]

    init(_ first: Handler<(PeerID, Data)>) { handlers = [first] }

    func add(_ handler: Handler<(PeerID, Data)>) {
        lock.lock()
        handlers.append(handler)
        lock.unlock()
    }

    func deliver(_ message: (PeerID, Data)) {
        lock.lock()
        let current = handlers
        lock.unlock()
        for handler in current { handler.deliver(message) }
    }
}

/// Owns every Handler a node registered, for as long as the node exists.
///
/// Handlers are only ever added. One replaced or removed in the library (a second
/// subscribe to the same topic, offJSON) may still be running on a library thread
/// at that moment, so it cannot be freed then; it goes when the node does. That
/// costs a few bytes per replacement, which is the price of never racing a
/// callback in flight.
final class HandlerStore: @unchecked Sendable {
    private let lock = NSLock()
    private var handlers: [AnyObject] = []

    func keep<T: AnyObject>(_ handler: T) -> T {
        lock.lock()
        handlers.append(handler)
        lock.unlock()
        return handler
    }
}

/// Marks a thread as running a handler inline, inside a library callback.
///
/// The C ABI refuses rats_stop()/rats_destroy() from inside a node's own callback,
/// because stopping joins the thread that is running it. A Swift caller does not
/// always choose where that happens -- releasing the last reference to a node in a
/// handler runs deinit right there -- so RatsNode asks this and moves the teardown
/// to another thread instead. Only inline delivery (no callback queue) can be in
/// this state; a handler on a queue is never inside the library.
enum CallbackThread {
    private static let key: pthread_key_t = {
        var key = pthread_key_t()
        precondition(pthread_key_create(&key, nil) == 0, "pthread_key_create failed")
        return key
    }()

    static var isActive: Bool { pthread_getspecific(key) != nil }

    static func run(_ body: () -> Void) {
        let outer = pthread_getspecific(key)
        pthread_setspecific(key, UnsafeRawPointer(bitPattern: 1))
        defer { pthread_setspecific(key, outer) }
        body()
    }
}

// MARK: - small C helpers

/// `body` with a C string for `string`, or NULL for nil.
func withOptionalCString<R>(_ string: String?, _ body: (UnsafePointer<CChar>?) throws -> R) rethrows -> R {
    guard let string else { return try body(nil) }
    return try string.withCString { try body($0) }
}

/// `body` with the file-system representation of `url`'s path.
func withPath<R>(_ url: URL, _ body: (UnsafePointer<CChar>?) throws -> R) rethrows -> R {
    try url.withUnsafeFileSystemRepresentation(body)
}

/// Copy a library-owned string array (rats_peer_ids, rats_observed_addresses)
/// into Swift and release it.
func takeStrings(_ fetch: (UnsafeMutablePointer<Int>) -> UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) -> [String] {
    var count = 0
    guard let array = fetch(&count) else { return [] }
    defer { rats_strings_free(array, count) }
    return (0..<count).compactMap { array[$0].map { String(cString: $0) } }
}

/// Bytes the library hands a callback, copied: they are valid only during it.
func copyBytes(_ data: UnsafeRawPointer?, _ count: Int) -> Data {
    guard let data, count > 0 else { return Data() }
    return Data(bytes: data, count: count)
}

/// Seconds to whole milliseconds for a C field where 0 means "the default": a
/// positive interval never rounds down to that 0.
func milliseconds(_ seconds: TimeInterval) -> UInt32 {
    guard seconds > 0 else { return 0 }
    guard seconds.isFinite, seconds * 1000 < Double(UInt32.max - 1) else { return UInt32.max - 1 }
    return Swift.max(1, UInt32((seconds * 1000).rounded()))
}
