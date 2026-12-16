import CLibrats

/// A librats call that failed.
public struct RatsError: Error, Equatable, Sendable, CustomStringConvertible {
    public enum Code: Equatable, Sendable {
        /// A malformed argument: a bad peer id, invalid JSON, an impossible configuration.
        case invalidArgument
        /// The call needs a started node.
        case notStarted
        /// Allowed only before `start()`: enabling a subsystem, registering most handlers.
        case alreadyStarted
        /// The subsystem the call belongs to was not enabled before `start()`.
        case notEnabled
        /// The peer is not connected.
        case noSuchPeer
        /// No such transfer, or a path that cannot be read.
        case notFound
        /// Nothing to do or nothing to try with: already connected, already trying,
        /// or no peer can help.
        case declined
        /// `start()` could not open its sockets; the listen port is probably taken.
        case bind
        case internalError
        /// A code this version of the wrapper does not know.
        case unknown(Int)
    }

    public let code: Code
    /// The call that failed, e.g. "send".
    public let operation: String
    /// The library's account of what failed and why, e.g. "listening on TCP
    /// 0.0.0.0:8080: address in use (posix 48)"; empty when there is none. For
    /// people and logs: branch on `code`.
    public let message: String

    public init(_ code: Code, operation: String, message: String = "") {
        self.code = code
        self.operation = operation
        self.message = message
    }

    /// A failed C call. The message is the calling thread's last failure, so this
    /// runs at once, on the thread that made the call.
    init(_ err: rats_error_t, operation: String) {
        let code: Code
        switch err {
        case RATS_ERR_INVALID_ARG:     code = .invalidArgument
        case RATS_ERR_NOT_STARTED:     code = .notStarted
        case RATS_ERR_ALREADY_STARTED: code = .alreadyStarted
        case RATS_ERR_NOT_ENABLED:     code = .notEnabled
        case RATS_ERR_NO_SUCH_PEER:    code = .noSuchPeer
        case RATS_ERR_NOT_FOUND:       code = .notFound
        case RATS_ERR_DECLINED:        code = .declined
        case RATS_ERR_BIND:            code = .bind
        case RATS_ERR_INTERNAL:        code = .internalError
        default:                       code = .unknown(Int(err.rawValue))
        }
        self.init(code, operation: operation, message: String(cString: rats_last_error_message()))
    }

    public var description: String {
        message.isEmpty ? "librats \(operation): \(code)" : "librats \(operation): \(code): \(message)"
    }
}

/// Throw unless the C call succeeded.
@inline(__always)
func check(_ err: rats_error_t, _ operation: @autoclosure () -> String) throws {
    if err != RATS_OK { throw RatsError(err, operation: operation()) }
}
