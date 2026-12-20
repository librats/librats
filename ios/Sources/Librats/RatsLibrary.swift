import CLibrats
import Foundation

/// Process-wide settings and facts: they belong to the library, not to a node.
public enum RatsLibrary {
    /// Library version with the build number, e.g. "2.3.7.884".
    public static var version: String { String(cString: rats_version_string()) }

    /// `git describe` of the build, e.g. "v1.2.3-4-gabcdef".
    public static var gitDescribe: String { String(cString: rats_git_describe()) }

    /// Log level of every node in the process; `.info` by default.
    public static func setLogLevel(_ level: LogLevel) {
        rats_set_log_level(level.cValue)
    }

    /// Also write the library's logs to a file; nil stops it.
    public static func setLogFile(_ url: URL?) {
        guard let url else { return rats_set_log_file(nil) }
        url.withUnsafeFileSystemRepresentation { rats_set_log_file($0) }
    }

    /// Hand every log record to `handler` instead of the console; nil goes back
    /// to the console.
    ///
    /// The handler gets the level, the category ("rats.<module>") and the message,
    /// one line of text. There is one for the process: a second call replaces the
    /// first, though records already on its queue still reach it.
    /// - Parameter queue: where the handler runs; a serial queue keeps the order.
    public static func setLogHandler(
        queue: DispatchQueue = DispatchQueue(label: "librats.log"),
        _ handler: (@Sendable (LogLevel, String, String) -> Void)?
    ) {
        LogOutput.shared.set(handler.map { body in
            Handler<(LogLevel, String, String)>(queue: queue) { body($0.0, $0.1, $0.2) }
        })
    }
}

/// Owns the log handler the library calls.
private final class LogOutput: @unchecked Sendable {
    static let shared = LogOutput()

    private let lock = NSLock()
    private var current: Handler<(LogLevel, String, String)>?

    func set(_ next: Handler<(LogLevel, String, String)>?) {
        lock.lock()
        defer { lock.unlock() }
        if let next {
            rats_set_log_callback({ user, level, category, message in
                guard let category, let message else { return }
                Handler<(LogLevel, String, String)>.from(user)?.deliver(
                    (LogLevel(level), String(cString: category), String(cString: message)))
            }, next.opaque)
        } else {
            rats_set_log_callback(nil, nil)
        }
        // The library is done with the previous handler once the call has returned.
        current = next
    }
}
