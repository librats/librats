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
}
