use std::fmt;

use librats_sys as sys;

/// What a fallible librats call can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A malformed argument: a string with an interior NUL, invalid JSON text,
    /// a host that is neither an address nor resolvable, a path that is not
    /// UTF-8 on Windows.
    InvalidArgument,
    /// The call needs a started node.
    NotStarted,
    /// Only allowed before [`Node::start`](crate::Node::start): enabling a
    /// subsystem, or registering a node-level handler.
    AlreadyStarted,
    /// The subsystem was not enabled with its `enable_*` call.
    NotEnabled,
    /// The peer is not connected.
    NoSuchPeer,
    /// No such transfer, or a path to send that cannot be read.
    NotFound,
    /// Nothing to do or nothing to try with: the peer is already connected, an
    /// attempt is already running or cooling down, or no peer can help.
    Declined,
    /// `start()` could not open its sockets: the configured listen port and the
    /// four above it are all taken, or the bind address is not this host's.
    Bind,
    /// The library refused to create a node: the configuration asks for no
    /// transport or prefers one it turns off, or the identity in `data_dir`
    /// could not be loaded or saved.
    Create,
    /// [`Node::stop`](crate::Node::stop) was called from inside one of the
    /// node's own handlers. Stopping joins the thread the handler runs on; do
    /// it from another thread.
    InsideHandler,
    /// An unexpected failure inside the library.
    Internal,
}

/// `Result<T, librats::Error>`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub(crate) fn check(code: sys::rats_error_t) -> Result<()> {
        Err(match code {
            sys::RATS_OK => return Ok(()),
            sys::RATS_ERR_INVALID_ARG => Error::InvalidArgument,
            sys::RATS_ERR_NOT_STARTED => Error::NotStarted,
            sys::RATS_ERR_ALREADY_STARTED => Error::AlreadyStarted,
            sys::RATS_ERR_NOT_ENABLED => Error::NotEnabled,
            sys::RATS_ERR_NO_SUCH_PEER => Error::NoSuchPeer,
            sys::RATS_ERR_NOT_FOUND => Error::NotFound,
            sys::RATS_ERR_DECLINED => Error::Declined,
            sys::RATS_ERR_BIND => Error::Bind,
            _ => Error::Internal,
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidArgument => "invalid argument",
            Error::NotStarted => "the node is not started",
            Error::AlreadyStarted => "only allowed before the node starts",
            Error::NotEnabled => "the subsystem is not enabled",
            Error::NoSuchPeer => "the peer is not connected",
            Error::NotFound => "not found",
            Error::Declined => "declined: nothing to do or nothing to try with",
            Error::Bind => "could not open the listening sockets",
            Error::Create => "could not create the node from this configuration",
            Error::InsideHandler => "a node cannot be stopped from inside its own handler",
            Error::Internal => "internal error in librats",
        })
    }
}

impl std::error::Error for Error {}

/// What the last failing librats call on this thread failed at, and why — e.g.
/// `"listening on TCP 0.0.0.0:8080: address in use (posix 98)"`. An [`Error`]
/// says which kind of failure it was; this says what exactly, for people and
/// logs. Read it right after the call returns `Err`, on the same thread: the
/// next failure on the thread replaces it. Empty before any failure.
pub fn last_error_message() -> String {
    // SAFETY: never NULL; points at this thread's buffer, valid until the next
    // failing call on this thread — and it is copied out before returning.
    unsafe { std::ffi::CStr::from_ptr(sys::rats_last_error_message()) }
        .to_string_lossy()
        .into_owned()
}
