//! Small pieces shared by every call into the C ABI.

use std::cell::Cell;
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use librats_sys as sys;

use crate::{Error, Result};

/// `f` with a NUL-terminated copy of `s`: on the stack when it is short, which
/// channel names, topics and hosts are. A string with an interior NUL cannot
/// cross the C ABI.
pub(crate) fn with_cstr<R>(s: &str, f: impl FnOnce(*const c_char) -> R) -> Result<R> {
    const STACK: usize = 256;
    let bytes = s.as_bytes();
    if bytes.contains(&0) {
        return Err(Error::InvalidArgument);
    }
    if bytes.len() < STACK {
        let mut buf = [0u8; STACK];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(f(buf.as_ptr().cast()))
    } else {
        let owned = CString::new(bytes).map_err(|_| Error::InvalidArgument)?;
        Ok(f(owned.as_ptr()))
    }
}

/// A path as the C ABI takes it. The core opens files with narrow strings, so
/// on Windows the path must be UTF-8 (and only ASCII is certain to work, see
/// the README); elsewhere the bytes pass through unchanged.
pub(crate) fn path_cstring(path: &Path) -> Result<CString> {
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let bytes = path.to_str().ok_or(Error::InvalidArgument)?.as_bytes().to_vec();
    CString::new(bytes).map_err(|_| Error::InvalidArgument)
}

/// A duration as whole milliseconds for a C field where 0 means "the default"
/// or "reliable": anything above zero rounds up, so it never becomes that 0.
pub(crate) fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX)
}

/// Copy a library-owned string array (rats_peer_ids, rats_observed_addresses)
/// and release it.
pub(crate) fn take_strings<T>(
    fetch: impl FnOnce(*mut usize) -> *mut *mut c_char,
    mut parse: impl FnMut(&CStr) -> Option<T>,
) -> Vec<T> {
    let mut count = 0usize;
    let array = fetch(&mut count);
    if array.is_null() {
        return Vec::new();
    }
    let out = (0..count)
        .filter_map(|i| {
            let s = unsafe { *array.add(i) };
            (!s.is_null()).then(|| parse(unsafe { CStr::from_ptr(s) })).flatten()
        })
        .collect();
    unsafe { sys::rats_strings_free(array, count) };
    out
}

/// A lock that a panicking user handler cannot poison: no lock here is held
/// while user code runs, so the data behind one is never left half-written.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ─── Running user code inside a callback ────────────────────────────────────

thread_local! {
    /// The innermost handler running on this thread, as a linked list through
    /// the stack frames of `in_handler`; nested handlers stack.
    static INNERMOST: Cell<*const Frame> = const { Cell::new(std::ptr::null()) };
}

struct Frame {
    node: usize,
    outer: *const Frame,
}

/// Run a handler of `node`, marking the thread as inside it.
///
/// The C ABI refuses rats_stop() and rats_destroy() from inside a node's own
/// callback, because stopping joins the thread the callback runs on. A Rust
/// caller does not always choose where that happens: dropping the last `Arc` of
/// a node inside its handler runs `Drop` right there. So the node asks
/// [`inside_handler`] and moves the teardown to another thread.
pub(crate) fn in_handler(node: usize, f: impl FnOnce()) {
    struct Restore(*const Frame);
    impl Drop for Restore {
        fn drop(&mut self) {
            INNERMOST.with(|top| top.set(self.0));
        }
    }
    let outer = INNERMOST.with(|top| top.get());
    let frame = Frame { node, outer };
    INNERMOST.with(|top| top.set(&frame));
    let _restore = Restore(outer);
    f();
}

/// Whether this thread is running one of `node`'s handlers.
pub(crate) fn inside_handler(node: usize) -> bool {
    let mut frame = INNERMOST.with(|top| top.get());
    while !frame.is_null() {
        // SAFETY: every frame in the list lives on this thread's stack, in an
        // `in_handler` call that has not returned yet.
        let f = unsafe { &*frame };
        if f.node == node {
            return true;
        }
        frame = f.outer;
    }
    false
}

/// Run one user handler, stopping a panic at the C boundary. Unwinding into C++
/// would abort the process; a handler that panics instead loses only its own
/// event. The panic hook has already reported it by the time this returns.
pub(crate) fn shielded(f: impl FnOnce()) {
    let _ = catch_unwind(AssertUnwindSafe(f));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn millis_never_rounds_to_zero() {
        assert_eq!(millis(Duration::ZERO), 0);
        assert_eq!(millis(Duration::from_nanos(1)), 1);
        assert_eq!(millis(Duration::from_micros(1500)), 2);
        assert_eq!(millis(Duration::from_millis(1200)), 1200);
        assert_eq!(millis(Duration::MAX), u32::MAX);
    }

    #[test]
    fn cstr_rejects_interior_nul_and_handles_long_strings() {
        assert_eq!(with_cstr("a\0b", |_| ()), Err(Error::InvalidArgument));
        let long = "x".repeat(1000);
        let len = with_cstr(&long, |p| unsafe { CStr::from_ptr(p) }.to_bytes().len()).unwrap();
        assert_eq!(len, 1000);
        let short = with_cstr("chat", |p| unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned());
        assert_eq!(short.unwrap(), "chat");
    }

    #[test]
    fn handler_frames_nest_and_unwind() {
        assert!(!inside_handler(1));
        in_handler(1, || {
            in_handler(2, || {
                assert!(inside_handler(1));
                assert!(inside_handler(2));
            });
            assert!(inside_handler(1));
            assert!(!inside_handler(2));
            shielded(|| in_handler(3, || panic!("handler panic (expected by this test)")));
            assert!(!inside_handler(3));
        });
        assert!(!inside_handler(1));
    }
}
