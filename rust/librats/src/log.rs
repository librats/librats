//! The process-wide log callback.

use std::cell::Cell;
use std::ffi::{c_char, c_void};
use std::sync::Mutex;

use librats_sys as sys;

use crate::ffi::{lock, shielded};
use crate::types::lossy;
use crate::{Error, LogLevel, Result};

/// What [`set_log_callback`] takes: called with the level, the category
/// (`"rats.<module>"`) and the message, one line of text.
pub type LogFn = dyn Fn(LogLevel, &str, &str) + Send + Sync;

/// The closure the library has now. It gets a pointer to the inner box, whose
/// address stays the same.
static CURRENT: Mutex<Option<Box<Box<LogFn>>>> = Mutex::new(None);

thread_local! {
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

/// Hand every log record to `callback` instead of the console; `None` goes back
/// to the console.
///
/// It runs on the thread that logged, one call at a time. Keep it short and call
/// nothing of librats from it. There is one for the process: a second call
/// replaces the first, which is idle and dropped when this returns. From inside
/// a log callback this is [`Error::Declined`].
///
/// ```no_run
/// librats::set_log_callback(Some(Box::new(|level, category, message| {
///     eprintln!("{level:?} {category}: {message}");
/// })))?;
/// # Ok::<(), librats::Error>(())
/// ```
pub fn set_log_callback(callback: Option<Box<LogFn>>) -> Result<()> {
    if INSIDE.with(Cell::get) {
        // Not through CURRENT: its holder may be waiting for this very callback.
        return Err(Error::Declined);
    }
    let next = callback.map(Box::new);
    let mut current = lock(&CURRENT);
    let error = match &next {
        Some(f) => {
            let user = &**f as *const Box<LogFn> as *mut c_void;
            unsafe { sys::rats_set_log_callback(Some(deliver), user) }
        }
        None => unsafe { sys::rats_set_log_callback(None, std::ptr::null_mut()) },
    };
    Error::check(error)?;
    let previous = std::mem::replace(&mut *current, next);
    drop(current);
    drop(previous); // its drop is the caller's code, so run outside the lock
    Ok(())
}

unsafe extern "C" fn deliver(
    user: *mut c_void,
    level: sys::rats_log_level_t,
    category: *const c_char,
    message: *const c_char,
) {
    let callback = &*(user as *const Box<LogFn>);
    INSIDE.with(|inside| inside.set(true));
    shielded(|| callback(LogLevel::from_c(level), &lossy(category), &lossy(message)));
    INSIDE.with(|inside| inside.set(false));
}
