//! The log settings belong to the process, so their test has one of its own.

use std::path::Path;
use std::sync::{Arc, Mutex};

use librats::{Error, LogLevel};

#[test]
fn callback_gets_records_until_it_is_taken_back() {
    let records = Arc::new(Mutex::new(Vec::new()));
    let seen = records.clone();
    librats::set_log_callback(Some(Box::new(move |level, category, message| {
        // Refused: it would wait for this very call.
        let refused = librats::set_log_callback(None) == Err(Error::Declined);
        seen.lock().unwrap().push((level, category.to_owned(), message.to_owned(), refused));
    })))
    .unwrap();
    librats::set_log_file(Some(Path::new("."))).unwrap(); // a directory: logged as a warning
    assert_eq!(records.lock().unwrap().len(), 1);

    librats::set_log_callback(None).unwrap();
    assert_eq!(Arc::strong_count(&records), 1, "the replaced closure is dropped");
    librats::set_log_file(Some(Path::new("."))).unwrap();

    let records = records.lock().unwrap();
    let [(level, category, message, refused)] = records.as_slice() else { panic!("{records:?}") };
    assert_eq!(*level, LogLevel::Warn);
    assert!(category.starts_with("rats."), "{category}");
    assert!(message.starts_with("Not logging to a file"), "{message}");
    assert!(refused);
}
