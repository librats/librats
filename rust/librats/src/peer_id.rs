use std::ffi::{c_char, CStr};
use std::fmt;
use std::str::FromStr;

/// A peer's identity: its 32-byte public key, which the Noise handshake proves.
///
/// `Copy`, hashable and ordered, so it works as a map key without allocating.
/// It is shown and parsed as 64 lowercase hex characters, the form every other
/// librats binding uses.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId([u8; 32]);

/// Returned by [`PeerId::from_str`] for anything but 64 hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsePeerIdError;

impl fmt::Display for ParsePeerIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a peer id is 64 hex characters")
    }
}

impl std::error::Error for ParsePeerIdError {}

impl PeerId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        PeerId(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn from_hex(hex: &[u8]) -> Option<Self> {
        if hex.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (nibble(hex[2 * i])? << 4) | nibble(hex[2 * i + 1])?;
        }
        Some(PeerId(bytes))
    }

    /// The id as the C ABI takes it: lowercase hex, NUL-terminated, on the stack.
    pub(crate) fn to_c(self) -> CHex {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 65];
        for (i, byte) in self.0.iter().enumerate() {
            out[2 * i] = DIGITS[usize::from(byte >> 4)];
            out[2 * i + 1] = DIGITS[usize::from(byte & 0xf)];
        }
        CHex(out)
    }

    /// Parse an id the library handed over.
    ///
    /// # Safety
    /// `ptr` is NULL or a valid NUL-terminated string.
    pub(crate) unsafe fn from_c(ptr: *const c_char) -> Option<Self> {
        if ptr.is_null() {
            return None;
        }
        Self::from_hex(CStr::from_ptr(ptr).to_bytes())
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// A peer id formatted for the C ABI.
pub(crate) struct CHex([u8; 65]);

impl CHex {
    pub(crate) fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr().cast()
    }

    fn as_str(&self) -> &str {
        // Only ASCII hex digits are ever written.
        std::str::from_utf8(&self.0[..64]).unwrap()
    }
}

impl FromStr for PeerId {
    type Err = ParsePeerIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s.as_bytes()).ok_or(ParsePeerIdError)
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.to_c().as_str())
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({})", self.to_c().as_str())
    }
}

impl From<[u8; 32]> for PeerId {
    fn from(bytes: [u8; 32]) -> Self {
        PeerId(bytes)
    }
}

impl From<PeerId> for [u8; 32] {
    fn from(id: PeerId) -> Self {
        id.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37);
        }
        let id = PeerId::from(bytes);
        let hex = id.to_string();
        assert_eq!(hex.len(), 64);
        assert_eq!(hex, hex.to_lowercase());
        assert_eq!(hex.parse::<PeerId>(), Ok(id));
        assert_eq!(hex.to_uppercase().parse::<PeerId>(), Ok(id));
        assert_eq!(unsafe { PeerId::from_c(id.to_c().as_ptr()) }, Some(id));
    }

    #[test]
    fn rejects_malformed() {
        assert!("".parse::<PeerId>().is_err());
        assert!("ab".repeat(31).parse::<PeerId>().is_err());
        assert!("ab".repeat(33).parse::<PeerId>().is_err());
        assert!(format!("{}zz", "ab".repeat(31)).parse::<PeerId>().is_err());
        assert_eq!(unsafe { PeerId::from_c(std::ptr::null()) }, None);
    }
}
