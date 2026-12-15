//! Streaming redaction of a credential echoed in an upstream response body.
//!
//! The body passes through chunk by chunk, and every echoed form of the credential is replaced with
//! [`REDACTED`], including one split across chunks: the last `longest form - 1` bytes seen are held
//! back until the next chunk shows whether they start a match. The result is byte-for-byte what
//! redacting the whole body at once would give.

use std::sync::Arc;

use bytes::Bytes;

use crate::credential::Secret;

pub const REDACTED: &[u8] = b"[REDACTED-BY-DOORMAN]";

pub struct Redactor {
    secret: Arc<Secret>,
    /// Bytes received but not yet sent.
    held: Vec<u8>,
    redactions: usize,
}

impl Redactor {
    pub fn new(secret: Arc<Secret>) -> Self {
        Self {
            secret,
            held: Vec::new(),
            redactions: 0,
        }
    }

    /// Takes the next chunk and returns what can safely be sent now.
    pub fn push(&mut self, chunk: &[u8]) -> Bytes {
        self.held.extend_from_slice(chunk);
        // A match starting before `safe` lies wholly inside `held`, so it is already decided.
        let safe = self
            .held
            .len()
            .saturating_sub(self.secret.longest_leak() - 1);
        self.release(safe)
    }

    /// Returns everything still held back, redacted. Call at the end of the body.
    pub fn finish(&mut self) -> Bytes {
        self.release(self.held.len())
    }

    /// How many echoes have been redacted so far.
    pub fn redactions(&self) -> usize {
        self.redactions
    }

    /// Releases the bytes before `safe` (or the end of a match that starts before it), redacting
    /// every match that starts there, and keeps the rest.
    fn release(&mut self, safe: usize) -> Bytes {
        let mut out = Vec::with_capacity(safe);
        let mut last = 0;
        for m in self.secret.leaks().find_iter(&self.held) {
            if m.start() >= safe {
                break;
            }
            out.extend_from_slice(&self.held[last..m.start()]);
            out.extend_from_slice(REDACTED);
            last = m.end();
            self.redactions += 1;
        }
        let keep_from = last.max(safe);
        out.extend_from_slice(&self.held[last..keep_from]);
        self.held.drain(..keep_from);
        Bytes::from(out)
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    fn secret(value: &str) -> Arc<Secret> {
        Arc::new(Secret::new(Zeroizing::new(value.into()), None, "test").unwrap())
    }

    fn redact_in_chunks(secret: &Arc<Secret>, body: &[u8], cuts: &[usize]) -> (Vec<u8>, usize) {
        let mut r = Redactor::new(secret.clone());
        let mut out = Vec::new();
        let mut start = 0;
        for &cut in cuts.iter().chain([&body.len()]) {
            out.extend_from_slice(&r.push(&body[start..cut]));
            start = cut;
        }
        out.extend_from_slice(&r.finish());
        (out, r.redactions())
    }

    #[test]
    fn redacts_whole_body() {
        let s = secret("tok/en 1");
        let body = b"a tok/en 1 b tok%2Fen%201 c \"tok\\/en 1\" d tok/en";
        let (out, n) = redact_in_chunks(&s, body, &[]);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "a [REDACTED-BY-DOORMAN] b [REDACTED-BY-DOORMAN] c \"[REDACTED-BY-DOORMAN]\" d tok/en"
        );
        assert_eq!(n, 3);
    }

    #[test]
    fn same_result_however_the_body_is_split() {
        let s = secret("se-cret value");
        let body = b"xx se-cret value se-cret%20value se-cretse-cret+value se-cret%20valu";
        let (whole, n) = redact_in_chunks(&s, body, &[]);
        assert_eq!(n, 3);
        // Every single cut, every pair of cuts, and one byte at a time.
        for a in 0..=body.len() {
            assert_eq!(redact_in_chunks(&s, body, &[a]).0, whole, "cut at {a}");
            for b in a..=body.len() {
                assert_eq!(redact_in_chunks(&s, body, &[a, b]).0, whole, "cuts {a},{b}");
            }
        }
        let bytes: Vec<usize> = (1..body.len()).collect();
        assert_eq!(redact_in_chunks(&s, body, &bytes).0, whole);
    }

    #[test]
    fn holds_back_only_a_possible_match() {
        let s = secret("abc");
        let mut r = Redactor::new(s);
        // The longest form of "abc" is "abc" itself, so at most 2 bytes are ever held back.
        assert_eq!(&r.push(b"hello ab")[..], b"hello ");
        assert_eq!(&r.push(b"c!")[..], b"[REDACTED-BY-DOORMAN]");
        assert_eq!(&r.finish()[..], b"!");
    }
}
