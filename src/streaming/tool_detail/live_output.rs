//! Bounded incremental text preview owned by one authorized tool invocation.
//! Incomplete UTF-8 bytes never cross pipe or tool boundaries. The actual
//! process result is independent and replaces, rather than appends to, this view.
use super::printable;
use rejentt_sandbox::ProcessOutputStream;

// Keep enough room for a complete correlated JSON envelope in the bounded
// native frame sink. Count JSON string escaping in addition to the source
// bytes rather than allowing 8 KiB of quotes to expand to 16 KiB.
const MAX_PREVIEW_BYTES: usize = 8192;

#[derive(Default)]
pub(crate) struct ToolOutputPreview {
    // Unicode scalars use at most four UTF-8 bytes. Only incomplete tails are saved.
    stdout_tail: Vec<u8>,
    stderr_tail: Vec<u8>,
    bytes_read: usize,
    encoded_bytes_emitted: usize,
    closed: bool,
}

impl ToolOutputPreview {
    /// Returns only new text. A true flag is the single truncation notification;
    /// downstream must not treat this as process failure or cancel its observer.
    pub(crate) fn push(
        &mut self,
        stream: ProcessOutputStream,
        bytes: &[u8],
    ) -> Option<(String, bool)> {
        if self.closed || bytes.is_empty() {
            return None;
        }
        let take = bytes.len().min(MAX_PREVIEW_BYTES - self.bytes_read);
        self.bytes_read += take;
        let mut clipped = take < bytes.len();
        let mut input = std::mem::take(self.tail(stream));
        input.extend_from_slice(&bytes[..take]);
        let mut rest = input.as_slice();
        let mut text = String::new();
        while !rest.is_empty() {
            let (prefix, error) = match std::str::from_utf8(rest) {
                Ok(valid) => (valid, None),
                Err(error) => (
                    std::str::from_utf8(&rest[..error.valid_up_to()])
                        .expect("validated UTF-8 prefix"),
                    Some(error),
                ),
            };
            for ch in prefix.chars() {
                if !self.emit(printable(ch), &mut text) {
                    clipped = true;
                    break;
                }
            }
            if self.closed {
                break;
            }
            let Some(error) = error else {
                break;
            };
            rest = &rest[error.valid_up_to()..];
            match error.error_len() {
                Some(n) => {
                    if !self.emit('�', &mut text) {
                        clipped = true;
                        break;
                    }
                    rest = &rest[n..];
                }
                None => {
                    if !clipped {
                        self.tail(stream).extend_from_slice(rest);
                    }
                    break;
                }
            }
        }
        if clipped {
            self.close();
        }
        (!text.is_empty() || clipped).then_some((text, clipped))
    }

    fn tail(&mut self, stream: ProcessOutputStream) -> &mut Vec<u8> {
        match stream {
            ProcessOutputStream::Stdout => &mut self.stdout_tail,
            ProcessOutputStream::Stderr => &mut self.stderr_tail,
        }
    }

    fn close(&mut self) {
        self.closed = true;
        self.stdout_tail.clear();
        self.stderr_tail.clear();
    }

    fn emit(&mut self, ch: char, text: &mut String) -> bool {
        // printable() ensures the only permitted control character is LF.
        // serde_json escapes LF, quote, and backslash using two bytes; all
        // other characters use their ordinary UTF-8 width.
        let encoded_bytes = match ch {
            '"' | '\\' | '\n' => 2,
            _ => ch.len_utf8(),
        };
        if encoded_bytes > MAX_PREVIEW_BYTES - self.encoded_bytes_emitted {
            self.close();
            return false;
        }
        text.push(ch);
        self.encoded_bytes_emitted += encoded_bytes;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProcessOutputStream::{Stderr, Stdout};

    #[test]
    fn interleaved_utf8_is_assembled_only_within_its_own_stream() {
        let mut p = ToolOutputPreview::default();
        let cat = "😺".as_bytes();
        assert_eq!(p.push(Stdout, &cat[..1]), None);
        assert_eq!(p.push(Stderr, &[0xe0, 0xb8]), None);
        assert_eq!(p.push(Stdout, &cat[1..3]), None);
        assert_eq!(p.push(Stderr, &[0x81]), Some(("ก".into(), false)));
        assert_eq!(p.push(Stdout, &cat[3..]), Some(("😺".into(), false)));
        assert_eq!(
            p.push(Stdout, b"\x1b\t\r\xff\n"),
            Some(("� ��\n".into(), false))
        );
        assert_eq!(p.push(Stderr, &[0xe2]), None);
        // Pending stderr suffix does not affect stdout; settlement drops any
        // incomplete tail rather than fabricating additional output.
        assert_eq!(p.push(Stdout, b"done"), Some(("done".into(), false)));
    }

    #[test]
    fn budget_is_combined_for_input_and_sanitized_output_and_clips_once() {
        let mut p = ToolOutputPreview::default();
        let ascii = vec![b'x'; MAX_PREVIEW_BYTES - 2];
        assert_eq!(p.push(Stdout, &ascii).unwrap().0.len(), ascii.len());
        assert_eq!(p.push(Stderr, b"abc"), Some(("ab".into(), true)));
        assert_eq!(p.push(Stdout, b"rest"), None);
        let mut p = ToolOutputPreview::default();
        assert_eq!(p.push(Stdout, &ascii).unwrap().0.len(), ascii.len());
        // ESC expands to three bytes; a replacement must not split its scalar.
        assert_eq!(p.push(Stderr, b"\x1b"), Some((String::new(), true)));
        assert_eq!(p.push(Stderr, b"rest"), None);
    }

    #[test]
    fn json_escape_cost_shares_one_budget_across_chunks() {
        let mut p = ToolOutputPreview::default();
        let escaped = "\n\\\"".repeat(1000);
        let first = p.push(Stdout, escaped.as_bytes()).unwrap();
        assert!(!first.1);
        let second = p.push(Stderr, &vec![b'"'; 2000]).unwrap();
        assert!(second.1);
        assert_eq!(
            serde_json::to_string(&first.0).unwrap().len()
                + serde_json::to_string(&second.0).unwrap().len()
                - 4,
            MAX_PREVIEW_BYTES
        );
        assert_eq!(p.push(Stdout, b"x"), None);
    }
}
