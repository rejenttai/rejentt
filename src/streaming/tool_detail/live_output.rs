//! Transient, terminal-safe process output for the authorized local observer.
//! Bound each JSON frame, not the lifetime of the invocation. Only an incomplete
//! scalar per pipe is retained between callbacks; no output is archived here.
use super::printable;
use rejentt_sandbox::ProcessOutputStream;

// A native process chunk can expand when sanitized or JSON escaped. Leave
// room for the correlated envelope under the frontend's 16 KiB transport.
const FRAME_TEXT_BUDGET: usize = rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES;

#[derive(Default)]
pub(crate) struct ToolOutputPreview {
    stdout_tail: Vec<u8>,
    stderr_tail: Vec<u8>,
}

impl ToolOutputPreview {
    /// A part number is local to one native output sequence. Empty/incomplete
    /// UTF-8 does not create synthetic output. Sink failure stops immediately.
    pub(crate) fn frames<E>(
        &mut self,
        stream: ProcessOutputStream,
        bytes: &[u8],
        mut send: impl FnMut(u32, String) -> Result<(), E>,
    ) -> Result<(), E> {
        let tail = match stream {
            ProcessOutputStream::Stdout => &mut self.stdout_tail,
            ProcessOutputStream::Stderr => &mut self.stderr_tail,
        };
        if bytes.is_empty() {
            return Ok(());
        }
        let mut part = 0;
        let mut text = String::new();
        let mut cost = 0;
        let mut emit = |ch: char| -> Result<(), E> {
            let ch = printable(ch);
            let encoded = match ch {
                '"' | '\\' | '\n' => 2,
                _ => ch.len_utf8(),
            };
            if cost + encoded > FRAME_TEXT_BUDGET {
                send(part, std::mem::take(&mut text))?;
                part += 1;
                cost = 0;
            }
            text.push(ch);
            cost += encoded;
            Ok(())
        };
        // Native observers already enforce one bounded raw chunk per callback.
        // Borrow it directly except when a prior split scalar needs joining.
        let mut joined = Vec::new();
        let mut rest = if tail.is_empty() {
            bytes
        } else {
            joined.reserve(tail.len() + bytes.len());
            joined.append(tail);
            joined.extend_from_slice(bytes);
            &joined
        };
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    for ch in valid.chars() {
                        emit(ch)?;
                    }
                    break;
                }
                Err(error) => {
                    let (valid, suffix) = rest.split_at(error.valid_up_to());
                    for ch in std::str::from_utf8(valid)
                        .expect("validated UTF-8 prefix")
                        .chars()
                    {
                        emit(ch)?;
                    }
                    if let Some(n) = error.error_len() {
                        emit('�')?;
                        rest = &suffix[n..];
                    } else {
                        tail.extend_from_slice(suffix);
                        break;
                    }
                }
            }
        }
        if !text.is_empty() {
            send(part, text)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProcessOutputStream::{Stderr, Stdout};

    fn frames(p: &mut ToolOutputPreview, stream: ProcessOutputStream, bytes: &[u8]) -> Vec<String> {
        let mut frames = Vec::new();
        p.frames(stream, bytes, |part, text| {
            assert_eq!(part as usize, frames.len());
            assert!(serde_json::to_vec(&text).unwrap().len() <= FRAME_TEXT_BUDGET + 2);
            frames.push(text);
            Ok::<(), ()>(())
        })
        .unwrap();
        frames
    }

    #[test]
    fn interleaved_utf8_is_assembled_only_within_its_own_stream() {
        let mut p = ToolOutputPreview::default();
        let cat = "😺".as_bytes();
        assert!(frames(&mut p, Stdout, &cat[..1]).is_empty());
        assert!(frames(&mut p, Stderr, &[0xe0, 0xb8]).is_empty());
        assert!(frames(&mut p, Stdout, &cat[1..3]).is_empty());
        assert_eq!(frames(&mut p, Stderr, &[0x81]), ["ก"]);
        assert_eq!(frames(&mut p, Stdout, &cat[3..]), ["😺"]);
        assert_eq!(frames(&mut p, Stdout, b"\x1b\t\r\xff\n"), ["� ��\n"]);
        assert!(frames(&mut p, Stderr, &[0xe2]).is_empty());
        assert_eq!(frames(&mut p, Stdout, b"done"), ["done"]);
    }

    #[test]
    fn multiple_native_chunks_preserve_text_after_escaped_and_expanded_frames() {
        let mut p = ToolOutputPreview::default();
        let input = vec![b'"'; FRAME_TEXT_BUDGET];
        assert_eq!(frames(&mut p, Stdout, &input).concat().as_bytes(), input);
        let input = vec![0xff; FRAME_TEXT_BUDGET];
        assert_eq!(
            frames(&mut p, Stderr, &input).concat(),
            "�".repeat(input.len())
        );
        assert_eq!(
            frames(&mut p, Stdout, b"authorized-tail"),
            ["authorized-tail"]
        );
    }

    #[test]
    fn broken_delivery_does_not_emit_more_frames_or_cancel_process() {
        let mut p = ToolOutputPreview::default();
        let mut calls = 0;
        let result = p.frames(Stdout, &vec![b'"'; FRAME_TEXT_BUDGET], |_, _| {
            calls += 1;
            Err::<(), _>("delivery failed")
        });
        assert_eq!(result, Err("delivery failed"));
        assert_eq!(calls, 1);
    }
}
