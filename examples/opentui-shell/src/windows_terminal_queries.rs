//! OpenTUI emits setup probes for a remote VT byte stream. The Windows
//! preview reads typed Win32 key records instead of raw VT input. Forwarding
//! a probe would inject its reply into that input as if the user had typed it.
//! Keep rendering and restoration controls; withhold the pinned probes.

// Captured from OpenTUI 0.9.18's remote setup with no client-side capabilities.
// The alternative upstream skip-query environment setting does not change
// the output of this native API. Treat the console as render-only.
const QUERIES: &[&[u8]] = &[
    b"\x1b]10;?\x07",
    b"\x1b]11;?\x07",
    b"\x1b[>0q",
    b"\x1b[6n",
    b"\x1bP+q4d73\x1b\\",
    b"\x1b[?1016$p",
    b"\x1b[?2027$p",
    b"\x1b[?2031$p",
    b"\x1b[?1004$p",
    b"\x1b[?2004$p",
    b"\x1b[?2026$p",
    b"\x1b[?u",
    b"\x1b]99;i=opentui-notifications:p=?;\x1b\\",
    b"\x1b]1337;Capabilities\x1b\\",
    b"\x1b]7501;?\x1b\\",
    b"\x1bP+q524742\x1b\\",
    b"\x1bP+q5463\x1b\\",
    b"\x1b_Gi=31337,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\",
    b"\x1b[c",
    b"\x1b[14t",
    // The text-width probes also write a test cell before requesting its
    // position. Do not paint either one outside the application's layout.
    b"\x1b]66;w=1; \x1b\\",
    b"\x1b]66;s=2; \x1b\\",
    // Do not subscribe to unsolicited terminal color-scheme replies.
    b"\x1b[?2031h",
    b"\x1b[?2031l",
];

#[derive(Default)]
pub(crate) struct RenderOnlyOutput {
    pending: Vec<u8>,
}

impl RenderOnlyOutput {
    pub(crate) fn push(&mut self, bytes: &[u8], allowed: &mut Vec<u8>) {
        self.pending.extend_from_slice(bytes);
        let mut remaining = self.pending.as_slice();
        while let Some(escape) = remaining.iter().position(|byte| *byte == 0x1b) {
            allowed.extend_from_slice(&remaining[..escape]);
            remaining = &remaining[escape..];
            if let Some(query) = QUERIES.iter().find(|query| remaining.starts_with(query)) {
                remaining = &remaining[query.len()..];
            } else if QUERIES.iter().any(|query| query.starts_with(remaining)) {
                // The remainder can be no larger than the longest probe.
                break;
            } else {
                allowed.push(remaining[0]);
                remaining = &remaining[1..];
            }
        }
        if !remaining.starts_with(b"\x1b") {
            allowed.extend_from_slice(remaining);
            self.pending.clear();
        } else {
            let consumed = self.pending.len() - remaining.len();
            self.pending.drain(..consumed);
        }
    }

    pub(crate) fn pending(&self) -> bool {
        !self.pending.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_each_setup_probe_across_every_write_boundary() {
        let mut stream = Vec::new();
        for query in QUERIES {
            stream.extend_from_slice(query);
        }
        for cut in 0..=stream.len() {
            let mut filter = RenderOnlyOutput::default();
            let mut allowed = Vec::new();
            filter.push(&stream[..cut], &mut allowed);
            filter.push(&stream[cut..], &mut allowed);
            assert!(allowed.is_empty(), "split at {cut}");
            assert!(!filter.pending());
        }
    }

    #[test]
    fn preserves_terminal_paint_cursor_modes_unicode_and_restore() {
        let allowed = "\x1b[?1049h\x1b[2H\x1b[38;2;255;113;51mก้🙂\x1b[?1049l";
        let input =
            "\x1b[c\x1b[?1049h\x1b[2H\x1b[?2026$p\x1b[38;2;255;113;51mก้🙂\x1b[6n\x1b[?1049l";
        let mut filter = RenderOnlyOutput::default();
        let mut output = Vec::new();
        for byte in input.as_bytes().chunks(1) {
            filter.push(byte, &mut output);
        }
        assert!(!filter.pending());
        assert_eq!(output, allowed.as_bytes());
    }
}
