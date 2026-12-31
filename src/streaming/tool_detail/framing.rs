//! Scalar-safe JSON text projection shared by live pipes and settled fields.
//! Cap a frame's encoded body, leaving space for correlation in the native sink.
use super::printable;
pub(super) const TEXT_BUDGET: usize = rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES;

#[derive(Default)]
pub(super) struct TextFrame {
    text: String,
    encoded: usize,
    part: u32,
}
impl TextFrame {
    pub(super) fn push<E>(
        &mut self,
        ch: char,
        send: &mut impl FnMut(u32, bool, String) -> Result<(), E>,
    ) -> Result<(), E> {
        let ch = printable(ch);
        let encoded = match ch {
            '"' | '\\' | '\n' => 2,
            _ => ch.len_utf8(),
        };
        if self.encoded + encoded > TEXT_BUDGET {
            send(self.part, false, std::mem::take(&mut self.text))?;
            self.part += 1;
            self.encoded = 0;
        }
        self.encoded += encoded;
        self.text.push(ch);
        Ok(())
    }

    pub(super) fn finish<E>(
        self,
        send: &mut impl FnMut(u32, bool, String) -> Result<(), E>,
    ) -> Result<(), E> {
        if !self.text.is_empty() {
            send(self.part, true, self.text)?;
        }
        Ok(())
    }
}
