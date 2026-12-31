//! Native presentation of one authorized assistant message.
//!
//! The caller owns identity, event order, tick scheduling, and transport.
//! A message ending is not a turn ending. Nothing here submits a task or
//! interprets raw provider deltas as assistant-visible output.

use opentui::prelude::*;
use opentui::widget::Markdown;

// Presentation budgets, not provider or transport limits. The bounded queue
// applies backpressure rather than discarding an accepted delta. Tune pacing
// against real terminal latency before claiming reference parity.
const MAX_PENDING_BYTES: usize = 32 * 1024;
const SMOOTH_BYTES: usize = 256;
const CATCH_UP_BYTES: usize = 2048;
const BURST_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PresentationError {
    Closed,
    LimitExceeded,
    QueueFull,
    UnsafeText,
}

pub(crate) struct AssistantMessage {
    document: Markdown,
    status: Text,
    pending: String,
    max_bytes: usize,
    closed: bool,
}

impl AssistantMessage {
    /// Mount only after an authoritative assistant item has started.
    /// The caller supplies the existing message/presentation byte budget.
    pub(crate) fn mount(app: &App, transcript: &ScrollBox, max_bytes: usize) -> Self {
        let document = Markdown::new(app)
            .streaming(true)
            .shrink(0.0)
            .margin_edge(Edge::Top, 1);
        crate::transcript_layout::align_message(app, &document);
        let status = Text::new(app, "Streaming · unconfirmed")
            .fg(app.theme().muted)
            .height(1)
            .shrink(0.0);
        crate::transcript_layout::align_message(app, &status);
        transcript.add(&document);
        transcript.add(&status);
        Self {
            document,
            status,
            pending: String::new(),
            max_bytes,
            closed: false,
        }
    }

    #[cfg(feature = "runtime-host")]
    pub(crate) fn mount_timed(
        app: &App,
        transcript: &ScrollBox,
        max_bytes: usize,
        time: Option<&Text>,
    ) -> Self {
        let Some(time) = time else {
            return Self::mount(app, transcript, max_bytes);
        };
        let document = Markdown::new(app).streaming(true);
        let status = Text::new(app, "Streaming · unconfirmed")
            .fg(app.theme().muted)
            .height(1)
            .shrink(0.0);
        crate::transcript_layout::align_message(app, &status);
        transcript
            .add(&crate::message_clock::row(app, &document, Some(time)).margin_edge(Edge::Top, 1));
        // Removing the provisional marker must not move the answer or clock.
        transcript.add(&status);
        Self {
            document,
            status,
            pending: String::new(),
            max_bytes,
            closed: false,
        }
    }

    /// Accept an ordered, assistant-visible delta atomically. A full queue
    /// leaves the input unaccepted: the caller must retain it and retry after
    /// draining, or split an oversized delta at a UTF-8 boundary before retry.
    /// Do not advance the event cursor on QueueFull.
    pub(crate) fn append(&mut self, text: &str) -> Result<(), PresentationError> {
        self.require_open()?;
        let remaining = self.document.with_markdown(|source| {
            self.max_bytes
                .saturating_sub(source.len())
                .saturating_sub(self.pending.len())
        });
        validate(text, remaining)?;
        if text.len() > MAX_PENDING_BYTES.saturating_sub(self.pending.len()) {
            return Err(PresentationError::QueueFull);
        }
        self.pending.push_str(text);
        Ok(())
    }

    #[cfg(feature = "runtime-host")]
    pub(crate) fn can_buffer(&self, bytes: usize) -> bool {
        bytes <= MAX_PENDING_BYTES.saturating_sub(self.pending.len())
    }

    /// Schedule a paint only while work is pending; idle messages do not
    /// require a recurring timer or redraw.
    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Coalesce pending text into at most one native Markdown update per
    /// tick. Drain larger chunks as queue pressure increases, never split a
    /// Unicode scalar, and leave remaining work for subsequent ticks so the
    /// caller can service input, resize and cancellation between drains.
    pub(crate) fn paint_tick(&mut self) -> Result<bool, PresentationError> {
        self.require_open()?;
        let budget = match self.pending.len() {
            0 => return Ok(false),
            1..=1024 => SMOOTH_BYTES,
            1025..=8192 => CATCH_UP_BYTES,
            _ => BURST_BYTES,
        };
        let mut end = budget.min(self.pending.len());
        while !self.pending.is_char_boundary(end) {
            end -= 1;
        }
        let batch: String = self.pending.drain(..end).collect();
        self.document.append(&batch);
        Ok(true)
    }

    /// Final canonical text replaces a divergent preview instead of being
    /// appended to it. An equal final message only closes the native stream.
    /// Invalid final input leaves the received prefix and open state intact.
    pub(crate) fn complete(&mut self, canonical: &str) -> Result<(), PresentationError> {
        self.require_open()?;
        validate(canonical, self.max_bytes)?;
        if !self.document.with_markdown(|source| source == canonical) {
            self.document.set_markdown(canonical);
        }
        // Canonical completion supersedes the unpainted preview as well.
        self.pending = String::new();
        self.status.visible(false);
        self.close();
        Ok(())
    }

    /// An authoritative cancel/error ends the presentation while preserving
    /// received text. This does not issue a cancellation request or claim success.
    pub(crate) fn interrupt(&mut self) -> Result<(), PresentationError> {
        self.require_open()?;
        // Preserve everything already accepted, not just the painted prefix.
        let pending = std::mem::take(&mut self.pending);
        if !pending.is_empty() {
            self.document.append(&pending);
        }
        self.status.set_text("Interrupted · unconfirmed reply");
        self.close();
        Ok(())
    }

    /// Native stable-block boundary. Do not irreversibly commit these rows
    /// to terminal scrollback until the selected terminal mode is qualified:
    /// resize, late link definitions and final reconciliation can affect them.
    pub(crate) fn committed_blocks(&self) -> u32 {
        self.document.committed_block_count()
    }

    fn require_open(&self) -> Result<(), PresentationError> {
        if self.closed {
            Err(PresentationError::Closed)
        } else {
            Ok(())
        }
    }

    fn close(&mut self) {
        self.document.streaming(false);
        self.closed = true;
    }
}

fn validate(text: &str, available_bytes: usize) -> Result<(), PresentationError> {
    if text.len() > available_bytes {
        return Err(PresentationError::LimitExceeded);
    }
    if text.chars().any(|ch| {
        (ch.is_control() && !matches!(ch, '\n' | '\t'))
            || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(PresentationError::UnsafeText);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shell;
    use opentui::testing::TestApp;
    use std::path::Path;

    #[test]
    fn wrapping_geometry_is_shared_by_preview_and_final_through_scrollbar_and_resize() {
        let app = TestApp::new(140, 44);
        let shell = Shell::mount(app.app(), Path::new("/workspace"), None);
        let mut message = AssistantMessage::mount(app.app(), &shell.transcript, 4096);
        let first =
            "Shared body span followed by enough ordinary words to wrap at a narrow terminal.";
        message.append(first).unwrap();
        message.paint_tick().unwrap();
        let wide = app.render();
        assert!(wide
            .text()
            .lines()
            .any(|line| line.starts_with("     Shared body span")));
        assert_eq!(message.document.rect().width, 136.0);

        app.resize(47, 16);
        shell.resize(47, 16);
        let compact = app.render();
        assert!(compact
            .text()
            .lines()
            .any(|line| line.starts_with("     Shared body span")));
        assert!(compact
            .text()
            .lines()
            .filter(|line| line.starts_with("     "))
            .all(|line| line.trim_end().chars().count() <= 42));
        assert_eq!(message.document.rect().width, 43.0);

        let final_text = format!("{first}{}", "\n\nLong enough to overflow.".repeat(20));
        message.complete(&final_text).unwrap();
        app.render();
        shell.transcript.scroll_to(0.0, 0.0);
        let complete = app.render();
        assert!(complete
            .text()
            .lines()
            .any(|line| line.starts_with("     Shared body span")));
        assert_eq!(message.document.rect().width, 43.0);
        assert_eq!(message.document.markdown(), final_text);
    }

    #[test]
    fn native_stream_reconciles_canonical_markdown_without_duplicate_text() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut message = AssistantMessage::mount(&app, &shell.transcript, 4096);
        message.append("# Analysis\n\n").unwrap();
        assert!(message.paint_tick().unwrap());
        let stable = message.committed_blocks();
        message.append("ภาษาไทย **bo").unwrap();
        message.append("ld**\n\n").unwrap();
        message.append("| Name | Value |\n").unwrap();
        message.append("| --- | --- |\n| A | 1 |\n").unwrap();
        assert!(message.paint_tick().unwrap());
        assert!(message.committed_blocks() >= stable);
        app.render();
        let canonical =
            "# Analysis\n\nภาษาไทย **bold**\n\n| Name | Value |\n| --- | --- |\n| A | 1 |\n\nDone.";
        message.complete(canonical).unwrap();
        app.render();
        assert_eq!(message.document.markdown(), canonical);
        assert_eq!(message.append("late"), Err(PresentationError::Closed));
        assert_eq!(message.complete(canonical), Err(PresentationError::Closed));
    }

    #[test]
    fn interruption_preserves_partial_content_and_composer_on_resize() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        app.paste("unsent draft");
        let mut message = AssistantMessage::mount(&app, &shell.transcript, 4096);
        message.append("Partial answer\n\n`").unwrap();
        assert!(message.paint_tick().unwrap());
        message.append("``rust\nfn main() {}").unwrap();
        app.resize(36, 12);
        shell.resize(36, 12);
        app.render();
        message.interrupt().unwrap();
        app.render();
        assert_eq!(
            message.document.markdown(),
            "Partial answer\n\n```rust\nfn main() {}"
        );
        assert!(message.status.is_visible());
        assert_eq!(message.status.text(), "Interrupted · unconfirmed reply");
        assert_eq!(shell.draft.text(), "unsent draft");
        assert!(shell.draft.is_focused());
        assert_eq!(message.append("late"), Err(PresentationError::Closed));
    }

    #[test]
    fn rejected_input_is_atomic_and_does_not_close_the_message() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut message = AssistantMessage::mount(&app, &shell.transcript, 8);
        message.append("safe").unwrap();
        assert!(message.paint_tick().unwrap());
        assert_eq!(
            message.append("12345"),
            Err(PresentationError::LimitExceeded)
        );
        assert_eq!(
            message.append("\x1b[0m"),
            Err(PresentationError::UnsafeText)
        );
        assert_eq!(
            message.complete("oversized"),
            Err(PresentationError::LimitExceeded)
        );
        assert_eq!(message.document.markdown(), "safe");
        message.append("!").unwrap();
        message.complete("final").unwrap();
        assert_eq!(message.document.markdown(), "final");
        assert!(!message.has_pending());
    }

    #[test]
    fn tick_coalesces_and_catches_up_without_splitting_unicode() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut message = AssistantMessage::mount(&app, &shell.transcript, 64 * 1024);
        assert!(!message.paint_tick().unwrap());
        message.append("slow").unwrap();
        message.append(" arrival").unwrap();
        assert_eq!(message.document.markdown(), "");
        assert!(message.paint_tick().unwrap());
        assert_eq!(message.document.markdown(), "slow arrival");
        assert!(!message.has_pending());

        let burst = "ภ".repeat(4000);
        message.append(&burst).unwrap();
        assert!(message.paint_tick().unwrap());
        let painted = message.document.markdown();
        let first_batch = &painted["slow arrival".len()..];
        assert!(first_batch.len() > SMOOTH_BYTES);
        assert!(first_batch.len() <= BURST_BYTES);
        assert!(burst.starts_with(first_batch));
        assert!(message.has_pending());
        while message.has_pending() {
            assert!(message.paint_tick().unwrap());
        }
        assert_eq!(message.document.markdown(), format!("slow arrival{burst}"));
        assert!(!message.paint_tick().unwrap());
    }

    #[test]
    fn full_queue_rejects_without_loss_and_interrupt_flushes_accepted_tail() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut message = AssistantMessage::mount(&app, &shell.transcript, 64 * 1024);
        let full = "x".repeat(MAX_PENDING_BYTES);
        message.append(&full).unwrap();
        assert_eq!(message.append("next"), Err(PresentationError::QueueFull));
        assert!(message.paint_tick().unwrap());
        message.append("next").unwrap();
        message.interrupt().unwrap();
        assert_eq!(message.document.markdown(), format!("{full}next"));
        assert!(!message.has_pending());
        assert_eq!(message.paint_tick(), Err(PresentationError::Closed));
    }

    #[test]
    fn canonical_completion_replaces_unpainted_preview() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut message = AssistantMessage::mount(&app, &shell.transcript, 4096);
        message.append("preview").unwrap();
        message.complete("confirmed answer").unwrap();
        assert_eq!(message.document.markdown(), "confirmed answer");
        assert!(!message.has_pending());
    }
}
