//! Read-only provider-neutral projection of one caller-owned CLI event pipe.

use super::capture::{duplicate_input, EventCapture, EventStatus};
use crate::streaming::JsonlEventReader;
use std::fs::File;
use std::io::{self, BufReader};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::os::unix::fs::FileTypeExt;
use std::task::Poll;
use std::time::{Duration, Instant};

const MAX_FRAME: NonZeroUsize = NonZeroUsize::new(16 * 1024).unwrap();
const NORMAL_DRAIN: usize = 8;
// Even the largest pass parses at most 64 * 16 KiB = 1 MiB of validated
// frames. Expensive individual records yield sooner via the time slice.
const BURST_DRAIN: usize = 64;
const DRAIN_SLICE: Duration = Duration::from_millis(3);
const POLL_INTERVAL: Duration = Duration::from_millis(40);

pub fn readiness_pipe(fd: i32) -> io::Result<File> {
    let (file, flags) = duplicate_input(fd)?;
    if !file.metadata()?.file_type().is_fifo()
        || flags & libc::O_ACCMODE != libc::O_WRONLY
        || flags & libc::O_NONBLOCK == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "viewer readiness requires a caller-owned nonblocking write end of a pipe",
        ));
    }
    Ok(file)
}

pub struct LiveEvents {
    reader: Option<JsonlEventReader<BufReader<File>>>,
    capture: EventCapture,
    batch: usize,
    busy: bool,
}

impl LiveEvents {
    pub fn from_fd(fd: i32) -> io::Result<Self> {
        let (file, flags) = duplicate_input(fd)?;
        if !file.metadata()?.file_type().is_fifo()
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & libc::O_NONBLOCK == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "live events require a caller-owned nonblocking read end of a pipe",
            ));
        }
        Ok(Self {
            reader: Some(JsonlEventReader::new(BufReader::new(file), MAX_FRAME)),
            capture: EventCapture::live(),
            batch: NORMAL_DRAIN,
            busy: false,
        })
    }

    pub fn update(&mut self) -> io::Result<bool> {
        let started = Instant::now();
        self.drain(|| started.elapsed() >= DRAIN_SLICE)
    }

    fn drain(&mut self, mut time_slice_exhausted: impl FnMut() -> bool) -> io::Result<bool> {
        let previous = self.visible_revision();
        let Some(reader) = self.reader.as_mut() else {
            return Ok(false);
        };
        let batch = self.batch;
        self.busy = false;
        for count in 1..=batch {
            match reader
                .poll_event()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
            {
                Poll::Pending => {
                    self.batch = NORMAL_DRAIN;
                    break;
                }
                Poll::Ready(None) => {
                    self.reader = None;
                    break;
                }
                Poll::Ready(Some(envelope)) => {
                    self.capture.apply(envelope)?;
                    if count == batch {
                        self.batch = (batch * 2).min(BURST_DRAIN);
                        self.busy = true;
                        break;
                    }
                    if time_slice_exhausted() {
                        // Yield without increasing the batch on a costly frame.
                        self.busy = true;
                        break;
                    }
                }
            }
        }
        Ok(previous != self.visible_revision())
    }

    fn visible_revision(&self) -> (EventStatus, (u64, usize)) {
        // A roll may replace text with the same length. Metadata that changes
        // no visible state still need not wake the renderer.
        (
            self.capture.live_status(self.reader.is_none()),
            self.text_revision(),
        )
    }

    /// Identifies visible body changes in this append-only rolling capture.
    /// A full window can change content without changing its byte length.
    pub fn text_revision(&self) -> (u64, usize) {
        (
            self.capture.evicted_bytes(),
            self.capture.display_text().map_or(0, str::len),
        )
    }

    pub fn next_poll(&self) -> Option<Instant> {
        self.next_poll_delay().map(|delay| Instant::now() + delay)
    }

    /// A saturated pass yields to input/paint, then gets another immediate
    /// turn. The first empty read returns to the original idle cadence; EOF
    /// disarms the timer. There is never a busy loop on a partial frame.
    pub fn next_poll_delay(&self) -> Option<Duration> {
        self.reader.as_ref().map(|_| {
            if self.busy {
                Duration::ZERO
            } else {
                POLL_INTERVAL
            }
        })
    }

    pub fn reply_finished(&self) -> bool {
        self.capture.live_reply_finished(self.reader.is_none())
    }

    pub fn normalized_tab_offsets(&self) -> &[usize] {
        self.capture.normalized_tab_offsets()
    }

    pub fn reply_ranges(&self) -> &[Range<usize>] {
        self.capture.reply_ranges()
    }

    pub fn presentation(&self) -> (&'static str, EventStatus, &str) {
        (
            if self.capture.evicted_bytes() == 0 {
                "Live events (read-only)"
            } else {
                "Live events (read-only) · Earlier content outside window"
            },
            self.capture.live_status(self.reader.is_none()),
            self.capture
                .display_text()
                .unwrap_or("No reply text received."),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streaming::{JsonlSink, StreamEmitter, StreamEvent};
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn native_pipe_keeps_a_ready_burst_bounded_without_losing_the_final_outcome() {
        use std::os::fd::AsRawFd;

        let (read, mut write) = io::pipe().unwrap();
        for fd in [read.as_raw_fd(), write.as_raw_fd()] {
            // SAFETY: both descriptors are owned pipe ends created for this
            // fixture. No other caller can have its flags changed here.
            let status = unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
            assert_eq!(status, 0);
        }
        let mut view = LiveEvents::from_fd(read.as_raw_fd()).unwrap();
        drop(read);

        let count = NORMAL_DRAIN * 3;
        let fragments: Vec<_> = (0..count).map(|i| format!("{i:02} ")).collect();
        let mut sink = StreamEmitter::new(JsonlSink::new(Vec::new()));
        for fragment in &fragments {
            sink.emit(StreamEvent::TextDelta {
                item_id: "burst".into(),
                text: fragment.clone(),
            })
            .unwrap();
        }
        let id = uuid::Uuid::new_v4().to_string();
        sink.emit(StreamEvent::TaskOutcome {
            task_id: id.clone(),
            turn_id: id,
            outcome: crate::streaming::TaskInvocationOutcome::Succeeded,
        })
        .unwrap();
        let burst = sink.into_inner().into_inner();
        // The fixture uses a small burst and a nonblocking writer: failure
        // to queue the whole burst cannot hang on a small pipe.
        assert!(burst.len() <= 4096);
        write
            .write_all(&burst)
            .expect("queue the complete bounded fixture burst");

        // Deterministic saturation, independent of CI machine speed. A
        // nonblocking empty read (after the outcome) resets the budget.
        for (end, next) in [(NORMAL_DRAIN, 16), (count, 32)] {
            assert!(view.drain(|| false).unwrap());
            let (_, status, text) = view.presentation();
            assert_eq!(text, fragments[..end].concat());
            assert_ne!(status.label(32), "Outcome: succeeded");
            assert!(!view.reply_finished());
            assert_eq!(view.batch, next);
            assert_eq!(view.next_poll_delay(), Some(Duration::ZERO));
        }
        assert!(view.drain(|| false).unwrap());
        assert_eq!(view.batch, NORMAL_DRAIN);
        assert_eq!(view.next_poll_delay(), Some(POLL_INTERVAL));
        assert_eq!(view.presentation().1.label(32), "Outcome: succeeded");
        assert!(view.reply_finished());
        assert!(!view.update().unwrap(), "empty open pipe must not repaint");
        // Model a writer briefly still held elsewhere. Closing the original
        // handle does not by itself make the pipe disconnected.
        let additional_writer = write.try_clone().unwrap();
        drop(write);
        assert!(
            !view.update().unwrap(),
            "a remaining writer must not repaint"
        );
        assert!(
            view.next_poll().is_some(),
            "a writer still holds the pipe open"
        );
        drop(additional_writer);

        // Another concurrently spawned PTY child can briefly inherit a
        // descriptor before exec closes it. Observe EOF without assuming
        // that the very first nonblocking read after drop can see it.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            assert!(
                !view.update().unwrap(),
                "EOF must not replace an observed outcome"
            );
            if view.next_poll().is_none() {
                break;
            }
            assert!(Instant::now() < deadline, "pipe did not reach EOF");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(view.presentation().1.label(32), "Outcome: succeeded");
        assert!(view.reply_finished());
    }

    #[test]
    fn costly_frames_yield_and_continuous_bursts_never_grow_the_budget_unbounded() {
        let mut encoded = StreamEmitter::new(JsonlSink::new(Vec::new()));
        for _ in 0..400 {
            encoded
                .emit(StreamEvent::TextDelta {
                    item_id: "x".into(),
                    text: "x".into(),
                })
                .unwrap();
        }
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&encoded.into_inner().into_inner()).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut view = LiveEvents {
            reader: Some(JsonlEventReader::new(BufReader::new(file), MAX_FRAME)),
            capture: EventCapture::live(),
            batch: NORMAL_DRAIN,
            busy: false,
        };
        assert!(view.drain(|| true).unwrap());
        assert_eq!(view.presentation().2, "x");
        assert_eq!(view.batch, NORMAL_DRAIN);
        assert_eq!(view.next_poll_delay(), Some(Duration::ZERO));
        for expected in [16, 32, 64, 64, 64] {
            let old = view.presentation().2.len();
            let budget = view.batch;
            assert!(view.drain(|| false).unwrap());
            assert_eq!(view.presentation().2.len() - old, budget);
            assert_eq!(view.batch, expected);
        }
        while view.next_poll_delay().is_some() {
            view.drain(|| false).unwrap();
        }
        assert_eq!(view.presentation().2.len(), 400);
        assert_eq!(view.next_poll_delay(), None);
    }

    #[test]
    fn invalidates_only_visible_changes_and_unknown_eof() {
        let id = uuid::Uuid::new_v4().to_string();
        let mut sink = StreamEmitter::new(JsonlSink::new(Vec::new()));
        for position in 0..8 {
            sink.emit(StreamEvent::ActivityPositionUpdated {
                task_id: id.clone(),
                lifecycle_position: position,
                activity_position: position,
            })
            .unwrap();
        }
        for text in std::iter::once("reply").chain(std::iter::repeat_n("", 15)) {
            sink.emit(StreamEvent::TextDelta {
                item_id: "reply".into(),
                text: text.into(),
            })
            .unwrap();
        }
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&sink.into_inner().into_inner()).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut view = LiveEvents {
            reader: Some(JsonlEventReader::new(BufReader::new(file), MAX_FRAME)),
            capture: EventCapture::live(),
            batch: NORMAL_DRAIN,
            busy: false,
        };

        assert!(!view.drain(|| false).unwrap());
        assert_eq!(view.presentation().1.label(80), "Waiting for task activity");
        assert!(view.drain(|| false).unwrap());
        assert_eq!(view.presentation().2, "reply");
        assert!(!view.reply_finished());
        assert!(view.drain(|| false).unwrap());
        assert!(view.reply_finished());
        assert_eq!(
            view.presentation().1.label(80),
            "Stream ended; outcome unknown"
        );
        assert!(!view.drain(|| false).unwrap());
        assert!(view.next_poll().is_none());
    }
}
