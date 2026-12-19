//! Read-only file pilot over the existing workspace-bound task host.

use crate::appearance::RejenttDark;
use opentui::prelude::*;
use rejentt::cli::{run_tui_local_read_cancellable, LocalReadCancellation, LocalReadWorkspace};
use rejentt::frontend::event_viewer::capture::EventCapture;
use rejentt::streaming::{JsonlEventReader, StreamEvent, TaskInvocationOutcome};
use std::cell::RefCell;
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::path::Path;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

const MAX_OUTPUT: usize = 16 * 1024;

#[derive(Default)]
struct BoundedEvents(Vec<u8>);

impl Write for BoundedEvents {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_OUTPUT.saturating_sub(self.0.len()) {
            return Err(io::Error::other("local read event budget exceeded"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn read(
    workspace: &LocalReadWorkspace,
    path: &str,
    cancellation: &LocalReadCancellation,
) -> Option<String> {
    let mut buffer = BoundedEvents::default();
    let code = run_tui_local_read_cancellable(workspace, path, &mut buffer, cancellation).ok()?;
    let mut reader = JsonlEventReader::new(buffer.0.as_slice(), NonZeroUsize::new(4096).unwrap());
    let mut capture = EventCapture::live();
    let mut outcome = None;
    while let Some(event) = reader.next_event().ok()? {
        if let StreamEvent::TaskOutcome {
            outcome: reported, ..
        } = &event.event
        {
            outcome = Some(*reported);
        }
        capture.apply(event).ok()?;
    }
    let label = match (code, outcome?) {
        (0, TaskInvocationOutcome::Succeeded) => "Read completed",
        (1, TaskInvocationOutcome::Failed) => "Read failed",
        (130, TaskInvocationOutcome::Cancelled) => "Read cancelled",
        _ => return None,
    };
    let rendered = capture.display_text().unwrap_or("");
    Some(format!("{label}\n{rendered}"))
}

type PendingRead = (LocalReadCancellation, mpsc::Receiver<Option<String>>);

pub(crate) fn run(workspace: &Path) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let workspace = LocalReadWorkspace::capture(workspace)?;
    let app = App::new(AppOptions::default().with_theme(RejenttDark::theme()))?;
    let pending: Rc<RefCell<Option<PendingRead>>> = Rc::new(RefCell::new(None));
    let heading = Text::new(&app, "Local read (read-only)")
        .height(1)
        .shrink(0.0);
    let input = Textarea::new(&app)
        .height(1)
        .shrink(0.0)
        .max_length(4096)
        .placeholder("Workspace-relative file path");
    let output = Text::new(&app, "Enter a workspace-relative file path.").wrap(WrapMode::Word);
    let scroll = ScrollBox::new(&app)
        .axes(false, true)
        .min_height(0)
        .grow(1.0);
    scroll.child(&output);
    let footer = Text::new(&app, "Enter read · Ctrl+C cancel · Esc exit").height(1);
    app.root()
        .column()
        .child(&heading)
        .child(&scroll)
        .child(&input)
        .child(&footer);
    input.focus();

    let keys = pending.clone();
    let key_output = output.clone();
    app.on_key_capture(move |cx, key| {
        if key.matches("esc") || key.matches("ctrl+c") {
            cx.prevent_default();
            cx.stop_propagation();
            if let Some((cancel, _)) = keys.borrow().as_ref() {
                cancel.request();
                if key.matches("ctrl+c") {
                    return;
                }
            }
            cx.app().quit();
        } else if key.matches("enter") {
            cx.prevent_default();
            cx.stop_propagation();
            if keys.borrow().is_some() {
                return;
            }
            let path = input.text();
            if path.trim().is_empty() {
                return;
            }
            if LocalReadWorkspace::validate_path(&path).is_err() {
                key_output.set_text("Enter one valid workspace-relative file path.");
                return;
            }
            let (tx, rx) = mpsc::sync_channel(1);
            let cancellation = LocalReadCancellation::default();
            let worker = cancellation.clone();
            let workspace = workspace.clone();
            match std::thread::Builder::new()
                .name("rejentt-local-read".into())
                .spawn(move || {
                    let _ = tx.send(read(&workspace, &path, &worker));
                }) {
                Ok(_) => {
                    *keys.borrow_mut() = Some((cancellation, rx));
                    input.set_text("");
                    key_output.set_text("Reading...");
                }
                Err(_) => {
                    key_output.set_text("Could not start local read.");
                }
            }
        }
    });
    let updates = pending.clone();
    app.set_interval(Duration::from_millis(40), move |_| {
        let result = {
            let task = updates.borrow();
            task.as_ref().map(|(_, rx)| rx.try_recv())
        };
        match result {
            Some(Ok(result)) => {
                *updates.borrow_mut() = None;
                output.set_text(result.unwrap_or_else(|| "Read outcome unknown.".to_owned()));
            }
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                *updates.borrow_mut() = None;
                output.set_text("Read outcome unknown.");
            }
            _ => {}
        }
    });
    let result = app.run();
    if let Some((cancel, _)) = pending.borrow_mut().take() {
        cancel.request();
    }
    result?;
    Ok(())
}
