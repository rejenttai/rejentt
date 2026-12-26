//! Single local Win32 console transport for the render-only OpenTUI host.
//!
//! The same vendored input decoder as the old TUI handles AltGr and committed
//! UTF-16 input. OpenTUI's remote host never reads the local console itself.
use crate::windows_terminal_queries::RenderOnlyOutput;
use crossterm::event::{
    self, Event as ConsoleEvent, KeyCode as ConsoleKeyCode, KeyEvent as ConsoleKey,
    KeyEventKind as ConsoleKeyKind, KeyModifiers,
};
use opentui::app::{AppProxy, ProxyError};
use opentui::input::{Event, KeyCode, KeyEvent, KeyEventKind, Modifiers};
use opentui::prelude::{App, AppOptions};
use opentui::remote::{RemoteLink, RemoteOptions, RemoteTerminal};
use std::{
    ffi::c_void,
    io,
    ptr::null_mut,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};

const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const INPUT_COOKED: u32 = 0x1 | 0x2 | 0x4;
const INPUT_WINDOW: u32 = 0x8;
const INPUT_QUICK_EDIT: u32 = 0x40;
const INPUT_EXTENDED: u32 = 0x80;
const INPUT_VT: u32 = 0x200;
const OUTPUT_PROCESSED: u32 = 0x1;
const OUTPUT_VT: u32 = 0x4;
const WAIT: Duration = Duration::from_millis(12);

#[link(name = "kernel32")]
extern "system" {
    fn GetStdHandle(which: u32) -> *mut c_void;
    fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
    fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    fn WriteConsoleW(
        handle: *mut c_void,
        data: *const u16,
        len: u32,
        written: *mut u32,
        reserved: *mut c_void,
    ) -> i32;
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(crate) struct Console {
    input: *mut c_void,
    output: *mut c_void,
    input_mode: u32,
    output_mode: u32,
    restored: bool,
}

impl Console {
    pub(crate) fn open() -> io::Result<Self> {
        // SAFETY: only borrowed standard console handles are accessed. The
        // pointers passed for output initialization are live u32 variables.
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let output = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut input_mode = 0;
            let mut output_mode = 0;
            check(GetConsoleMode(input, &mut input_mode))?;
            check(GetConsoleMode(output, &mut output_mode))?;
            let guard = Self {
                input,
                output,
                input_mode,
                output_mode,
                restored: false,
            };
            check(SetConsoleMode(
                input,
                (input_mode & !(INPUT_COOKED | INPUT_QUICK_EDIT | INPUT_VT))
                    | INPUT_WINDOW
                    | INPUT_EXTENDED,
            ))?;
            check(SetConsoleMode(
                output,
                output_mode | OUTPUT_PROCESSED | OUTPUT_VT,
            ))?;
            Ok(guard)
        }
    }

    fn restore(&mut self) -> io::Result<()> {
        // SAFETY: restore the original mode of the same standard handles.
        let (input, output) = unsafe {
            (
                check(SetConsoleMode(self.input, self.input_mode)),
                check(SetConsoleMode(self.output, self.output_mode)),
            )
        };
        input.and(output)?;
        self.restored = true;
        Ok(())
    }

    pub(crate) fn app(
        &self,
        options: AppOptions,
    ) -> Result<(App, RemoteLink), Box<dyn std::error::Error>> {
        let (width, height) = crossterm::terminal::size()?;
        let (terminal, link) = RemoteTerminal::new(
            RemoteOptions {
                width,
                height,
                ..RemoteOptions::default()
            },
            || {},
        )?;
        Ok((App::remote(terminal, options)?, link))
    }

    pub(crate) fn run(
        mut self,
        app: App,
        link: RemoteLink,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let proxy = app.proxy();
        let dropped = Arc::new(AtomicBool::new(false));
        let worker_dropped = dropped.clone();
        let worker_link = link.clone();
        let (finished, outcome) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("rejentt-win32-console".into())
            .spawn(move || {
                let result = pump(&worker_link, &proxy, &worker_dropped);
                if result.is_err() {
                    worker_link.disconnect();
                    let _ = proxy.quit();
                }
                let _ = finished.send(result);
            })?;
        struct Stop(Arc<AtomicBool>);
        impl Drop for Stop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let stop = Stop(dropped);
        let app_result = app.run();
        drop(stop);
        // A terminated console must not block mode restoration indefinitely.
        // The worker is the renderer's only I/O thread and makes no mode changes.
        let io_result = outcome.recv_timeout(link.close_bound());
        let restore = self.restore();
        let io_result = io_result.map_err(io::Error::other)?;
        worker
            .join()
            .map_err(|_| io::Error::other("console transport panicked"))?;
        restore?;
        io_result?;
        app_result?;
        Ok(())
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        if !self.restored {
            let _ = self.restore();
        }
    }
}

fn write(text: &str) -> io::Result<()> {
    let wide: Vec<_> = text.encode_utf16().collect();
    let mut rest = wide.as_slice();
    // SAFETY: synchronous write with a live UTF-16 buffer and initialized
    // size/count. The standard console handle is borrowed, not owned.
    unsafe {
        let output = GetStdHandle(STD_OUTPUT_HANDLE);
        while !rest.is_empty() {
            let mut written = 0;
            check(WriteConsoleW(
                output,
                rest.as_ptr(),
                rest.len() as u32,
                &mut written,
                null_mut(),
            ))?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "console output closed",
                ));
            }
            rest = &rest[written as usize..];
        }
    }
    Ok(())
}

fn write_chunk(tail: &mut Vec<u8>, chunk: &[u8]) -> io::Result<()> {
    tail.extend_from_slice(chunk);
    match std::str::from_utf8(tail) {
        Ok(text) => {
            write(text)?;
            tail.clear();
        }
        Err(error) if error.error_len().is_none() => {
            let complete = error.valid_up_to();
            write(std::str::from_utf8(&tail[..complete]).map_err(io::Error::other)?)?;
            tail.drain(..complete);
        }
        Err(error) => return Err(io::Error::other(error)),
    }
    Ok(())
}

fn pump(link: &RemoteLink, proxy: &AppProxy, stop: &AtomicBool) -> io::Result<()> {
    let mut pending: Option<Event> = None;
    let mut tail = Vec::new();
    let mut wire = RenderOnlyOutput::default();
    let mut paint = Vec::with_capacity(4096);
    let mut input_closed = false;
    loop {
        let closing = link.is_finished() || stop.load(Ordering::Acquire);
        loop {
            let output = link.take_output(4096);
            if output.is_empty() {
                break;
            }
            paint.clear();
            wire.push(&output, &mut paint);
            if !paint.is_empty() {
                write_chunk(&mut tail, &paint)?;
            }
        }
        if closing {
            return if tail.is_empty() && !wire.pending() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete console output",
                ))
            };
        }
        if let Some(input) = pending.take() {
            let retry = input.clone();
            match proxy.post(move |cx| cx.app().dispatch(input)) {
                Ok(()) => {}
                Err(ProxyError::Closed) => input_closed = true,
                Err(ProxyError::Full) => {
                    pending = Some(retry);
                    thread::sleep(WAIT);
                    continue;
                }
            }
        }
        if input_closed {
            thread::sleep(WAIT);
            continue;
        }
        if event::poll(WAIT)? {
            pending = match event::read()? {
                ConsoleEvent::Key(key) => normalize(key).map(Event::Key),
                ConsoleEvent::Resize(width, height) => {
                    link.resize(width, height);
                    None
                }
                ConsoleEvent::Paste(text) => Some(Event::Paste(text)),
                ConsoleEvent::FocusGained => Some(Event::Focus(true)),
                ConsoleEvent::FocusLost => Some(Event::Focus(false)),
                _ => None,
            };
        }
    }
}

fn normalize(input: ConsoleKey) -> Option<KeyEvent> {
    let code = match input.code {
        ConsoleKeyCode::Char(ch) => KeyCode::Char(ch),
        ConsoleKeyCode::Enter => KeyCode::Enter,
        ConsoleKeyCode::Tab => KeyCode::Tab,
        ConsoleKeyCode::BackTab => KeyCode::BackTab,
        ConsoleKeyCode::Esc => KeyCode::Escape,
        ConsoleKeyCode::Backspace => KeyCode::Backspace,
        ConsoleKeyCode::Delete => KeyCode::Delete,
        ConsoleKeyCode::Insert => KeyCode::Insert,
        ConsoleKeyCode::Left => KeyCode::Left,
        ConsoleKeyCode::Right => KeyCode::Right,
        ConsoleKeyCode::Up => KeyCode::Up,
        ConsoleKeyCode::Down => KeyCode::Down,
        ConsoleKeyCode::Home => KeyCode::Home,
        ConsoleKeyCode::End => KeyCode::End,
        ConsoleKeyCode::PageUp => KeyCode::PageUp,
        ConsoleKeyCode::PageDown => KeyCode::PageDown,
        ConsoleKeyCode::F(key) => KeyCode::F(key),
        _ => return None,
    };
    let mut modifiers = Modifiers::NONE;
    for (from, to) in [
        (KeyModifiers::CONTROL, Modifiers::CTRL),
        (KeyModifiers::ALT, Modifiers::ALT),
        (KeyModifiers::SHIFT, Modifiers::SHIFT),
        (KeyModifiers::SUPER, Modifiers::SUPER),
    ] {
        if input.modifiers.contains(from) {
            modifiers |= to;
        }
    }
    let mut normalized = KeyEvent::new(code, modifiers);
    normalized.kind = match input.kind {
        ConsoleKeyKind::Press => KeyEventKind::Press,
        ConsoleKeyKind::Repeat => KeyEventKind::Repeat,
        ConsoleKeyKind::Release => KeyEventKind::Release,
    };
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_decoded_commits_and_shortcut_identity() {
        for ch in ['ก', '้', '🙂', '@'] {
            let commit = normalize(ConsoleKey::new(
                ConsoleKeyCode::Char(ch),
                KeyModifiers::NONE,
            ))
            .unwrap();
            assert_eq!(commit.code, KeyCode::Char(ch));
            assert_eq!(commit.kind, KeyEventKind::Press);
            assert_eq!(commit.modifiers, Modifiers::NONE);
            let release = normalize(ConsoleKey::new_with_kind(
                ConsoleKeyCode::Char(ch),
                KeyModifiers::NONE,
                ConsoleKeyKind::Release,
            ))
            .unwrap();
            assert_eq!(release.kind, KeyEventKind::Release);
        }
        let shortcut = normalize(ConsoleKey::new(
            ConsoleKeyCode::Char('c'),
            KeyModifiers::CONTROL | KeyModifiers::ALT,
        ))
        .unwrap();
        assert!(shortcut.matches("ctrl+alt+c"));
        assert!(!shortcut.matches("ctrl+c"));
    }
}
