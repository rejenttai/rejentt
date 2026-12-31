//! Windows-only credential-free preview. Never starts a workspace/model host.
use crate::{
    provider_menu::{MenuAction, ProviderMenu},
    windows_console::Console,
    Shell,
};
use opentui::prelude::*;
use rejentt::frontend::scripted_preview::Run;
use std::{cell::RefCell, collections::VecDeque, io, rc::Rc, time::Duration};

struct Preview {
    shell: Shell,
    menu: ProviderMenu,
    active: Option<(Run, Text)>,
    history: VecDeque<(Text, Text)>,
    timer: Option<TimerId>,
}

impl Preview {
    fn cancel(&mut self, app: &App) -> io::Result<()> {
        if let Some((mut run, _)) = self.active.take() {
            run.cancel()?;
            self.shell.footer.set_text("preview cancelled · Esc exits");
        }
        self.stop_timer(app);
        Ok(())
    }

    fn stop_timer(&mut self, app: &App) {
        if let Some(timer) = self.timer.take() {
            app.cancel_timer(timer);
        }
    }

    fn step(&mut self, app: &App) -> io::Result<()> {
        if let Some((run, reply)) = &mut self.active {
            run.step()?;
            reply.set_text(&*run.text());
            if !run.running()? {
                self.active = None;
                self.stop_timer(app);
                self.shell
                    .footer
                    .set_text("preview succeeded · Enter to run");
            }
        }
        Ok(())
    }
}

pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
    let console = Console::open()?;
    let policy = crate::appearance::ColorPolicy::detect();
    let (app, link) = console.app(policy.options())?;
    policy.apply(&app)?;
    let shell = Shell::mount(&app, &std::env::current_dir()?, None);
    shell.draft.bind("ctrl+o", EditorAction::Newline);
    shell.footer.set_text("Scripted preview · Esc to exit");
    let menu = ProviderMenu::mount(&app, &shell);
    let state = Rc::new(RefCell::new(Preview {
        shell: shell.clone(),
        menu,
        active: None,
        history: VecDeque::new(),
        timer: None,
    }));
    let resized = state.clone();
    app.on_resize(move |cx, cols, rows| {
        let state = resized.borrow();
        state.shell.resize(cols, rows);
        state.menu.resize_with_app(cx.app(), cols, rows);
        if state.active.is_none() && cols >= 80 {
            state
                .shell
                .footer
                .set_text("Scripted preview · PgUp/PgDn: scroll · Esc exits");
        }
    });
    let change = Rc::downgrade(&state);
    shell.draft.on_change(move |_, draft| {
        if let Some(owner) = change.upgrade() {
            if let Ok(state) = owner.try_borrow() {
                let lines = draft.lines().count() + usize::from(draft.ends_with('\n'));
                if lines > 1 && state.active.is_none() {
                    state
                        .shell
                        .footer
                        .set_text(format!("preview draft ({lines} lines)"));
                }
            }
        }
    });
    let keys = state.clone();
    app.on_key_capture(move |cx, key| {
        let app = cx.app();
        let mut preview = keys.borrow_mut();
        if preview.menu.is_open() {
            if key.matches("esc") || key.matches("ctrl+p") || key.matches("ctrl+c") {
                preview.menu.close(app);
            } else if key.matches("up") || key.matches("down") {
                preview.menu.move_selection(app, key.matches("down"));
            } else if key.matches("enter") {
                if matches!(preview.menu.activate(app), MenuAction::Close) {
                    preview.menu.close(app);
                }
            } else {
                return;
            }
        } else if key.matches("esc") {
            if let Err(error) = preview.cancel(app) {
                app.fail(error);
                return;
            }
            app.quit();
        } else if key.matches("ctrl+c") && preview.active.is_some() {
            if let Err(error) = preview.cancel(app) {
                app.fail(error);
            }
        } else if key.matches("ctrl+p") {
            preview.menu.open_preview_viewport(app);
        } else if key.matches("ctrl+home") {
            preview.shell.transcript.scroll_to(0.0, 0.0);
        } else if key.matches("ctrl+end") {
            preview.shell.transcript.scroll_to_bottom();
        } else if key.matches("pageup") || key.matches("pagedown") {
            let height = f64::from(preview.shell.transcript.rect().height.max(1.0));
            preview.shell.transcript.scroll_by(
                0.0,
                if key.matches("pagedown") {
                    height
                } else {
                    -height
                },
            );
        } else if key.matches("enter") && preview.shell.draft.is_focused() {
            let prompt = preview.shell.draft.text();
            if prompt.trim() == "/help" {
                preview.shell.draft.set_text("");
                preview.menu.open_preview_viewport(app);
            } else if !prompt.trim().is_empty() && preview.active.is_none() {
                let run = match Run::start() {
                    Ok(run) => run,
                    Err(error) => {
                        app.fail(error);
                        return;
                    }
                };
                let label = Text::new(app, prompt).wrap(WrapMode::Word).shrink(0.0);
                let reply = Text::new(app, "").wrap(WrapMode::Word).shrink(0.0);
                if preview.history.len() == 16 {
                    if let Some((label, reply)) = preview.history.pop_front() {
                        label.detach();
                        reply.detach();
                    }
                }
                preview.shell.transcript.child(&label).child(&reply);
                preview.history.push_back((label, reply.clone()));
                preview.active = Some((run, reply));
                preview.shell.draft.set_text("");
                preview
                    .shell
                    .footer
                    .set_text("preview running · Ctrl+C cancels");
                let ticking = keys.clone();
                preview.timer = Some(app.set_interval(Duration::from_millis(300), move |cx| {
                    if let Err(error) = ticking.borrow_mut().step(cx.app()) {
                        cx.app().fail(error);
                    }
                }));
            }
        } else {
            return;
        }
        cx.prevent_default();
        cx.stop_propagation();
    });
    console.run(app, link)
}
