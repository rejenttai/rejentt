//! Standalone compatibility modes; neither opens a model session.
use super::Shell;
use crate::provider_menu::{MenuAction, ProviderMenu};
use crate::ui::DialogResult;
use opentui::prelude::*;
use rejentt::frontend::scripted_preview::Run;
use std::{cell::RefCell, error::Error, rc::Rc, time::Duration};

type Result = std::result::Result<(), Box<dyn Error>>;

fn handle_model_picker_result(
    app: &App,
    picker: &RefCell<ProviderMenu>,
    selected: &RefCell<Option<rejentt::frontend::session_model::SessionModelRoute>>,
    interaction: DialogResult,
) {
    match interaction {
        DialogResult::ActivateSelection
        | DialogResult::Submitted(_)
        | DialogResult::Acknowledged => {
            let mut picker = picker.borrow_mut();
            match picker.activate(app) {
                MenuAction::Select(route) => {
                    *selected.borrow_mut() = Some(route);
                    app.quit();
                }
                MenuAction::Close if !picker.back(app) => app.quit(),
                _ => {}
            }
        }
        DialogResult::Cancelled => {
            if !picker.borrow_mut().back(app) {
                app.quit();
            }
        }
        DialogResult::Dismissed => app.quit(),
    }
}

pub(super) fn preview() -> Result {
    let app = crate::appearance::ColorPolicy::open()?;
    let shell = Shell::mount(&app, &std::env::current_dir()?, None);
    let transcript = shell.transcript.clone();
    let status = shell.footer.clone();
    status.set_text("Scripted preview · no model or tools · Esc to exit");
    let resized = shell.clone();
    app.on_resize(move |_cx, cols, rows| resized.resize(cols, rows));
    let run = Rc::new(RefCell::new(None::<Run>));
    let failure = Rc::new(RefCell::new(None));
    let key_run = run.clone();
    let key_error = failure.clone();
    app.on_key_capture(move |cx, key| {
        if key.matches("esc") || key.matches("ctrl+c") {
            cx.prevent_default();
            cx.app().quit();
        } else if key.matches("enter") && shell.draft.is_focused() {
            cx.prevent_default();
            cx.stop_propagation();
            let prompt = shell.draft.text();
            if prompt.trim().is_empty() || key_run.borrow().is_some() {
                return;
            }
            let app = cx.app();
            match Run::start() {
                Ok(new_run) => *key_run.borrow_mut() = Some(new_run),
                Err(error) => {
                    *key_error.borrow_mut() = Some(error);
                    app.quit();
                    return;
                }
            }
            let reply = Text::new(app, "");
            transcript.child(&Text::new(app, prompt)).child(&reply);
            shell.draft.set_text("");
            let ticking = key_run.clone();
            let tick_status = status.clone();
            tick_status.set_text("Streaming scripted preview");
            let tick_error = key_error.clone();
            let timer = Rc::new(std::cell::Cell::new(None));
            let cancel = timer.clone();
            timer.set(Some(app.set_interval(
                Duration::from_millis(300),
                move |cx| {
                    let mut slot = ticking.borrow_mut();
                    let Some(run) = slot.as_mut() else { return };
                    let result = run.step().and_then(|()| {
                        reply.set_text(&*run.text());
                        run.running()
                    });
                    match result {
                        Ok(true) => return,
                        Ok(false) => {
                            tick_status.set_text("Offline fixture complete · Esc to exit");
                        }
                        Err(error) => {
                            *tick_error.borrow_mut() = Some(error);
                            cx.app().quit();
                        }
                    };
                    *slot = None;
                    if let Some(timer) = cancel.take() {
                        cx.app().cancel_timer(timer);
                    }
                },
            )));
        }
    });
    app.run()?;
    if let Some(run) = run.borrow_mut().as_mut() {
        run.cancel()?;
    }
    if let Some(error) = failure.borrow_mut().take() {
        return Err(error.into());
    }
    Ok(())
}

pub(super) fn pick_model() -> Result {
    let app = crate::appearance::ColorPolicy::open()?;
    let workspace = std::env::current_dir()?;
    let shell = Shell::mount(&app, &workspace, None);
    let mut picker = ProviderMenu::mount(&app, &shell);
    picker.open_models(&app, None);
    let picker = Rc::new(RefCell::new(picker));
    let resized = picker.clone();
    app.on_resize(move |cx, cols, rows| {
        shell.resize(cols, rows);
        resized.borrow().resize_with_app(cx.app(), cols, rows);
    });
    let selected = Rc::new(RefCell::new(None));
    let result = selected.clone();
    let result_picker = picker.clone();
    picker.borrow().on_result(move |app, interaction| {
        handle_model_picker_result(app, result_picker.as_ref(), result.as_ref(), interaction);
    });
    app.on_key_capture(move |cx, key| {
        let mut picker = picker.borrow_mut();
        let app = cx.app();
        if key.matches("esc") || key.matches("ctrl+c") {
            if !picker.back(app) {
                app.quit();
            }
        } else if key.matches("up") || key.matches("down") {
            picker.move_selection(app, key.matches("down"));
        } else if key.matches("left") || key.matches("right") {
            if !picker.cycle_choice(app, key.matches("right")) {
                return;
            }
        } else if let Some(action) = ["pageup", "pagedown", "home", "end"]
            .into_iter()
            .find(|action| key.matches(*action))
        {
            if !picker.navigate_list(app, action) {
                return;
            }
        } else if !(key.matches("tab") || key.matches("shift+tab") || key.matches("backtab")) {
            return;
        }
        cx.prevent_default();
        cx.stop_propagation();
    });
    app.run()?;
    if let Some(route) = selected.borrow_mut().take() {
        // Keep the compatibility command's stdout contract after terminal restoration.
        println!(
            "{}",
            rejentt::frontend::session_model::format_picked_model(&route)?
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider_menu::{Command, FollowUpBehavior, FollowUpCapabilities};
    use opentui::testing::TestApp;
    use std::path::Path;

    #[test]
    fn submitted_close_result_does_not_reborrow_the_picker() {
        let app = TestApp::new(80, 24);
        let shell = Shell::mount(&app, Path::new("/workspace"), None);
        let mut menu = ProviderMenu::mount(&app, &shell);
        menu.set_session_list_available(false);
        assert!(menu.open_command(
            &app,
            Command::Sessions,
            FollowUpBehavior::default(),
            FollowUpCapabilities::default(),
            false,
        ));
        let picker = RefCell::new(menu);
        let selected = RefCell::new(None);

        handle_model_picker_result(
            &app,
            &picker,
            &selected,
            DialogResult::Submitted(String::new()),
        );

        assert!(app.is_quitting());
        assert!(selected.borrow().is_none());
    }
}
