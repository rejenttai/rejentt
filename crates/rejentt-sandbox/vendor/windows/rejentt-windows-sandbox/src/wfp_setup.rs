// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use crate::install_wfp_filters_for_account;
use anyhow::Result;

fn panic_payload_to_string(panic_payload: Box<dyn std::any::Any + Send>) -> String {
    match panic_payload.downcast::<String>() {
        Ok(message) => *message,
        Err(panic_payload) => match panic_payload.downcast::<&'static str>() {
            Ok(message) => (*message).to_string(),
            Err(_) => "unknown panic payload".to_string(),
        },
    }
}

pub fn install_wfp_filters<F>(
    offline_username: &str,
    blocked_tcp: Option<&[(u16, u16)]>,
    mut log: F,
) -> Result<()>
where
    F: FnMut(&str),
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        install_wfp_filters_for_account(offline_username, blocked_tcp)
    })) {
        Ok(Ok(installed_filter_count)) => {
            log(&format!(
                "WFP setup succeeded for {offline_username} with {installed_filter_count} installed filters"
            ));
            Ok(())
        }
        Ok(Err(error)) => {
            log(&format!("WFP setup failed for {offline_username}: {error}"));
            Err(error)
        }
        Err(panic_payload) => {
            let error = panic_payload_to_string(panic_payload);
            log(&format!(
                "WFP setup panicked for {offline_username}: {error}"
            ));
            Err(anyhow::anyhow!("WFP setup panicked: {error}"))
        }
    }
}
