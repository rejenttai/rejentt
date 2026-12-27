//! Interactive, per-user model and provider configuration.

mod activation;
mod add_profile;
#[cfg(feature = "interactive-host")]
pub use add_profile::PendingCatalogProfile;
#[cfg(feature = "interactive-host")]
pub(super) mod first_connection;
mod input;
mod local_models;
mod modes;
mod saved_key;
mod status;

#[cfg(test)]
use super::config::ModelDefaults;
#[cfg(test)]
use crate::brain::{provider_descriptor_by_selector, provider_descriptors};
use input::{choose_model, choose_provider, collect_credentials, prompt_yes_no, provider_label};
#[cfg(test)]
use input::{escape_terminal_text, prompt_required_line, SetupInputError};
#[cfg(test)]
use modes::parse_usd_micro;
use modes::{
    reset_settings, set_offline_process_configuration, set_permission_mode, set_routing_mode,
    SetupMode,
};
use status::show_status;

use super::config::{load_model_defaults, RoutingMode};
use super::help::{usage_error, write_setup_help};
use super::settings::{
    advance_provider_profile_epoch, credential_file_or_journal_exists,
    ensure_shared_credentials_unchanged, load_credentials_for_setup, load_legacy_credentials,
    lock_provider_settings, provider_profile_epoch, save_credentials,
    save_credentials_after_approved_migration, save_model_configuration,
    save_nvidia_with_approved_migration, user_settings_paths, CredentialStore,
    CredentialStoreError, UserSettingsPaths, NVIDIA_NIM_API_KEY,
};
use super::setup_probe::test_connection;
use crate::brain::ProviderDescriptor;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
#[cfg(test)]
use std::path::PathBuf;

pub(super) fn run(
    arguments: &[OsString],
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    if arguments
        .iter()
        .any(|argument| argument == "-h" || argument == "--help")
    {
        write_setup_help(output)?;
        return Ok(0);
    }

    if arguments
        .iter()
        .any(|argument| argument == "--routing-mode")
    {
        return set_routing_mode(arguments, output, error);
    }

    if arguments
        .iter()
        .any(|argument| argument == "--permission-mode" || argument == "--approval-policy")
    {
        return set_permission_mode(arguments, output, error);
    }

    if arguments
        .iter()
        .any(|argument| argument == "--offline-process")
    {
        return set_offline_process_configuration(arguments, output, error);
    }

    let (mode, status_json) = match arguments {
        [] => (SetupMode::Configure, false),
        [argument] if argument == "--status" => (SetupMode::Status, false),
        [status, json] if status == "--status" && json == "--json" => (SetupMode::Status, true),
        [argument] if argument == "--reset" => (SetupMode::Reset, false),
        [option, runtime] if option == "--list-local-models" => {
            return local_models::list(runtime, output, error);
        }
        [option] | [option, _] if option == "--add-profile" => (SetupMode::AddProfile, false),
        [option, _] if option == "--enable-profile" || option == "--disable-profile" => {
            (SetupMode::Activation(option == "--enable-profile"), false)
        }
        [option, selector]
            if option == "--save-key" || option == "--remove-key" || option == "--recover-key" =>
        {
            let Some(change) = selector
                .to_str()
                .and_then(|id| saved_key::Change::resolve(id, option == "--remove-key"))
            else {
                return usage_error(
                    error,
                    Some("setup"),
                    "use a canonical built-in provider with one dedicated API key",
                );
            };
            if option == "--recover-key" {
                (SetupMode::RecoverKey(change), false)
            } else {
                (SetupMode::SavedKey(change), false)
            }
        }
        _ => return usage_error(error, Some("setup"), "unrecognized or duplicate option"),
    };

    if mode == SetupMode::Status {
        return show_status(output, status_json);
    }
    if !cfg!(unix) && matches!(mode, SetupMode::SavedKey(_) | SetupMode::RecoverKey(_)) {
        return usage_error(error, Some("setup"), saved_key::PLATFORM_UNAVAILABLE);
    }
    if !cfg!(unix) && matches!(mode, SetupMode::AddProfile | SetupMode::Activation(_)) {
        return usage_error(error, Some("setup"), "guided provider profile changes are unavailable on this platform because profile-store durability cannot be verified; no settings changed");
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return usage_error(
            error,
            Some("setup"),
            "setup requires an interactive terminal; set provider environment variables to configure non-interactive runs",
        );
    }

    let paths = match user_settings_paths() {
        Some(paths) => paths,
        None => {
            return usage_error(
                error,
                Some("setup"),
                "cannot find a user configuration directory; set XDG_CONFIG_HOME or HOME",
            )
        }
    };

    if let SetupMode::Activation(enabled) = mode {
        return activation::run(&paths, &arguments[1], enabled, input, output, error);
    }
    if mode == SetupMode::AddProfile {
        let catalog_id = match arguments.get(1) {
            None => None,
            Some(id) => match id.to_str() {
                Some(id) if !id.is_empty() => Some(id),
                _ => return usage_error(error, Some("setup"), "invalid catalog provider ID"),
            },
        };
        return match catalog_id {
            Some(id) => add_profile::run_for_catalog(&paths, input, output, error, Some(id)),
            None => add_profile::run(&paths, input, output, error),
        };
    }
    if let SetupMode::SavedKey(change) = mode {
        return change.run(&paths, input, output, error, input::prompt_required_secret);
    }
    if let SetupMode::RecoverKey(change) = mode {
        return change.recover(&paths, input, output, error);
    }
    if mode == SetupMode::Reset {
        return reset_settings(&paths, input, output, error);
    }
    configure(&paths, input, output, error)
}

fn configure(
    paths: &UserSettingsPaths,
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    configure_with_credentials(paths, input, output, error, collect_credentials)
}

fn configure_with_credentials(
    paths: &UserSettingsPaths,
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
    collect: impl FnOnce(
        &mut dyn Read,
        &mut dyn Write,
        ProviderDescriptor,
        &mut CredentialStore,
    ) -> Result<(), input::SetupInputError>,
) -> io::Result<i32> {
    let mut migration_approved = false;
    let epoch = match provider_profile_epoch(paths) {
        Ok(epoch) => epoch,
        Err(cause) => return usage_error(error, Some("setup"), &cause.to_string()),
    };
    let existing_defaults =
        match load_model_defaults(&paths.model).map_err(|cause| cause.to_string()) {
            Ok(defaults) => defaults,
            Err(message) => return usage_error(error, Some("setup"), &message),
        };
    // Before provider selection, do not make a lock-only retry in the shared
    // store a prerequisite for an isolated NVIDIA operation.
    let shared_needs_read = match credential_file_or_journal_exists(&paths.credentials) {
        Ok(exists) => exists,
        Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
    };
    let initial_shared = if shared_needs_read {
        load_credentials_for_setup(paths, &paths.credentials)
    } else {
        Ok(None)
    };
    let mut credentials = match initial_shared {
        Ok(Some(credentials)) => credentials,
        Ok(None) => CredentialStore::empty(),
        Err(CredentialStoreError::LegacyPlaintext(_)) => {
            writeln!(
                output,
                "The existing credential file contains plaintext values. Saving setup will store them in the system credential vault and replace the active file."
            )?;
            if !prompt_yes_no(
                input,
                output,
                "Allow migration when these setup settings are saved? [y/N] ",
                false,
            )? {
                writeln!(output, "No settings changed.")?;
                return Ok(0);
            }
            migration_approved = true;
            match load_legacy_credentials(&paths.credentials) {
                Ok(credentials) => credentials,
                Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
            }
        }
        Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
    };
    if existing_defaults.is_some() || !credentials.is_empty() {
        writeln!(
            output,
            "Existing settings found. Continuing replaces the provider/model defaults and updates the selected provider's credentials; credentials for other providers are kept."
        )?;
        if !prompt_yes_no(input, output, "Continue? [y/N] ", false)? {
            if migration_approved {
                writeln!(
                    output,
                    "No model settings saved; the approved legacy credential file was left in place."
                )?;
            } else {
                writeln!(output, "No settings changed.")?;
            }
            return Ok(0);
        }
    }

    let Some(provider) = choose_provider(input, output, existing_defaults.as_ref())? else {
        write_cancelled_setup(output, migration_approved)?;
        return Ok(0);
    };
    let current_model = existing_defaults
        .as_ref()
        .filter(|defaults| {
            defaults
                .provider
                .as_deref()
                .unwrap_or("ollama")
                .eq_ignore_ascii_case(provider.selector)
        })
        .map(|defaults| defaults.model.as_str());
    let Some(model) = choose_model(input, output, provider, paths, current_model)? else {
        write_cancelled_setup(output, migration_approved)?;
        return Ok(0);
    };
    let nvidia_nim = provider
        .auth_fields
        .iter()
        .any(|field| field.name == NVIDIA_NIM_API_KEY);
    if !nvidia_nim && !shared_needs_read {
        match load_credentials_for_setup(paths, &paths.credentials) {
            Ok(None) => {}
            Ok(Some(_)) | Err(CredentialStoreError::LegacyPlaintext(_)) => {
                return usage_error(
                    error,
                    Some("setup"),
                    "shared credentials changed during setup; run `rejentt setup` again",
                );
            }
            Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
        }
    }
    let isolated_path = paths.nvidia_nim_credentials();
    let mut isolated = if nvidia_nim {
        match load_credentials_for_setup(paths, &isolated_path) {
            Ok(store) => store,
            Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
        }
        .unwrap_or_else(CredentialStore::empty)
    } else {
        CredentialStore::empty()
    };
    let selected = if nvidia_nim {
        &mut isolated
    } else {
        &mut credentials
    };
    if let Err(message) = collect(input, output, provider, selected) {
        return usage_error(error, Some("setup"), &message.to_string());
    }

    let selected_credential_count = provider
        .auth_fields
        .iter()
        .filter(|field| selected.get(field.name).is_some())
        .count();
    let retained_credential_count = if nvidia_nim {
        credentials.len()
    } else {
        credentials.len().saturating_sub(selected_credential_count)
    };
    write_review(
        output,
        paths,
        provider,
        &model,
        selected_credential_count,
        retained_credential_count,
        nvidia_nim,
    )?;
    if !prompt_yes_no(
        input,
        output,
        "Save these settings for this user? [y/N] ",
        false,
    )? {
        write_cancelled_setup(output, migration_approved)?;
        return Ok(0);
    }

    let settings_lock = match lock_provider_settings(paths) {
        Ok(lock) => lock,
        Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
    };
    // The confirmation above was made against this snapshot. Reset or a
    // routing update may have invalidated it while setup waited for input.
    // Check before writing credentials, not just before writing defaults.
    match load_model_defaults(&paths.model) {
        Ok(current) if current == existing_defaults => {}
        Ok(_) => {
            return usage_error(
                error,
                Some("setup"),
                "saved model settings changed during setup; run `rejentt setup` again",
            );
        }
        Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
    }
    if nvidia_nim {
        match ensure_shared_credentials_unchanged(
            &paths.credentials,
            &credentials,
            migration_approved,
        ) {
            Ok(()) => {}
            Err(CredentialStoreError::StaleStore(_)) => {
                return usage_error(
                    error,
                    Some("setup"),
                    "shared credentials changed during setup; run `rejentt setup` again",
                );
            }
            Err(message) => return usage_error(error, Some("setup"), &message.to_string()),
        }
    }
    match provider_profile_epoch(paths) {
        Ok(current) if current == epoch => {}
        Ok(_) => {
            return usage_error(
                error,
                Some("setup"),
                "settings changed during confirmation; retry setup",
            )
        }
        Err(cause) => return usage_error(error, Some("setup"), &cause.to_string()),
    }
    if let Err(cause) = advance_provider_profile_epoch(paths) {
        return usage_error(error, Some("setup"), &cause.to_string());
    }
    let save_result = match (migration_approved, nvidia_nim) {
        (true, true) => save_nvidia_with_approved_migration(paths, &mut credentials, &mut isolated),
        (true, false) => {
            save_credentials_after_approved_migration(&paths.credentials, &mut credentials)
                .map_err(|error| error.to_string())
        }
        (false, true) => {
            save_credentials(&isolated_path, &mut isolated).map_err(|error| error.to_string())
        }
        (false, false) => save_credentials(&paths.credentials, &mut credentials)
            .map_err(|error| error.to_string()),
    };
    if let Err(message) = save_result {
        return usage_error(error, Some("setup"), &message);
    }
    let routing = existing_defaults.as_ref();
    if let Err(message) = save_model_configuration(
        &paths.model,
        provider.selector,
        &model,
        routing.map_or(RoutingMode::Manual, |value| value.routing_mode),
        routing.is_some_and(|value| value.allow_cross_provider_data_transfer),
        routing.and_then(|value| value.fallback_budget_micro_usd),
    ) {
        if migration_approved && nvidia_nim {
            writeln!(error, "Shared migration and NVIDIA credential save completed; check model defaults before retrying.")?;
        }
        return usage_error(error, Some("setup"), &message.to_string());
    }
    // Interactive diagnostics and optional provider calls do not hold the lock.
    drop(settings_lock);
    if migration_approved {
        writeln!(
            output,
            "The approved legacy credentials were migrated to encrypted system-vault storage."
        )?;
    }
    writeln!(
        output,
        "Saved {} with model `{model}` for this user.\nModel defaults: {}",
        provider.setup_label,
        paths.model.display()
    )?;
    if !provider.auth_fields.is_empty() {
        writeln!(
            output,
            "Credentials are encrypted with a key stored in the system credential vault."
        )?;
        writeln!(
            output,
            "Environment variables override saved values; unset an existing variable to use the saved value."
        )?;
    } else {
        writeln!(output, "Ollama does not need an API credential.")?;
    }
    if has_config_override() {
        writeln!(
            output,
            "REJENTT_CONFIG is set and overrides these saved model defaults for task runs."
        )?;
    }

    let test_prompt = if provider.selector == "ollama" {
        "Send one short request to the local Ollama instance to test it? [y/N] "
    } else {
        "Send one short request to test this provider? It sends a prompt to the selected service and may incur charges. [y/N] "
    };
    if prompt_yes_no(input, output, test_prompt, false)? {
        let selected = if nvidia_nim { &isolated } else { &credentials };
        test_connection(provider, &model, paths, selected, output)?;
    }
    Ok(0)
}

fn write_cancelled_setup(output: &mut dyn Write, migration_approved: bool) -> io::Result<()> {
    if migration_approved {
        writeln!(
            output,
            "Setup cancelled; no settings saved and the approved legacy credential file was left in place."
        )
    } else {
        writeln!(output, "Setup cancelled; no settings changed.")
    }
}

fn write_review(
    output: &mut dyn Write,
    paths: &UserSettingsPaths,
    provider: ProviderDescriptor,
    model: &str,
    selected_credential_count: usize,
    retained_credential_count: usize,
    nvidia_nim: bool,
) -> io::Result<()> {
    writeln!(output, "\nReview your setup:")?;
    writeln!(output, "  Provider: {}", provider.setup_label)?;
    writeln!(output, "  Model: {model}")?;
    if selected_credential_count == 0 {
        writeln!(output, "  Credentials: none required for this provider")?;
    } else {
        writeln!(
            output,
            "  Credentials for this provider: {selected_credential_count} field(s); values hidden"
        )?;
    }
    if retained_credential_count > 0 {
        writeln!(
            output,
            "  Other saved credentials kept: {retained_credential_count} field(s); values hidden"
        )?;
    }
    if selected_credential_count + retained_credential_count > 0 {
        if nvidia_nim && selected_credential_count > 0 {
            writeln!(
                output,
                "  Encrypted NVIDIA NIM credential file: {}",
                paths.nvidia_nim_credentials().display()
            )?;
        }
        if retained_credential_count > 0 || !nvidia_nim {
            writeln!(
                output,
                "  Encrypted credential file: {}",
                paths.credentials.display()
            )?;
        }
        writeln!(
            output,
            "  A key stored in the system credential vault protects the credential values."
        )?;
    }
    writeln!(output, "  Model defaults: {}", paths.model.display())?;
    Ok(())
}

fn has_config_override() -> bool {
    std::env::var_os("REJENTT_CONFIG").is_some_and(|value| !value.as_os_str().is_empty())
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
