//! Add a user-approved endpoint; do not migrate defaults or bind existing keys.
use super::{
    input::prompt_required_line, load_model_defaults, lock_provider_settings, prompt_yes_no,
    usage_error, UserSettingsPaths,
};
use crate::cli::provider_profiles::{
    add_profile_with_deployment, catalog_profile_label, credential_name, is_profile_id_candidate,
    validate_profile, AzureDeployment, ProfileProtocol, ProviderProfile,
};
use crate::cli::settings::{
    advance_provider_profile_epoch, load_credentials_for_browse, provider_profile_epoch,
    sync_provider_settings_entry,
};
use crate::frontend::provider_directory::connection_presets::{
    catalog_endpoint, cloud_endpoint_hint, unavailable_reason,
};
use std::io::{self, Read, Write};

fn prepare(
    input: &mut dyn Read,
    output: &mut dyn Write,
    catalog_id: Option<&str>,
) -> Result<ProviderProfile, &'static str> {
    let preset = if let Some(id) = catalog_id {
        if let Some(reason) = unavailable_reason(id) {
            return Err(reason);
        }
        let entries = crate::frontend::provider_directory::browse()
            .map_err(|_| "cannot read provider directory")?;
        let entry = entries
            .iter()
            .find(|entry| entry.id == id)
            .ok_or("unknown catalog provider ID")?;
        if entry.protocol.is_some() {
            return Err("use standard setup for a built-in provider");
        }
        writeln!(
            output,
            "Catalog provider: {} ({} models; live compatibility unknown)",
            entry.id, entry.catalog_model_count
        )
        .map_err(|_| "cannot display catalog provider")?;
        catalog_endpoint(id)
    } else {
        None
    };
    let cloud_hint = catalog_id.and_then(cloud_endpoint_hint);
    if let Some(hint) = cloud_hint {
        writeln!(output, "{hint}").map_err(|_| "cannot display connection requirements")?;
    }
    let mut lines = input.take(4096);
    let mut ask = |prompt| {
        prompt_required_line(&mut lines, output, prompt)
            .map_err(|_| "profile setup cancelled or invalid input")
    };
    let id = ask("New profile ID: ")?;
    if !is_profile_id_candidate(&id) {
        return Err("invalid or reserved profile ID");
    }
    let choice = if preset.is_some() || cloud_hint.is_some() {
        "openai-compatible-chat".to_owned()
    } else {
        ask("Protocol (openai-compatible-chat, openai-responses, anthropic-messages, gemini-generate-content or ollama-chat): ")?
    };
    let protocol = match choice.as_str() {
        "openai-compatible-chat" => ProfileProtocol::OpenAiCompatibleChat,
        "openai-responses" => ProfileProtocol::OpenAiResponses,
        "anthropic-messages" => ProfileProtocol::AnthropicMessages,
        "gemini-generate-content" => ProfileProtocol::GeminiGenerateContent,
        "ollama-chat" => ProfileProtocol::OllamaChat,
        _ => return Err("unsupported profile protocol"),
    };
    let endpoint = match preset {
        Some(endpoint) => endpoint.to_owned(),
        None => ask(match protocol {
            ProfileProtocol::OllamaChat | ProfileProtocol::GeminiGenerateContent => {
                "Trusted base URL (no secrets): "
            }
            _ => "Trusted full request URL (no secrets): ",
        })?,
    };
    let uri = endpoint
        .parse::<ureq::http::Uri>()
        .map_err(|_| "invalid endpoint")?;
    if lines.limit() == 0
        || !endpoint.is_ascii()
        || endpoint.contains('\\')
        || uri.port_u16() == Some(0)
        || uri.host().is_none()
    {
        return Err("invalid endpoint");
    }
    let profile = ProviderProfile {
        catalog_provider_id: catalog_id.map(str::to_owned),
        credential_ref: protocol
            .has_api_key()
            .then(|| format!("profile:{id}:api-key")),
        label: catalog_id.map_or_else(|| id.clone(), catalog_profile_label),
        id,
        enabled: true,
        protocol,
        endpoint,
    };
    validate_profile(&profile)?;
    writeln!(
        output,
        "Profile {} ({choice}) will send task data to {} when selected.",
        profile.id, profile.endpoint
    )
    .map_err(|_| "cannot display endpoint")?;
    if protocol.has_api_key() {
        writeln!(
            output,
            "Use a fresh ID across all environments that will use this profile. Setup checks only this process and the shared store. Set {} only after saving, with a key for this endpoint. Do not paste a key here.",
            credential_name(&profile.id)
        )
        .map_err(|_| "cannot display key reference")?;
    }
    Ok(profile)
}

fn profiles_present(paths: &UserSettingsPaths) -> io::Result<bool> {
    match std::fs::symlink_metadata(&paths.provider_profiles) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn save(
    paths: &UserSettingsPaths,
    profile: ProviderProfile,
    epoch: Option<uuid::Uuid>,
    had_profiles: bool,
) -> Result<(), String> {
    let _lock = lock_provider_settings(paths).map_err(|e| e.to_string())?;
    save_locked(paths, profile, epoch, had_profiles, None)
}

fn save_locked(
    paths: &UserSettingsPaths,
    profile: ProviderProfile,
    epoch: Option<uuid::Uuid>,
    had_profiles: bool,
    deployment: Option<AzureDeployment>,
) -> Result<(), String> {
    let has_profiles = profiles_present(paths).map_err(|e| e.to_string())?;
    if provider_profile_epoch(paths).map_err(|e| e.to_string())? != epoch
        || has_profiles != had_profiles
    {
        return Err("profile settings changed during confirmation; retry setup".into());
    }
    if load_model_defaults(&paths.model)
        .map_err(|e| e.to_string())?
        .and_then(|d| d.provider)
        .as_ref()
        == Some(&profile.id)
    {
        return Err("choose a new ID not referenced by existing defaults".into());
    }
    if profile.protocol.has_api_key() {
        let name = credential_name(&profile.id);
        if std::env::var_os(&name).is_some()
            || load_credentials_for_browse(&paths.credentials)
                .map_err(|e| e.to_string())?
                .is_some_and(|store| store.get(&name).is_some())
        {
            return Err("choose a new ID without a pre-existing credential".into());
        }
    }
    sync_provider_settings_entry(paths).map_err(|e| {
        format!(
            "could not synchronize the settings directory entry: {}",
            e.kind()
        )
    })?;
    // The first profile after an absent document starts a new generation,
    // including after an incomplete reset that could not replace its marker.
    if !has_profiles {
        advance_provider_profile_epoch(paths).map_err(|e| e.to_string())?;
    }
    add_profile_with_deployment(&paths.provider_profiles, profile, deployment)
}

/// A catalog-selected profile review. The frontend displays the exact
/// destination before confirming; no credential is accepted or returned.
#[cfg(feature = "interactive-host")]
pub struct PendingCatalogProfile {
    deployment: Option<AzureDeployment>,
    paths: UserSettingsPaths,
    profile: ProviderProfile,
    epoch: Option<uuid::Uuid>,
    had_profiles: bool,
}

#[cfg(feature = "interactive-host")]
impl PendingCatalogProfile {
    /// Prepare a trusted preset or explicit cloud destination without writing
    /// settings, accepting a secret, or contacting a provider.
    pub fn prepare(catalog_id: &str, profile_id: &str, endpoint: Option<&str>) -> io::Result<Self> {
        if !cfg!(unix) || !is_profile_id_candidate(profile_id) {
            return Err(io::Error::other(
                "Invalid profile ID or unsupported platform",
            ));
        }
        let input = match (
            catalog_endpoint(catalog_id),
            cloud_endpoint_hint(catalog_id),
            endpoint,
        ) {
            (Some(_), _, None) => format!("{profile_id}\n"),
            (None, Some(_), Some(endpoint))
                if !endpoint.is_empty() && !endpoint.chars().any(char::is_control) =>
            {
                format!("{profile_id}\n{endpoint}\n")
            }
            _ => return Err(io::Error::other("Unsupported catalog connection")),
        };
        let paths = super::user_settings_paths()
            .ok_or_else(|| io::Error::other("User settings unavailable"))?;
        let epoch = provider_profile_epoch(&paths)?;
        let had_profiles = profiles_present(&paths)?;
        let profile = prepare(&mut input.as_bytes(), &mut io::sink(), Some(catalog_id))
            .map_err(io::Error::other)?;
        Ok(Self {
            deployment: None,
            paths,
            profile,
            epoch,
            had_profiles,
        })
    }

    /// Allocate a fresh profile identity before review. A predictable catalog
    /// ID could inherit a stale environment credential from another process,
    /// which the settings lock and current-process credential checks cannot see.
    pub fn prepare_fresh(catalog_id: &str, endpoint: Option<&str>) -> io::Result<Self> {
        let random = uuid::Uuid::new_v4().simple().to_string();
        let id = format!("p-{}", &random[..30]);
        Self::prepare(catalog_id, &id, endpoint)
    }

    /// Bind one explicit Azure deployment to one known catalog model.
    /// An unconfigured mapping keeps the catalog-name behavior.
    pub fn with_azure_deployment(
        mut self,
        catalog_model: &str,
        deployment: &str,
    ) -> io::Result<Self> {
        let mapping = AzureDeployment {
            catalog_model: catalog_model.to_owned(),
            name: deployment.to_owned(),
        };
        if self.profile.catalog_provider_id.as_deref() != Some("azure")
            || !mapping.valid()
            || !crate::catalog_data::embedded_model_index()
                .map_err(io::Error::other)?
                .get("azure", catalog_model)
                .is_some_and(crate::cli::model_routing::session_model_supported)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected an Azure catalog model and deployment name",
            ));
        }
        self.deployment = Some(mapping);
        Ok(self)
    }

    /// Explicit catalog and wire names shown before saving.
    pub fn azure_deployment(&self) -> Option<(&str, &str)> {
        self.deployment
            .as_ref()
            .map(|mapping| (mapping.catalog_model.as_str(), mapping.name.as_str()))
    }

    /// Exact destination for the confirmation screen, never a secret.
    pub fn endpoint(&self) -> &str {
        &self.profile.endpoint
    }

    pub fn profile_id(&self) -> &str {
        &self.profile.id
    }

    /// Name of the profile-specific environment credential, not its value.
    pub fn credential_name(&self) -> String {
        credential_name(&self.profile.id)
    }

    /// Reuse the CLI's locked save boundary. False means busy, no write.
    /// No model default or credential is changed.
    pub fn confirm(&self) -> io::Result<bool> {
        if super::user_settings_paths().is_none_or(|paths| paths.model != self.paths.model) {
            return Err(io::Error::other("User settings changed; reopen setup"));
        }
        let Some(_lock) = crate::cli::settings::try_lock_provider_settings(&self.paths)
            .map_err(|_| io::Error::other("Profile settings unavailable"))?
        else {
            return Ok(false);
        };
        save_locked(
            &self.paths,
            self.profile.clone(),
            self.epoch,
            self.had_profiles,
            self.deployment.clone(),
        )
        .map_err(|_| io::Error::other("Profile save failed; inspect setup status"))?;
        Ok(true)
    }
}

pub(super) fn run(
    paths: &UserSettingsPaths,
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> io::Result<i32> {
    run_for_catalog(paths, input, output, error, None)
}

pub(super) fn run_for_catalog(
    paths: &UserSettingsPaths,
    input: &mut dyn Read,
    output: &mut dyn Write,
    error: &mut dyn Write,
    catalog_id: Option<&str>,
) -> io::Result<i32> {
    let epoch = match provider_profile_epoch(paths) {
        Ok(epoch) => epoch,
        Err(e) => return usage_error(error, Some("setup"), &e.to_string()),
    };
    let had_profiles = match profiles_present(paths) {
        Ok(present) => present,
        Err(e) => return usage_error(error, Some("setup"), &e.to_string()),
    };
    let profile = match prepare(input, output, catalog_id) {
        Ok(p) => p,
        Err(e) => return usage_error(error, Some("setup"), e),
    };
    if !prompt_yes_no(
        input,
        output,
        "Trust this endpoint and add the profile without testing? [y/N] ",
        false,
    )? {
        writeln!(output, "Profile not added.")?;
        return Ok(0);
    }
    match save(paths, profile, epoch, had_profiles) {
        Ok(()) => {
            writeln!(output, "Profile added. Model defaults are unchanged.")?;
            Ok(0)
        }
        Err(e) => usage_error(error, Some("setup"), &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_presets_keep_profile_credentials_separate() {
        let endpoint = catalog_endpoint("cerebras").unwrap();
        let mut output = Vec::new();
        let profile = prepare(&mut &b"my-cerebras\n"[..], &mut output, Some("cerebras")).unwrap();
        assert_eq!(profile.endpoint, endpoint);
        assert_eq!(profile.catalog_provider_id.as_deref(), Some("cerebras"));
        assert_eq!(profile.protocol, ProfileProtocol::OpenAiCompatibleChat);
        assert_eq!(
            profile.credential_ref.as_deref(),
            Some("profile:my-cerebras:api-key")
        );
        assert!(String::from_utf8(output).unwrap().contains(endpoint));
        assert!(catalog_endpoint("Cerebras").is_none());
        assert!(catalog_endpoint("openai").is_none());
        assert!(prepare(&mut &b""[..], &mut Vec::new(), Some("openai")).is_err());
        assert!(prepare(&mut &b""[..], &mut Vec::new(), Some("missing-provider")).is_err());
        for id in [
            "opencode",
            "opencode-zen",
            "opencode-go",
            "byteplus",
            "volcengine",
            "deepgram",
            "typesafe-ai",
        ] {
            assert_eq!(
                prepare(&mut &b""[..], &mut Vec::new(), Some(id)).err(),
                unavailable_reason(id)
            );
        }
    }

    #[test]
    fn cloud_setup_requires_an_explicit_destination() {
        for (id, endpoint) in [
            (
                "azure",
                "https://fixture.openai.azure.com/openai/v1/chat/completions",
            ),
            (
                "amazon-bedrock",
                "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions",
            ),
            (
                "google-vertex",
                "https://aiplatform.googleapis.com/v1/projects/fixture/locations/global/endpoints/openapi/chat/completions",
            ),
        ] {
            let input = format!("fixture-cloud\n{endpoint}\n");
            let profile = prepare(&mut input.as_bytes(), &mut Vec::new(), Some(id)).unwrap();
            assert_eq!(profile.protocol, ProfileProtocol::OpenAiCompatibleChat);
            assert_eq!(profile.endpoint, endpoint);
            assert!(prepare(
                &mut &b"fixture-cloud\nhttp://127.0.0.1/v1/chat/completions\n"[..],
                &mut Vec::new(),
                Some(id)
            )
            .is_err());
        }
    }

    #[test]
    fn a_pending_add_requires_confirmation_after_reset() {
        let directory = crate::test_support::TempDir::new();
        let paths = crate::cli::setup::tests::settings_paths(&directory);
        let epoch = provider_profile_epoch(&paths).unwrap();
        let had_profiles = profiles_present(&paths).unwrap();
        let form = b"fresh-local\nollama-chat\nhttp://127.0.0.1:11434\n";
        let profile = prepare(&mut &form[..], &mut Vec::new(), None).unwrap();

        crate::cli::settings::remove_settings(&paths).unwrap();
        assert!(save(&paths, profile, epoch, had_profiles).is_err());
        assert!(!paths.provider_profiles.exists());
    }
}
