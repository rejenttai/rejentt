//! Trusted, per-user provider profile definitions.

use super::settings::{
    ensure_private_permissions_with_source, open_private_file, persist_private_file,
    remove_file_if_present, PrivatePermissionsError, SettingsIoAction,
};
#[cfg(test)]
use super::settings::{load_credentials, save_credentials, write_private_file, CredentialStore};
use crate::brain::{
    provider_descriptor_by_selector, validate_endpoint, validate_model_name_for_provider,
    validate_profile_endpoint, DecisionProtocol, ModelProvider,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const MAX_PROVIDER_PROFILE_BYTES: u64 = 64 * 1024;
const MAX_PROVIDER_PROFILES: usize = 16;
const CATALOG_LABEL_PREFIX: &str = "Catalog v1: ";
const MAX_PROFILE_ID_BYTES: usize = 32;
const MAX_PROFILE_LABEL_CHARS: usize = 64;
const MAX_PROFILE_ENDPOINT_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum ProfileProtocol {
    #[serde(rename = "ollama-chat")]
    OllamaChat,
    #[serde(rename = "gemini-generate-content")]
    GeminiGenerateContent,
    #[serde(rename = "openai-responses")]
    OpenAiResponses,
    #[serde(rename = "anthropic-messages")]
    AnthropicMessages,
    #[serde(rename = "openai-compatible-chat")]
    OpenAiCompatibleChat,
}

impl ProfileProtocol {
    pub(super) fn decision_protocol(self) -> DecisionProtocol {
        match self {
            Self::OllamaChat => DecisionProtocol::OllamaChat,
            Self::GeminiGenerateContent => DecisionProtocol::GeminiGenerateContent,
            Self::OpenAiResponses => DecisionProtocol::Responses,
            Self::AnthropicMessages => DecisionProtocol::AnthropicMessages,
            Self::OpenAiCompatibleChat => DecisionProtocol::CompatibleChat,
        }
    }

    pub(super) fn has_api_key(self) -> bool {
        !matches!(self, Self::OllamaChat)
    }

    fn validate_model(self, model: &str) -> Result<(), &'static str> {
        let provider = match self {
            Self::OllamaChat => ModelProvider::Ollama,
            Self::GeminiGenerateContent => ModelProvider::Gemini,
            Self::OpenAiResponses => ModelProvider::OpenAi,
            Self::AnthropicMessages => ModelProvider::Anthropic,
            Self::OpenAiCompatibleChat => ModelProvider::OpenAi,
        };
        validate_model_name_for_provider(model, provider)
    }

    fn endpoint_for_model(self, base_or_endpoint: &str, model: &str) -> String {
        match self {
            Self::GeminiGenerateContent => format!(
                "{}/models/{model}:generateContent",
                base_or_endpoint.trim_end_matches('/')
            ),
            Self::OllamaChat => {
                format!("{}/api/chat", base_or_endpoint.trim_end_matches('/'))
            }
            Self::OpenAiResponses | Self::AnthropicMessages | Self::OpenAiCompatibleChat => {
                base_or_endpoint.to_owned()
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderProfile {
    pub(super) id: String,
    pub(super) label: String,
    pub(super) enabled: bool,
    pub(super) protocol: ProfileProtocol,
    pub(super) endpoint: String,
    // Only an independently recorded setup binding can qualify a v1 label.
    // Never add fields to the strict legacy profile document.
    #[serde(skip)]
    pub(super) catalog_provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) credential_ref: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderProfileDocument {
    version: u32,
    profiles: Vec<ProviderProfile>,
}

#[derive(Debug)]
pub(super) enum ProviderProfilesLoadError {
    Io {
        action: SettingsIoAction,
        path: PathBuf,
        source: io::Error,
    },
    Permissions(PrivatePermissionsError),
    NotRegularFile(PathBuf),
    TooLarge(PathBuf),
    InvalidJson(PathBuf),
    UnsupportedVersion(PathBuf),
    InvalidProfile(PathBuf),
}

impl ProviderProfilesLoadError {
    fn io(action: SettingsIoAction, path: &Path, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.to_owned(),
            source,
        }
    }
}

impl fmt::Display for ProviderProfilesLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                action,
                path,
                source,
            } => write!(
                formatter,
                "cannot {} provider profiles '{}': {}",
                action.verb(),
                path.display(),
                source.kind()
            ),
            Self::Permissions(error) => fmt::Display::fmt(error, formatter),
            Self::NotRegularFile(path) => write!(
                formatter,
                "provider profiles '{}' is not a regular file",
                path.display()
            ),
            Self::TooLarge(path) => write!(
                formatter,
                "provider profiles '{}' exceeds {MAX_PROVIDER_PROFILE_BYTES} bytes",
                path.display()
            ),
            Self::InvalidJson(path) => write!(
                formatter,
                "provider profiles '{}' is invalid JSON or has unsupported fields",
                path.display()
            ),
            Self::UnsupportedVersion(path) => write!(
                formatter,
                "provider profiles '{}' has an unsupported version",
                path.display()
            ),
            Self::InvalidProfile(path) => write!(
                formatter,
                "provider profiles '{}' contains an invalid profile",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ProviderProfilesLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Permissions(source) => Some(source),
            _ => None,
        }
    }
}

fn read_profile_bytes(path: &Path) -> Result<Option<Vec<u8>>, ProviderProfilesLoadError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(cause) => {
            return Err(ProviderProfilesLoadError::io(
                SettingsIoAction::Inspect,
                path,
                cause,
            ))
        }
    };
    if !metadata.file_type().is_file() {
        return Err(ProviderProfilesLoadError::NotRegularFile(path.to_owned()));
    }
    let file = open_private_file(path)
        .map_err(|cause| ProviderProfilesLoadError::io(SettingsIoAction::Read, path, cause))?;
    let opened_metadata = file
        .metadata()
        .map_err(|cause| ProviderProfilesLoadError::io(SettingsIoAction::Inspect, path, cause))?;
    if !opened_metadata.is_file() {
        return Err(ProviderProfilesLoadError::NotRegularFile(path.to_owned()));
    }
    ensure_private_permissions_with_source(path, &opened_metadata, "provider profiles")
        .map_err(ProviderProfilesLoadError::Permissions)?;
    let mut bytes = Vec::new();
    file.take(MAX_PROVIDER_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|cause| ProviderProfilesLoadError::io(SettingsIoAction::Read, path, cause))?;
    if bytes.len() as u64 > MAX_PROVIDER_PROFILE_BYTES {
        return Err(ProviderProfilesLoadError::TooLarge(path.to_owned()));
    }
    Ok(Some(bytes))
}

// A display label alone cannot grant catalog admission or change how a
// legacy manual profile is selected. Keep only fingerprints of confirmed
// bindings beside the strict v1 file, never endpoints or credentials.
pub(super) fn catalog_links_path(path: &Path) -> PathBuf {
    path.with_extension("catalog-links-v1.json")
}

fn binding_fingerprint(profile: &ProviderProfile) -> [u8; 32] {
    // Activation is mutable, but a changed endpoint, protocol, ID, reference
    // or catalog label must not inherit an old association.
    let mut identity = profile.clone();
    identity.enabled = true;
    let bytes = serde_json::to_vec(&identity).expect("profile contains only scalar fields");
    ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 is 32 bytes")
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum CatalogLink {
    // Keep the canonical UUID string on disk without relying on transitive
    // activation of uuid/serde on a particular target.
    Mapped(([u8; 32], String, AzureDeployment)),
    Generated(([u8; 32], String)),
    Legacy([u8; 32]),
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AzureDeployment {
    pub(super) catalog_model: String,
    pub(super) name: String,
}

impl AzureDeployment {
    pub(super) fn valid(&self) -> bool {
        [self.catalog_model.as_str(), self.name.as_str()]
            .into_iter()
            .all(|value| {
                !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.'))
            })
    }
}

#[derive(Clone, Eq, PartialEq)]
struct CatalogBinding {
    generation: Option<uuid::Uuid>,
    deployment: Option<AzureDeployment>,
}

type CatalogLinks = BTreeMap<[u8; 32], CatalogBinding>;

fn catalog_links(path: &Path) -> Result<CatalogLinks, ProviderProfilesLoadError> {
    let path = catalog_links_path(path);
    let Some(bytes) = read_profile_bytes(&path)? else {
        return Ok(CatalogLinks::new());
    };
    let links: Vec<CatalogLink> = serde_json::from_slice(&bytes)
        .map_err(|_| ProviderProfilesLoadError::InvalidJson(path.clone()))?;
    if links.len() > MAX_PROVIDER_PROFILES {
        return Err(ProviderProfilesLoadError::InvalidProfile(path));
    }
    links
        .into_iter()
        .map(|link| match link {
            CatalogLink::Mapped((digest, generation, deployment)) if deployment.valid() => {
                let generation = uuid::Uuid::parse_str(&generation)
                    .map_err(|_| ProviderProfilesLoadError::InvalidJson(path.clone()))?;
                Ok((
                    digest,
                    CatalogBinding {
                        generation: Some(generation),
                        deployment: Some(deployment),
                    },
                ))
            }
            CatalogLink::Generated((digest, generation)) => {
                let generation = uuid::Uuid::parse_str(&generation)
                    .map_err(|_| ProviderProfilesLoadError::InvalidJson(path.clone()))?;
                Ok((
                    digest,
                    CatalogBinding {
                        generation: Some(generation),
                        deployment: None,
                    },
                ))
            }
            CatalogLink::Legacy(digest) => Ok((
                digest,
                CatalogBinding {
                    generation: None,
                    deployment: None,
                },
            )),
            CatalogLink::Mapped(_) => Err(ProviderProfilesLoadError::InvalidProfile(path.clone())),
        })
        .collect()
}

#[cfg(feature = "interactive-host")]
pub(super) fn session_connection(
    path: &Path,
    profile: &ProviderProfile,
) -> Option<(
    crate::frontend::session_model::SessionConnectionBinding,
    Option<AzureDeployment>,
)> {
    let digest = binding_fingerprint(profile);
    let mut links = catalog_links(path).ok()?;
    let binding = links.remove(&digest)?;
    let session_digest = if let Some(deployment) = &binding.deployment {
        if profile.catalog_provider_id.as_deref() != Some("azure")
            || profile.protocol != ProfileProtocol::OpenAiCompatibleChat
        {
            return None;
        }
        let bytes = serde_json::to_vec(&(digest, deployment)).ok()?;
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .try_into()
            .ok()?
    } else {
        digest
    };
    Some((
        crate::frontend::session_model::SessionConnectionBinding(
            session_digest,
            binding.generation,
        ),
        binding.deployment,
    ))
}

#[cfg(all(test, feature = "interactive-host"))]
pub(super) fn session_connection_binding(
    path: &Path,
    profile: &ProviderProfile,
) -> Option<crate::frontend::session_model::SessionConnectionBinding> {
    session_connection(path, profile).map(|(binding, _)| binding)
}

pub(super) fn load_provider_profiles(
    path: &Path,
) -> Result<Vec<ProviderProfile>, ProviderProfilesLoadError> {
    let Some(bytes) = read_profile_bytes(path)? else {
        return Ok(Vec::new());
    };
    let document: ProviderProfileDocument = serde_json::from_slice(&bytes)
        .map_err(|_| ProviderProfilesLoadError::InvalidJson(path.to_owned()))?;
    if document.version != 1 {
        return Err(ProviderProfilesLoadError::UnsupportedVersion(
            path.to_owned(),
        ));
    }
    let mut profiles = document.profiles;
    validate_profiles(&profiles)
        .map_err(|_| ProviderProfilesLoadError::InvalidProfile(path.to_owned()))?;
    // Missing or unreadable advisory data must not lock users out of
    // previously valid v1 manual profiles. No link means no native admission.
    let links = catalog_links(path).unwrap_or_default();
    for profile in &mut profiles {
        if !links.is_empty() && links.contains_key(&binding_fingerprint(profile)) {
            profile.catalog_provider_id = catalog_id_from_label(&profile.label).map(str::to_owned);
        }
    }
    profiles.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(profiles)
}

#[cfg(test)]
pub(super) fn save_provider_profiles(
    path: &Path,
    profiles: &[ProviderProfile],
) -> Result<(), String> {
    save_profiles_with_link_policy(path, profiles, ProfileSave::Update)
}

pub(super) fn save_enabled_profile(
    path: &Path,
    profiles: &[ProviderProfile],
    enabled: &ProviderProfile,
) -> Result<(), String> {
    let operation = if catalog_id_from_label(&enabled.label).is_none() {
        ProfileSave::Manual
    } else {
        ProfileSave::Update
    };
    save_profiles_with_link_policy(path, profiles, operation)
}

pub(super) fn save_revoked_profiles(
    path: &Path,
    profiles: &[ProviderProfile],
) -> Result<(), String> {
    save_profiles_with_link_policy(path, profiles, ProfileSave::Revoke)
}

enum ProfileSave {
    Update,
    Revoke,
    Manual,
    Add([u8; 32], Option<AzureDeployment>),
}

fn save_profiles_with_link_policy(
    path: &Path,
    profiles: &[ProviderProfile],
    operation: ProfileSave,
) -> Result<(), String> {
    validate_profiles(profiles).map_err(str::to_owned)?;
    if profiles.is_empty() {
        remove_file_if_present(path, "provider profiles").map_err(|error| error.to_string())?;
        return remove_file_if_present(&catalog_links_path(path), "provider catalog links")
            .map_err(|error| error.to_string());
    }
    let mut profiles = profiles.to_vec();
    profiles.sort_by(|left, right| left.id.cmp(&right.id));
    let document = ProviderProfileDocument {
        version: 1,
        profiles,
    };
    let bytes = serde_json::to_vec_pretty(&document)
        .map_err(|_| "cannot serialize provider profiles".to_owned())?;
    if bytes.len() as u64 > MAX_PROVIDER_PROFILE_BYTES {
        return Err(format!(
            "provider profiles exceed {MAX_PROVIDER_PROFILE_BYTES} bytes"
        ));
    }
    // Setup holds the provider settings lock. Publish the fingerprints
    // first: an interrupted add can never grant a route without its matching
    // approved profile. Rebuild on every save to discard orphaned associations
    // before an ID can be reused, including by a manual profile.
    let previous =
        match catalog_links(path) {
            Ok(links) => links,
            // Invalid metadata grants no association. Permit revocations without
            // deleting the metadata or allowing a new binding while it is unreadable.
            Err(_) if matches!(operation, ProfileSave::Revoke | ProfileSave::Manual) => {
                return persist_private_file(path, &bytes, "provider profiles")
                    .map_err(|error| error.to_string());
            }
            Err(_) => return Err(
                "cannot update provider catalog links; inspect the private catalog-links-v1 file"
                    .into(),
            ),
        };
    let links: CatalogLinks = document
        .profiles
        .iter()
        .filter(|p| p.catalog_provider_id.is_some())
        .map(binding_fingerprint)
        .map(|digest| {
            // A re-created profile must not adopt an orphan's generation
            // from an incomplete removal, even with the same exact fields.
            if let ProfileSave::Add(fresh, deployment) = &operation {
                if *fresh == digest {
                    return (
                        digest,
                        CatalogBinding {
                            generation: Some(uuid::Uuid::new_v4()),
                            deployment: deployment.clone(),
                        },
                    );
                }
            }
            (
                digest,
                previous
                    .get(&digest)
                    .cloned()
                    .unwrap_or_else(|| CatalogBinding {
                        generation: Some(uuid::Uuid::new_v4()),
                        deployment: None,
                    }),
            )
        })
        .collect();
    if links != previous {
        let records: Vec<_> = links
            .into_iter()
            .map(
                |(digest, binding)| match (binding.generation, binding.deployment) {
                    (Some(generation), Some(deployment)) => {
                        CatalogLink::Mapped((digest, generation.to_string(), deployment))
                    }
                    (Some(generation), None) => {
                        CatalogLink::Generated((digest, generation.to_string()))
                    }
                    (None, _) => CatalogLink::Legacy(digest),
                },
            )
            .collect();
        let bytes = serde_json::to_vec(&records).map_err(|_| "cannot serialize catalog links")?;
        persist_private_file(&catalog_links_path(path), &bytes, "provider catalog links")
            .map_err(|error| error.to_string())?;
    }
    persist_private_file(path, &bytes, "provider profiles").map_err(|error| error.to_string())
}

#[cfg(test)]
pub(super) fn add_profile(path: &Path, profile: ProviderProfile) -> Result<(), String> {
    add_profile_with_deployment(path, profile, None)
}

pub(super) fn add_profile_with_deployment(
    path: &Path,
    profile: ProviderProfile,
    deployment: Option<AzureDeployment>,
) -> Result<(), String> {
    if deployment.as_ref().is_some_and(|mapping| {
        !mapping.valid()
            || profile.catalog_provider_id.as_deref() != Some("azure")
            || profile.protocol != ProfileProtocol::OpenAiCompatibleChat
    }) {
        return Err("invalid Azure deployment mapping".into());
    }
    validate_profile(&profile).map_err(str::to_owned)?;
    let mut profiles = load_provider_profiles(path).map_err(|error| error.to_string())?;
    if profiles.len() >= MAX_PROVIDER_PROFILES {
        return Err(format!(
            "at most {MAX_PROVIDER_PROFILES} profiles are supported"
        ));
    }
    if profiles.iter().any(|existing| existing.id == profile.id) {
        return Err("provider profile ID already exists".to_owned());
    }
    let operation = if catalog_id_from_label(&profile.label).is_none() {
        ProfileSave::Manual
    } else {
        ProfileSave::Add(binding_fingerprint(&profile), deployment)
    };
    profiles.push(profile);
    save_profiles_with_link_policy(path, &profiles, operation)
}

#[cfg(test)]
pub(super) fn replace_profile(path: &Path, profile: ProviderProfile) -> Result<(), String> {
    validate_profile(&profile).map_err(str::to_owned)?;
    let mut profiles = load_provider_profiles(path).map_err(|error| error.to_string())?;
    let Some(existing) = profiles.iter_mut().find(|entry| entry.id == profile.id) else {
        return Err("provider profile ID does not exist".to_owned());
    };
    *existing = profile;
    save_provider_profiles(path, &profiles)
}

#[cfg(test)]
pub(super) fn set_profile_enabled(path: &Path, id: &str, enabled: bool) -> Result<(), String> {
    let mut profiles = load_provider_profiles(path).map_err(|error| error.to_string())?;
    let Some(profile) = profiles.iter_mut().find(|profile| profile.id == id) else {
        return Err("provider profile ID does not exist".to_owned());
    };
    if enabled {
        validate_profile(profile).map_err(str::to_owned)?;
    }
    profile.enabled = enabled;
    if enabled {
        save_provider_profiles(path, &profiles)
    } else {
        save_revoked_profiles(path, &profiles)
    }
}

#[cfg(test)]
pub(super) fn remove_profile(
    profile_path: &Path,
    credential_path: &Path,
    id: &str,
) -> Result<(), String> {
    let mut profiles = load_provider_profiles(profile_path).map_err(|error| error.to_string())?;
    let Some(index) = profiles.iter().position(|profile| profile.id == id) else {
        return Err("provider profile ID does not exist".to_owned());
    };
    let mut credentials = load_credentials(credential_path)
        .map_err(|error| error.to_string())?
        .unwrap_or_else(CredentialStore::empty);
    credentials.remove(&credential_name(id));
    save_credentials(credential_path, &mut credentials).map_err(|error| error.to_string())?;
    profiles.remove(index);
    save_revoked_profiles(profile_path, &profiles)
}

/// One validated destination for a single selection. The credential lookup
/// remains ID-only; this snapshot is not proof of account or endpoint binding.
pub(super) struct SelectedProfile<'a> {
    profile: &'a ProviderProfile,
    endpoint: String,
    model: String,
}

impl SelectedProfile<'_> {
    pub(super) fn credential_name(&self) -> Option<String> {
        self.profile
            .protocol
            .has_api_key()
            .then(|| credential_name(&self.profile.id))
    }

    pub(super) fn protocol(&self) -> DecisionProtocol {
        self.profile.protocol.decision_protocol()
    }

    #[cfg(feature = "interactive-host")]
    pub(super) fn with_wire_model(mut self, name: String) -> Result<Self, &'static str> {
        self.profile.protocol.validate_model(&name)?;
        self.model = name;
        Ok(self)
    }

    pub(super) fn into_target(self) -> (DecisionProtocol, String, String) {
        (self.protocol(), self.endpoint, self.model)
    }
}

pub(super) fn selected_profile<'a>(
    profiles: &'a [ProviderProfile],
    id: &str,
    model: impl Into<String>,
) -> Result<SelectedProfile<'a>, &'static str> {
    select_profile_with_catalog_wire(profiles, id, model, false)
}

#[cfg(feature = "interactive-host")]
pub(super) fn selected_session_profile<'a>(
    profiles: &'a [ProviderProfile],
    id: &str,
    model: impl Into<String>,
) -> Result<SelectedProfile<'a>, &'static str> {
    select_profile_with_catalog_wire(profiles, id, model, true)
}

fn select_profile_with_catalog_wire<'a>(
    profiles: &'a [ProviderProfile],
    id: &str,
    model: impl Into<String>,
    catalog_wire: bool,
) -> Result<SelectedProfile<'a>, &'static str> {
    let profile = profiles
        .iter()
        .find(|profile| profile.id == id)
        .ok_or("unknown provider profile")?;
    if !profile.enabled {
        return Err("provider profile is disabled");
    }
    if profile
        .catalog_provider_id
        .as_deref()
        .is_some_and(crate::frontend::provider_directory::connection_presets::excluded_provider)
    {
        return Err("provider is not offered by Rejentt");
    }
    let mut model = model.into();
    profile.protocol.validate_model(&model)?;
    // Vertex's OpenAI-compatible request names the Google publisher.
    // Preserve catalog identity everywhere else, including the picker.
    if catalog_wire
        && profile.catalog_provider_id.as_deref() == Some("google-vertex")
        && profile.protocol == ProfileProtocol::OpenAiCompatibleChat
        && model.starts_with("gemini-")
        && !model.contains('/')
    {
        model.insert_str(0, "google/");
        profile.protocol.validate_model(&model)?;
    }
    let endpoint = profile
        .protocol
        .endpoint_for_model(&profile.endpoint, &model);
    validate_profile_transport(&endpoint, profile.protocol)?;
    Ok(SelectedProfile {
        profile,
        endpoint,
        model,
    })
}

pub(super) fn is_profile_id_candidate(id: &str) -> bool {
    validate_profile_id(id).is_ok()
}

pub(super) fn credential_name(id: &str) -> String {
    format!(
        "REJENTT_PROVIDER_{}_API_KEY",
        id.replace('-', "_").to_ascii_uppercase()
    )
}

fn validate_profiles(profiles: &[ProviderProfile]) -> Result<(), &'static str> {
    if profiles.len() > MAX_PROVIDER_PROFILES {
        return Err("too many provider profiles");
    }
    let mut ids = BTreeSet::new();
    for profile in profiles {
        validate_stored_profile(profile)?;
        if !ids.insert(profile.id.as_str()) {
            return Err("duplicate provider profile ID");
        }
    }
    Ok(())
}

pub(super) fn validate_profile(profile: &ProviderProfile) -> Result<(), &'static str> {
    validate_stored_profile(profile)?;
    validate_profile_transport(&profile.endpoint, profile.protocol)
}

// Keep structurally valid historical rows inspectable and removable.
fn validate_stored_profile(profile: &ProviderProfile) -> Result<(), &'static str> {
    let id = profile.id.as_str();
    validate_profile_id(id)?;
    if profile.label.trim().is_empty()
        || profile.label.trim() != profile.label
        || profile.label.chars().count() > MAX_PROFILE_LABEL_CHARS
        || profile.label.chars().any(char::is_control)
    {
        return Err("invalid provider profile label");
    }
    if profile.endpoint.len() > MAX_PROFILE_ENDPOINT_BYTES
        || profile.endpoint.contains(['?', '#'])
        || validate_endpoint(&profile.endpoint).is_err()
    {
        return Err("invalid provider profile endpoint");
    }
    if profile.catalog_provider_id.is_some()
        && profile.catalog_provider_id.as_deref() != catalog_id_from_label(&profile.label)
    {
        return Err("invalid catalog provider association");
    }
    let expected_reference = format!("profile:{id}:api-key");
    match (
        profile.protocol.has_api_key(),
        profile.credential_ref.as_deref(),
    ) {
        (true, Some(reference)) if reference == expected_reference => {}
        (false, None) => {}
        _ => return Err("invalid provider profile credential reference"),
    }
    Ok(())
}

/// Use the existing v1 label for descriptive catalog association. Older
/// readers can inspect, retain and rewrite the label without a schema change.
pub(super) fn catalog_profile_label(catalog_id: &str) -> String {
    format!("{CATALOG_LABEL_PREFIX}{catalog_id}")
}

fn catalog_id_from_label(label: &str) -> Option<&str> {
    let id = label.strip_prefix(CATALOG_LABEL_PREFIX)?;
    (!id.is_empty()
        && id.len() <= MAX_PROFILE_LABEL_CHARS - CATALOG_LABEL_PREFIX.len()
        && id
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.')))
    .then_some(id)
}

fn validate_profile_transport(
    endpoint: &str,
    protocol: ProfileProtocol,
) -> Result<(), &'static str> {
    let uses_key = protocol.has_api_key();
    validate_profile_endpoint(endpoint, uses_key).map_err(|_| {
        if uses_key {
            "invalid provider profile endpoint: API-key profiles require HTTPS"
        } else {
            "invalid provider profile endpoint"
        }
    })
}

fn validate_profile_id(id: &str) -> Result<(), &'static str> {
    if id.is_empty()
        || id.len() > MAX_PROFILE_ID_BYTES
        || !id.as_bytes()[0].is_ascii_lowercase()
        || !id.as_bytes()[id.len() - 1].is_ascii_lowercase()
            && !id.as_bytes()[id.len() - 1].is_ascii_digit()
        || id.as_bytes().windows(2).any(|pair| pair == b"--")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || provider_descriptor_by_selector(id).is_some()
    {
        return Err("invalid or reserved provider profile ID");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn compatible_profile(id: &str, endpoint: &str) -> ProviderProfile {
        ProviderProfile {
            id: id.to_owned(),
            label: "Test profile".to_owned(),
            enabled: true,
            protocol: ProfileProtocol::OpenAiCompatibleChat,
            endpoint: endpoint.to_owned(),
            catalog_provider_id: None,
            credential_ref: Some(format!("profile:{id}:api-key")),
        }
    }

    #[test]
    fn catalog_identity_round_trips_without_changing_route_authority() {
        let directory = TempDir::new();
        let path = directory.path().join("profiles.json");
        let mut profile = compatible_profile("fixture-cerebras", "https://example.invalid/v1");
        profile.catalog_provider_id = Some("cerebras".into());
        profile.label = catalog_profile_label("cerebras");
        add_profile(&path, profile.clone()).unwrap();
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(document["version"], 1);
        assert_eq!(document["profiles"][0]["label"], "Catalog v1: cerebras");
        assert!(document["profiles"][0].get("catalog_provider_id").is_none());
        let legacy_fields = document["profiles"][0].as_object().unwrap();
        assert_eq!(legacy_fields.len(), 6);
        let loaded = load_provider_profiles(&path).unwrap();
        assert_eq!(loaded, [profile.clone()]);
        let selected = selected_profile(&loaded, "fixture-cerebras", "fixture-model").unwrap();
        assert_eq!(selected.into_target().1, profile.endpoint);
        profile.catalog_provider_id = Some("invalid/provider".into());
        assert!(validate_profile(&profile).is_err());
    }

    #[test]
    fn catalog_link_generations_use_uuid_strings_and_reject_invalid_strings() {
        let directory = TempDir::new();
        let path = directory.path().join("profiles.json");
        let mut profile = compatible_profile("fixture", "https://one.invalid/v1");
        profile.label = catalog_profile_label("cerebras");
        profile.catalog_provider_id = Some("cerebras".into());
        add_profile(&path, profile.clone()).unwrap();
        let links_path = catalog_links_path(&path);
        let mut document: serde_json::Value =
            serde_json::from_slice(&fs::read(&links_path).unwrap()).unwrap();
        let generation = catalog_links(&path).unwrap()[&binding_fingerprint(&profile)]
            .generation
            .unwrap();
        assert_eq!(document[0][1], generation.to_string());
        document[0][1] = "not-a-uuid".into();
        fs::write(links_path, serde_json::to_vec(&document).unwrap()).unwrap();
        assert!(matches!(
            catalog_links(&path),
            Err(ProviderProfilesLoadError::InvalidJson(_))
        ));
        assert!(load_provider_profiles(&path).unwrap()[0]
            .catalog_provider_id
            .is_none());
    }

    #[test]
    fn legacy_labels_do_not_change_manual_selection_or_grant_catalog_access() {
        let directory = TempDir::new();
        let path = directory.path().join("profiles.json");
        for id in ["opencode", "google-vertex", "cerebras"] {
            let mut manual = compatible_profile("legacy", "https://example.invalid/v1");
            manual.label = catalog_profile_label(id);
            save_provider_profiles(&path, &[manual]).unwrap();
            let profiles = load_provider_profiles(&path).unwrap();
            assert!(profiles[0].catalog_provider_id.is_none());
            let target = selected_profile(&profiles, "legacy", "gemini-3.5-flash")
                .unwrap()
                .into_target();
            assert_eq!(target.2, "gemini-3.5-flash");
        }
        assert!(!catalog_links_path(&path).exists());
    }

    #[cfg(feature = "interactive-host")]
    #[test]
    fn recreated_binding_is_new_without_disturbing_other_connections() {
        let directory = TempDir::new();
        let path = directory.path().join("profiles.json");
        let mut profile = compatible_profile("fixture", "https://one.invalid/v1");
        profile.label = catalog_profile_label("google-vertex");
        profile.catalog_provider_id = Some("google-vertex".into());

        // Existing digest-only sidecars still pin the exact approved binding.
        add_profile(&path, profile.clone()).unwrap();
        fs::write(
            catalog_links_path(&path),
            serde_json::to_vec(&[binding_fingerprint(&profile)]).unwrap(),
        )
        .unwrap();
        let original = session_connection_binding(&path, &profile).unwrap();
        add_profile(
            &path,
            compatible_profile("second", "https://two.invalid/v1"),
        )
        .unwrap();
        assert_eq!(session_connection_binding(&path, &profile), Some(original));

        // An exact recreation is a fresh connection, not that legacy binding.
        save_provider_profiles(&path, &[]).unwrap();
        add_profile(&path, profile.clone()).unwrap();
        let first = session_connection_binding(&path, &profile).unwrap();
        assert_ne!(first, original);
        // Simulate cleanup completing the profile unlink but not the sidecar.
        fs::remove_file(&path).unwrap();
        add_profile(&path, profile.clone()).unwrap();
        assert_ne!(session_connection_binding(&path, &profile), Some(first));
    }

    #[test]
    fn catalog_links_require_an_exact_binding_and_do_not_follow_reused_ids() {
        let directory = TempDir::new();
        let path = directory.path().join("profiles.json");
        let mut profile = compatible_profile("fixture", "https://one.invalid/v1");
        profile.label = catalog_profile_label("google-vertex");
        profile.catalog_provider_id = Some("google-vertex".into());
        add_profile(&path, profile.clone()).unwrap();
        let links = catalog_links_path(&path);
        let raw = fs::read(&links).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("one.invalid"));
        set_profile_enabled(&path, "fixture", false).unwrap();
        set_profile_enabled(&path, "fixture", true).unwrap();
        assert_eq!(load_provider_profiles(&path).unwrap(), [profile.clone()]);
        let document = fs::read_to_string(&path).unwrap();
        fs::write(&path, document.replace("one.invalid", "two.invalid")).unwrap();
        assert!(load_provider_profiles(&path).unwrap()[0]
            .catalog_provider_id
            .is_none());
        // An interrupted save can leave a link without a profile. Even an
        // otherwise identical manual re-add must not adopt that orphan.
        fs::remove_file(&path).unwrap();
        profile.catalog_provider_id = None;
        add_profile(&path, profile.clone()).unwrap();
        assert_eq!(load_provider_profiles(&path).unwrap(), [profile.clone()]);
        fs::write(&links, b"invalid").unwrap();
        assert_eq!(load_provider_profiles(&path).unwrap(), [profile]);
        let mut second = compatible_profile("second", "https://three.invalid");
        second.enabled = false;
        add_profile(&path, second.clone()).unwrap();
        let mut loaded = load_provider_profiles(&path).unwrap();
        loaded
            .iter_mut()
            .find(|p| p.id == second.id)
            .unwrap()
            .enabled = true;
        save_enabled_profile(&path, &loaded, &second).unwrap();
        assert!(load_provider_profiles(&path)
            .unwrap()
            .iter()
            .any(|p| p.id == second.id && p.enabled));
        let before = fs::read(&path).unwrap();
        let mut ambiguous = compatible_profile("third", "https://three.invalid");
        ambiguous.label = format!("{CATALOG_LABEL_PREFIX}google-vertex");
        assert!(add_profile(&path, ambiguous).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(&links).unwrap(), b"invalid");
        save_provider_profiles(&path, &[]).unwrap();
        assert!(!links.exists());
        assert!(!path.exists());
    }

    #[cfg(feature = "interactive-host")]
    #[test]
    fn only_native_vertex_compatible_gemini_requests_are_publisher_qualified() {
        let mut profile = compatible_profile("fixture", "https://example.invalid/v1");
        let selected = |profile: &ProviderProfile, model: &str| {
            selected_session_profile(std::slice::from_ref(profile), "fixture", model)
                .unwrap()
                .into_target()
                .2
        };
        let model = "gemini-3.5-flash";
        assert_eq!(selected(&profile, model), model);
        profile.catalog_provider_id = Some("google-vertex".into());
        assert_eq!(selected(&profile, model), "google/gemini-3.5-flash");
        assert_eq!(
            selected_profile(std::slice::from_ref(&profile), "fixture", model)
                .unwrap()
                .into_target()
                .2,
            model
        );
        for plain in ["google/gemini-3.5-flash", "meta/llama", "other-model"] {
            assert_eq!(selected(&profile, plain), plain);
        }
        profile.protocol = ProfileProtocol::OpenAiResponses;
        assert_eq!(selected(&profile, model), model);
    }

    #[test]
    fn excluded_catalog_connections_cannot_be_selected() {
        for id in ["opencode", "opencode-zen", "opencode-go"] {
            let mut profile = compatible_profile("fixture", "https://example.invalid/v1");
            profile.label = catalog_profile_label(id);
            profile.catalog_provider_id = Some(id.into());
            assert!(selected_profile(&[profile], "fixture", "any-model").is_err());
        }
    }

    #[test]
    fn legacy_profile_limit_round_trips_and_rejects_overflow() {
        let directory = TempDir::new();
        let path = directory.path().join("provider-profiles.json");
        for index in 0..MAX_PROVIDER_PROFILES {
            let id = format!("fixture-{index}");
            add_profile(
                &path,
                compatible_profile(&id, "https://example.invalid/v1/chat/completions"),
            )
            .unwrap();
        }
        let profiles = load_provider_profiles(&path).unwrap();
        assert_eq!(profiles.len(), 16);
        let overflow =
            compatible_profile("overflow", "https://example.invalid/v1/chat/completions");
        assert!(add_profile(&path, overflow).is_err());
        assert_eq!(load_provider_profiles(&path).unwrap(), profiles);
    }

    #[test]
    fn noncompliant_keyed_http_entry_does_not_block_other_profiles() {
        let root = TempDir::new();
        let path = root.path().join("rejentt/provider-profiles.json");
        let allowed = compatible_profile("alpha", "https://127.0.0.1:8080/v1");
        for protocol in [
            ProfileProtocol::OpenAiCompatibleChat,
            ProfileProtocol::OpenAiResponses,
            ProfileProtocol::AnthropicMessages,
            ProfileProtocol::GeminiGenerateContent,
        ] {
            let mut blocked = compatible_profile("blocked", "http://127.0.0.1:8080/v1");
            blocked.protocol = protocol;
            assert!(validate_profile(&blocked)
                .unwrap_err()
                .contains("require HTTPS"));
            assert!(add_profile(&path, blocked.clone()).is_err());
            assert!(!path.exists());
            let stored = serde_json::json!({"version":1,"profiles":[&blocked, &allowed]});
            write_private_file(
                &path,
                &serde_json::to_vec(&stored).unwrap(),
                "fixture profile",
            )
            .unwrap();
            let profiles = load_provider_profiles(&path).unwrap();
            assert_eq!(profiles.len(), 2);
            assert!(
                matches!(selected_profile(&profiles, "blocked", "test-model"), Err(cause) if cause.contains("require HTTPS"))
            );
            assert!(selected_profile(&profiles, "alpha", "test-model").is_ok());

            let mut local = compatible_profile("local", "http://127.0.0.1:11434");
            local.protocol = ProfileProtocol::OllamaChat;
            local.credential_ref = None;
            add_profile(&path, local).unwrap();
            set_profile_enabled(&path, "blocked", false).unwrap();
            assert!(set_profile_enabled(&path, "blocked", true).is_err());
            let current = load_provider_profiles(&path).unwrap();
            assert_eq!(current.len(), 3);
            assert_eq!(current[1].endpoint, blocked.endpoint);
            assert!(!current[1].enabled);
            assert!(selected_profile(&current, "local", "qwen3").is_ok());
            assert!(selected_profile(&current, "alpha", "test-model").is_ok());
            assert!(selected_profile(&current, "blocked", "test-model").is_err());
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn selected_destinations_are_distinct_even_when_the_key_name_is_not() {
        let mut profile = compatible_profile("alpha", "https://one.invalid/v1");
        let select = |p: &ProviderProfile, model: &str| {
            let selected = selected_profile(std::slice::from_ref(p), "alpha", model).unwrap();
            assert_eq!(
                selected.credential_name().as_deref(),
                Some("REJENTT_PROVIDER_ALPHA_API_KEY")
            );
            selected.into_target()
        };
        let original = select(&profile, "test-model");
        profile.endpoint = "https://two.invalid/v2".into();
        assert_ne!(original, select(&profile, "test-model"));
        profile.endpoint = original.1.clone();
        profile.protocol = ProfileProtocol::OpenAiResponses;
        assert_ne!(original, select(&profile, "test-model"));
        assert_ne!(
            select(&profile, "test-model"),
            select(&profile, "other-model")
        );
        profile.protocol = ProfileProtocol::GeminiGenerateContent;
        for model in ["gemini-2.0-flash", "gemini-2.5-flash"] {
            let (protocol, endpoint, selected) = select(&profile, model);
            assert_eq!(protocol, DecisionProtocol::GeminiGenerateContent);
            assert_eq!(
                endpoint,
                format!("https://one.invalid/v1/models/{model}:generateContent")
            );
            assert_eq!(selected, model);
        }
        for field in ["principal", "workspace"] {
            let mut document = serde_json::to_value(&profile).unwrap();
            document[field] = "not-a-profile-field".into();
            assert!(serde_json::from_value::<ProviderProfile>(document).is_err());
        }
    }

    #[test]
    fn profiles_round_trip_in_deterministic_id_order_without_secret_fields() {
        let directory = TempDir::new();
        let path = directory.path().join("rejentt/provider-profiles.json");
        save_provider_profiles(
            &path,
            &[
                compatible_profile("zeta", "https://z.example/v1/chat/completions"),
                compatible_profile("alpha", "https://a.example/v1/chat/completions"),
            ],
        )
        .unwrap();
        let profiles = load_provider_profiles(&path).unwrap();
        assert_eq!(profiles[0].id, "alpha");
        assert_eq!(profiles[1].id, "zeta");
        let file = fs::read_to_string(path).unwrap();
        assert!(!file.contains("api_key"));
        assert!(!file.contains("secret"));
    }

    #[test]
    fn rejects_unknown_fields_duplicate_ids_and_untrusted_endpoints() {
        let directory = TempDir::new();
        let path = directory.path().join("rejentt/provider-profiles.json");
        save_provider_profiles(
            &path,
            &[
                compatible_profile("alpha", "https://a.example/v1/chat/completions"),
                compatible_profile("alpha", "https://b.example/v1/chat/completions"),
            ],
        )
        .unwrap_err();
        write_private_file(
            &path,
            br#"{"version":1,"profiles":[],"arbitrary_headers":{}}"#,
            "provider profiles",
        )
        .unwrap();
        let error = load_provider_profiles(&path).unwrap_err();
        assert!(matches!(
            &error,
            ProviderProfilesLoadError::InvalidJson(error_path) if error_path == &path
        ));
        assert_eq!(
            error.to_string(),
            format!(
                "provider profiles '{}' is invalid JSON or has unsupported fields",
                path.display()
            )
        );
        assert!(validate_profile(&compatible_profile(
            "unsafe",
            "https://user:pass@example.invalid/v1/chat/completions"
        ))
        .is_err());
        assert!(validate_profile(&compatible_profile(
            "unsafe",
            "https://example.invalid/v1/chat/completions?key=secret"
        ))
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn provider_profile_io_errors_preserve_the_source() {
        let directory = TempDir::new();
        let regular_file = directory.path().join("not-a-directory");
        fs::write(&regular_file, b"file").unwrap();
        let path = regular_file.join("provider-profiles.json");

        let error = load_provider_profiles(&path).unwrap_err();
        assert!(matches!(
            &error,
            ProviderProfilesLoadError::Io {
                action: SettingsIoAction::Inspect,
                path: error_path,
                source,
            } if error_path == &path && source.kind() == io::ErrorKind::NotADirectory
        ));
        assert!(std::error::Error::source(&error).is_some());
        assert_eq!(
            error.to_string(),
            format!(
                "cannot inspect provider profiles '{}': {}",
                path.display(),
                io::ErrorKind::NotADirectory
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn provider_profile_parent_inspection_errors_preserve_the_source() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new();
        let actual_directory = directory.path().join("actual");
        fs::create_dir(&actual_directory).unwrap();
        let actual_path = actual_directory.join("provider-profiles.json");
        save_provider_profiles(
            &actual_path,
            &[compatible_profile(
                "test",
                "https://test.example/v1/chat/completions",
            )],
        )
        .unwrap();
        let parent_alias = directory.path().join("alias");
        symlink(&actual_directory, &parent_alias).unwrap();
        let path = parent_alias.join("provider-profiles.json");

        let error = load_provider_profiles(&path).unwrap_err();
        assert!(matches!(
            &error,
            ProviderProfilesLoadError::Permissions(PrivatePermissionsError::Io {
                action: "cannot inspect user configuration directory",
                path: error_path,
                ..
            }) if error_path == &parent_alias
        ));
        let permission_source = std::error::Error::source(&error).unwrap();
        assert!(std::error::Error::source(permission_source)
            .unwrap()
            .downcast_ref::<io::Error>()
            .is_some());
    }

    #[test]
    fn provider_profile_load_errors_classify_invalid_and_bounded_inputs() {
        let directory = TempDir::new();
        let missing_path = directory.path().join("missing.json");
        assert!(load_provider_profiles(&missing_path).unwrap().is_empty());

        let directory_path = directory.path().join("profiles-directory");
        fs::create_dir(&directory_path).unwrap();
        assert!(matches!(
            load_provider_profiles(&directory_path),
            Err(ProviderProfilesLoadError::NotRegularFile(error_path))
                if error_path == directory_path
        ));

        let oversized_path = directory.path().join("oversized.json");
        write_private_file(
            &oversized_path,
            &vec![b' '; MAX_PROVIDER_PROFILE_BYTES as usize + 1],
            "provider profiles",
        )
        .unwrap();
        assert!(matches!(
            load_provider_profiles(&oversized_path),
            Err(ProviderProfilesLoadError::TooLarge(error_path))
                if error_path == oversized_path
        ));

        let version_path = directory.path().join("unsupported-version.json");
        write_private_file(
            &version_path,
            br#"{"version":2,"profiles":[]}"#,
            "provider profiles",
        )
        .unwrap();
        assert!(matches!(
            load_provider_profiles(&version_path),
            Err(ProviderProfilesLoadError::UnsupportedVersion(error_path))
                if error_path == version_path
        ));

        let invalid_profile_path = directory.path().join("invalid-profile.json");
        let invalid_profile = compatible_profile(
            "invalid",
            "https://user:pass@example.invalid/v1/chat/completions",
        );
        let bytes = serde_json::to_vec(&ProviderProfileDocument {
            version: 1,
            profiles: vec![invalid_profile],
        })
        .unwrap();
        write_private_file(&invalid_profile_path, &bytes, "provider profiles").unwrap();
        assert!(matches!(
            load_provider_profiles(&invalid_profile_path),
            Err(ProviderProfilesLoadError::InvalidProfile(error_path))
                if error_path == invalid_profile_path
        ));
    }

    #[test]
    fn profile_lifecycle_adds_replaces_disables_enables_and_removes_last_secret() {
        let directory = TempDir::new();
        let profile_path = directory.path().join("rejentt/provider-profiles.json");
        let credential_path = directory.path().join("rejentt/credentials.json");
        let first = compatible_profile("mock", "https://first.example/v1/chat/completions");
        add_profile(&profile_path, first.clone()).unwrap();
        assert!(add_profile(&profile_path, first.clone()).is_err());
        let replaced = compatible_profile("mock", "https://second.example/v1/chat/completions");
        replace_profile(&profile_path, replaced.clone()).unwrap();
        assert_eq!(load_provider_profiles(&profile_path).unwrap(), [replaced]);
        set_profile_enabled(&profile_path, "mock", false).unwrap();
        assert!(
            selected_profile(&load_provider_profiles(&profile_path).unwrap(), "mock", "m").is_err()
        );
        set_profile_enabled(&profile_path, "mock", true).unwrap();

        let mut credentials = CredentialStore::empty();
        credentials.insert(&credential_name("mock"), "test-api-key".to_owned());
        save_credentials(&credential_path, &mut credentials).unwrap();
        remove_profile(&profile_path, &credential_path, "mock").unwrap();
        assert!(load_provider_profiles(&profile_path).unwrap().is_empty());
        assert!(!credential_path.exists());
    }

    #[test]
    fn profile_environment_name_is_derived_from_canonical_id() {
        assert_eq!(
            credential_name("my-provider2"),
            "REJENTT_PROVIDER_MY_PROVIDER2_API_KEY"
        );
        assert!(validate_profile(&compatible_profile(
            "openai",
            "https://example.invalid/v1/chat/completions"
        ))
        .is_err());
    }
}
