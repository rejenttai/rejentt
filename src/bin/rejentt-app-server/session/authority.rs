//! Ephemeral, host-owned local transport credentials. Neither a bearer nor
//! negotiated capabilities can alter the Runtime's captured policy.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

const MAX_ACTORS: usize = 64;
const DELEGATE_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Owner,
    Controller,
    Viewer,
}
#[derive(Clone, Copy)]
pub(super) struct Grant {
    pub role: Role,
    pub thread: Option<Uuid>,
    expires: Option<Instant>,
}
impl Grant {
    pub fn allows(self, thread: Uuid) -> bool {
        self.role == Role::Owner || self.thread == Some(thread)
    }
}
struct Inner {
    key: hmac::Key,
    owner: Uuid,
    grants: Mutex<HashMap<Uuid, Grant>>,
}
#[derive(Clone)]
pub(super) struct Authority(Arc<Inner>);
impl Authority {
    pub fn new() -> io::Result<(Self, Uuid, String)> {
        let mut bytes = zeroize::Zeroizing::new([0_u8; 32]);
        SystemRandom::new()
            .fill(bytes.as_mut())
            .map_err(|_| io::Error::other("local transport token generation failed"))?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &*bytes);
        let owner = Uuid::new_v4();
        let grant = Grant {
            role: Role::Owner,
            thread: None,
            expires: None,
        };
        let inner = Self(Arc::new(Inner {
            key,
            owner,
            grants: Mutex::new(HashMap::from([(owner, grant)])),
        }));
        let token = inner.token(owner);
        Ok((inner, owner, token))
    }
    fn token(&self, id: Uuid) -> String {
        let tag = hmac::sign(&self.0.key, id.as_bytes());
        format!("{id}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }
    pub fn authenticate(&self, token: &str) -> Option<Uuid> {
        if token.len() > 128 {
            return None;
        }
        let (id, tag) = token.split_once('.')?;
        let actor = Uuid::parse_str(id).ok()?;
        let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
        hmac::verify(&self.0.key, actor.as_bytes(), &tag).ok()?;
        self.get(actor).map(|_| actor)
    }
    pub fn get(&self, id: Uuid) -> Option<Grant> {
        let grants = self.0.grants.lock().ok()?;
        grants
            .get(&id)
            .copied()
            .filter(|grant| grant.expires.is_none_or(|d| Instant::now() < d))
    }
    pub fn grant(&self, owner: Uuid, role: Role, thread: Uuid) -> Option<(Uuid, String)> {
        if owner != self.0.owner || role == Role::Owner {
            return None;
        }
        let mut grants = self.0.grants.lock().ok()?;
        if !grants.contains_key(&owner) {
            return None;
        }
        grants.retain(|_, grant| grant.expires.is_none_or(|d| Instant::now() < d));
        if grants.len() >= MAX_ACTORS {
            return None;
        }
        let actor = Uuid::new_v4();
        grants.insert(
            actor,
            Grant {
                role,
                thread: Some(thread),
                expires: Some(Instant::now() + DELEGATE_LIFETIME),
            },
        );
        Some((actor, self.token(actor)))
    }
    pub fn revoke(&self, owner: Uuid, actor: Uuid) -> bool {
        if owner != self.0.owner || actor == owner {
            return false;
        }
        self.0.grants.lock().ok().is_some_and(|mut grants| {
            grants.contains_key(&owner) && grants.remove(&actor).is_some()
        })
    }
    pub fn revoke_thread(&self, owner: Uuid, thread: Uuid) {
        if owner != self.0.owner {
            return;
        }
        if let Ok(mut grants) = self.0.grants.lock() {
            grants.retain(|_, g| g.thread != Some(thread));
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bearer_is_host_issued_scoped_and_revoke_invalidates_reconnect() {
        let (auth, owner, token) = Authority::new().unwrap();
        assert_eq!(auth.authenticate(&token), Some(owner));
        assert!(auth.authenticate("wrong").is_none());
        let thread = Uuid::new_v4();
        let (viewer, secret) = auth.grant(owner, Role::Viewer, thread).unwrap();
        assert_eq!(auth.authenticate(&secret), Some(viewer));
        let grant = auth.get(viewer).unwrap();
        assert_eq!(grant.role, Role::Viewer);
        assert!(grant.allows(thread));
        assert!(!grant.allows(Uuid::new_v4()));
        assert!(auth.grant(viewer, Role::Controller, thread).is_none());
        assert!(!auth.revoke(viewer, owner));
        assert!(auth.revoke(owner, viewer));
        assert!(auth.authenticate(&secret).is_none());
    }
}
