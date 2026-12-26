//! Exact saved network-rule selectors adapted from OpenAI Codex commit
//! 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0), modified by Rejentt.
//! Source: network-proxy/src/domain_matcher.rs (DomainPatternSet, normalization),
//! policy.rs (numeric_host_address, canonical_ip_for_restrictions), and
//! runtime.rs (configured_host_decision, domains_match_host_or_unscoped).
//! The execpolicy grammar still accepts exact hosts only. This is a static
//! configured-domain decision, NOT an access grant, DNS check or transport.

use crate::error::{Error, Result};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use url::Host as UrlHost;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfiguredDomainDecision {
    ExplicitDeny,
    ConfiguredAllow,
    NotAllowed,
}

#[derive(Clone, Debug)]
pub struct CompiledNetworkDomains {
    allowed: ExactDomainSet,
    denied: ExactDomainSet,
}

impl CompiledNetworkDomains {
    pub(crate) fn compile(allowed: &[String], denied: &[String]) -> Result<Self> {
        Ok(Self {
            allowed: ExactDomainSet::new(allowed)?,
            denied: ExactDomainSet::new(denied)?,
        })
    }

    /// Pinned Codex's configured-host evaluation, before DNS/address checks,
    /// review/approval, or transport enforcement. Saved command rules compile
    /// only allow/deny lists; prompt-only rules do not authorize destinations.
    pub fn configured_host_decision(&self, host: &str) -> ConfiguredDomainDecision {
        let host = normalize_host(host);
        let numeric = numeric_host_address(&host);
        if self.denied.matches_host_or_unscoped(&host)
            || numeric.is_some_and(|ip| self.denied.restricts_ip(ip))
        {
            ConfiguredDomainDecision::ExplicitDeny
        } else if self.allowed.matches_host_or_unscoped(&host) {
            ConfiguredDomainDecision::ConfiguredAllow
        } else {
            ConfiguredDomainDecision::NotAllowed
        }
    }
}

#[derive(Clone, Debug)]
struct ExactDomainSet {
    patterns: HashSet<String>,
    restricted_ip_literals: HashSet<IpAddr>,
}

impl ExactDomainSet {
    // DomainPatternSet::new specialized for the existing exact-host grammar:
    // no expansion/glob matching is necessary for these selectors.
    fn new(patterns: &[String]) -> Result<Self> {
        let mut compiled = HashSet::new();
        let mut restricted_ip_literals = HashSet::new();
        for pattern in patterns {
            let raw = pattern.trim();
            if raw.contains(['{', '}', '\\', '/'])
                || raw.chars().any(char::is_whitespace)
                || raw.contains(['*', '?'])
            {
                return Err(Error::InvalidRule(format!(
                    "unsupported network proxy domain pattern syntax: {pattern}"
                )));
            }
            // The saved-rule parser has already removed valid literal brackets.
            if raw.contains(['[', ']']) {
                return Err(Error::InvalidRule(format!(
                    "unsupported brackets in compiled network proxy domain pattern: {pattern}"
                )));
            }
            let candidate = normalize_host(raw);
            if candidate.is_empty() {
                return Err(Error::InvalidRule(
                    "network proxy domain pattern is empty".into(),
                ));
            }
            if !candidate.contains('%')
                && let Some(ip) = numeric_host_address(&candidate)
            {
                restricted_ip_literals.insert(canonical_ip_for_restrictions(ip));
            }
            compiled.insert(candidate);
        }
        Ok(Self {
            patterns: compiled,
            restricted_ip_literals,
        })
    }

    fn matches_host_or_unscoped(&self, host: &str) -> bool {
        self.patterns.contains(host)
            || unscoped_ip_literal(host).is_some_and(|ip| self.patterns.contains(ip))
    }

    // Pinned Codex exact IP restrictions cover alternate numeric spellings,
    // IPv4-mapped IPv6, and the well-known NAT64 prefix. Do not canonicalize
    // grants by numeric equivalence: a scoped rule applies only to its scope.
    fn restricts_ip(&self, ip: IpAddr) -> bool {
        self.restricted_ip_literals
            .contains(&canonical_ip_for_restrictions(ip))
    }
}

fn normalize_host(host: &str) -> String {
    let host = host.trim();
    if host.starts_with('[')
        && let Some(end) = host.find(']')
    {
        return normalize_dns_host_or_ip_literal(&host[1..end]);
    }

    // The proxy stack should typically hand us a host without a port, but be
    // defensive and strip `:port` when there is exactly one `:`.
    if host.bytes().filter(|b| *b == b':').count() == 1 {
        let host = host.split(':').next().unwrap_or_default();
        return normalize_dns_host_or_ip_literal(host);
    }

    // Avoid mangling unbracketed IPv6 literals, but strip trailing dots so fully qualified domain
    // names are treated the same as their dotless variants.
    normalize_dns_host_or_ip_literal(host)
}

fn normalize_dns_host_or_ip_literal(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if let Some(ip) = normalize_ip_literal(host) {
        return ip;
    }
    host.to_string()
}

pub(crate) fn unscoped_ip_literal(host: &str) -> Option<&str> {
    let (ip, _) = host.split_once('%')?;
    ip.parse::<IpAddr>().ok()?;
    Some(ip)
}

fn normalize_ip_literal(host: &str) -> Option<String> {
    if host.parse::<IpAddr>().is_ok() {
        return Some(host.to_string());
    }
    for delimiter in ["%25", "%"] {
        if let Some((ip, scope)) = host.split_once(delimiter)
            && ip.parse::<IpAddr>().is_ok()
        {
            return Some(format!("{ip}%{scope}"));
        }
    }
    None
}

fn numeric_host_address(host: &str) -> Option<IpAddr> {
    let host = unscoped_ip_literal(host).unwrap_or(host);
    if let Ok(ip) = host.parse() {
        return Some(ip);
    }
    if !host.as_bytes().first()?.is_ascii_digit()
        || !host
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b'x' | b'X'))
    {
        return None;
    }
    match UrlHost::parse(host).ok()? {
        UrlHost::Ipv4(ip) => Some(IpAddr::V4(ip)),
        _ => None,
    }
}

fn canonical_ip_for_restrictions(ip: IpAddr) -> IpAddr {
    // RFC 6052's well-known 64:ff9b::/96 prefix embeds IPv4 in the last 32 bits.
    if let IpAddr::V6(v6) = ip
        && v6.segments().starts_with(&[0x64, 0xff9b, 0, 0, 0, 0])
    {
        let [.., a, b, c, d] = v6.octets();
        return IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    }
    ip.to_canonical()
}
