//! Finite TCP route policy; this evaluator does not itself grant or enforce network access.

use crate::managed_connect::{canonical_dns_name, is_public_address};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;

const MAX_RULES: usize = 32;
const MAX_RULE_BYTES: usize = 300;

/// An immutable, host-selected finite TCP scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedTcpPolicy {
    rules: Vec<Rule>,
    isolated_loopback: bool,
    http_forward: bool,
    socks5_tcp: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Decision {
    Allow,
    Deny,
    AllowLocal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Target {
    Dns(String),
    Prefix(IpAddr, u8),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Rule {
    decision: Decision,
    target: Target,
    port: NonZeroU16,
}

/// Canonical endpoint authority, not a permission token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TcpDestination {
    Dns(String),
    Address(IpAddr),
}

impl TcpDestination {
    /// Parse an exact canonical IP or unambiguous ASCII DNS name.
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        if let Ok(ip) = input.parse::<IpAddr>() {
            if ip.to_string() != input {
                return Err("IP literal must use canonical notation");
            }
            return Ok(Self::Address(ip.to_canonical()));
        }
        let name = canonical_dns_name(input).map_err(|_| "invalid DNS or IP authority")?;
        if name.split('.').all(|label| {
            label.bytes().all(|b| b.is_ascii_digit())
                || label.strip_prefix("0x").is_some_and(|hex| {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                })
        }) || !name
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            return Err("ambiguous DNS or numeric authority");
        }
        Ok(Self::Dns(name))
    }
}

/// Parse exact authority and port, including bracketed IPv6 or IPv6 CIDR.
pub fn split_tcp_authority(input: &str) -> Result<(&str, NonZeroU16), &'static str> {
    let (target, port) = if let Some(rest) = input.strip_prefix('[') {
        let (target, port) = rest.split_once("]:").ok_or("invalid IPv6 brackets")?;
        if !target.contains(':') {
            return Err("brackets require IPv6");
        }
        (target, port)
    } else {
        let (target, port) = input.rsplit_once(':').ok_or("missing port")?;
        if target.contains(':') || target.contains(['[', ']']) {
            return Err("IPv6 authority requires brackets");
        }
        (target, port)
    };
    if target.is_empty()
        || port.is_empty()
        || port.starts_with('0')
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid authority or port");
    }
    let port = port.parse::<NonZeroU16>().map_err(|_| "invalid port")?;
    Ok((target, port))
}

impl Rule {
    fn parse(input: &str) -> Result<Self, &'static str> {
        let (decision, rest) = input.split_once(':').ok_or("missing decision")?;
        let decision = match decision {
            "allow" => Decision::Allow,
            "deny" => Decision::Deny,
            "allow-local" => Decision::AllowLocal,
            _ => return Err("invalid decision"),
        };
        let (authority, port) = split_tcp_authority(rest)?;
        let target = if let Some((address, prefix)) = authority.split_once('/') {
            let raw_address = address;
            let raw_prefix = prefix;
            let address = raw_address
                .parse::<IpAddr>()
                .map_err(|_| "CIDR requires IP")?;
            let prefix = raw_prefix.parse::<u8>().map_err(|_| "invalid prefix")?;
            if raw_address != address.to_string()
                || raw_prefix != prefix.to_string()
                || address != address.to_canonical()
                || prefix > width(address)
                || truncate(address, prefix) != address
            {
                return Err("CIDR must be canonical with zero host bits");
            }
            Target::Prefix(address, prefix)
        } else {
            match TcpDestination::parse(authority)? {
                TcpDestination::Dns(name) => Target::Dns(name),
                TcpDestination::Address(ip) => Target::Prefix(ip, width(ip)),
            }
        };
        if decision == Decision::AllowLocal
            && (authority.contains('/')
                || !matches!(target, Target::Prefix(ip, prefix) if prefix == width(ip)
                && is_approved_local(ip)))
        {
            return Err("local permit requires an exact approved private or loopback IP");
        }
        Ok(Self {
            decision,
            target,
            port,
        })
    }

    fn matches(&self, target: &TcpDestination, port: u16) -> bool {
        self.port.get() == port
            && match (&self.target, target) {
                (Target::Dns(expected), TcpDestination::Dns(actual)) => expected == actual,
                (Target::Prefix(network, prefix), TcpDestination::Address(ip)) => {
                    network.is_ipv4() == ip.is_ipv4() && truncate(*ip, *prefix) == *network
                }
                _ => false,
            }
    }

    fn encode(&self) -> String {
        let decision = match self.decision {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::AllowLocal => "allow-local",
        };
        let target = match &self.target {
            Target::Dns(name) => name.clone(),
            Target::Prefix(ip, prefix) => {
                let address = if *prefix == width(*ip) {
                    ip.to_string()
                } else {
                    format!("{ip}/{prefix}")
                };
                if ip.is_ipv6() {
                    format!("[{address}]")
                } else {
                    address
                }
            }
        };
        format!("{decision}:{target}:{}", self.port)
    }
}

fn width(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}
fn truncate(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ipv4Addr::from(u32::from(ip) & mask).into()
        }
        IpAddr::V6(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Ipv6Addr::from(u128::from(ip) & mask).into()
        }
    }
}

fn is_approved_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || (ip.is_unique_local()
            // Known cloud metadata endpoints are not ordinary approved private services.
            && ip != "fd00:ec2::254".parse::<Ipv6Addr>().expect("constant IPv6")
            && ip != "fd20:ce::254".parse::<Ipv6Addr>().expect("constant IPv6"))
        }
    }
}

impl ScopedTcpPolicy {
    /// Parse bounded exact DNS/IP/CIDR permits and denies with explicit TCP ports.
    /// At least one permit is required. The independent isolated-loopback token selects
    /// private listeners; it never grants host-local network services.
    /// HTTP forward and SOCKS5 TCP are explicit independent host protocol options;
    /// neither changes destination permissions.
    pub fn parse<'a>(rules: impl IntoIterator<Item = &'a str>) -> Result<Self, &'static str> {
        let mut parsed = Vec::new();
        let mut isolated_loopback = false;
        let mut http_forward = false;
        let mut socks5_tcp = false;
        for input in rules {
            if input == "isolated-loopback" {
                if std::mem::replace(&mut isolated_loopback, true) {
                    return Err("duplicate loopback option");
                }
                continue;
            }
            if input == "http-forward" || input == "socks5-tcp" {
                let selected = if input == "http-forward" {
                    &mut http_forward
                } else {
                    &mut socks5_tcp
                };
                if std::mem::replace(selected, true) {
                    return Err("duplicate transport option");
                }
                continue;
            }
            if parsed.len() >= MAX_RULES || input.len() > MAX_RULE_BYTES {
                return Err("rule limit exceeded");
            }
            let rule = Rule::parse(input)?;
            if parsed.contains(&rule) {
                return Err("duplicate rule");
            }
            parsed.push(rule);
        }
        if !parsed.iter().any(|rule| rule.decision != Decision::Deny) {
            return Err("explicit permit required");
        }
        Ok(Self {
            rules: parsed,
            isolated_loopback,
            http_forward,
            socks5_tcp,
        })
    }

    /// Canonical serialization of the validated finite rule set.
    pub fn encoded_rules(&self) -> impl Iterator<Item = String> + '_ {
        self.rules
            .iter()
            .map(Rule::encode)
            .chain(
                self.isolated_loopback
                    .then(|| "isolated-loopback".to_owned()),
            )
            .chain(self.http_forward.then(|| "http-forward".to_owned()))
            .chain(self.socks5_tcp.then(|| "socks5-tcp".to_owned()))
    }

    /// Whether private namespace listeners are selected.
    pub fn isolated_loopback_listeners(&self) -> bool {
        self.isolated_loopback
    }

    /// Explicit host-selected protocol options; neither option grants any destination.
    pub fn http_forward_enabled(&self) -> bool {
        self.http_forward
    }

    pub fn socks5_tcp_enabled(&self) -> bool {
        self.socks5_tcp
    }

    fn matches(&self, decision: Decision, target: &TcpDestination, port: u16) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.decision == decision && rule.matches(target, port))
    }

    /// Evaluate requested authority; deny precedes any permit.
    pub fn permits_request(&self, target: &TcpDestination, port: u16) -> bool {
        !self.matches(Decision::Deny, target, port)
            && (self.matches(Decision::Allow, target, port)
                || self.matches(Decision::AllowLocal, target, port))
    }

    /// Exact names and ports that can be resolved by the trusted host.
    pub fn dns_targets(&self) -> impl Iterator<Item = (&str, u16)> + '_ {
        self.rules
            .iter()
            .filter_map(|rule| match (&rule.target, rule.decision) {
                (Target::Dns(name), Decision::Allow)
                    if self
                        .permits_request(&TcpDestination::Dns(name.clone()), rule.port.get()) =>
                {
                    Some((name.as_str(), rule.port.get()))
                }
                _ => None,
            })
    }

    /// Independently check the endpoint; names cannot inherit a local or literal permit.
    pub fn permits_endpoint(
        &self,
        request: &TcpDestination,
        endpoint: SocketAddr,
        port: u16,
    ) -> bool {
        let address = endpoint.ip().to_canonical();
        let literal = TcpDestination::Address(address);
        if endpoint.port() != port
            || !self.permits_request(request, port)
            || self.matches(Decision::Deny, &literal, port)
        {
            return false;
        }
        if let TcpDestination::Address(requested) = request {
            if *requested != address {
                return false;
            }
            if self.matches(Decision::AllowLocal, &literal, port) && is_approved_local(address) {
                return true;
            }
        }
        is_public_address(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn endpoint(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    #[test]
    fn transport_options_are_explicit_immutable_and_never_grant_a_destination() {
        let base = ScopedTcpPolicy::parse(["allow-local:127.0.0.1:80"]).unwrap();
        assert!(!base.http_forward_enabled() && !base.socks5_tcp_enabled());
        let selected =
            ScopedTcpPolicy::parse(["allow-local:127.0.0.1:80", "http-forward", "socks5-tcp"])
                .unwrap();
        assert!(selected.http_forward_enabled() && selected.socks5_tcp_enabled());
        assert_ne!(base, selected);
        let encoded = selected.encoded_rules().collect::<Vec<_>>();
        assert_eq!(
            ScopedTcpPolicy::parse(encoded.iter().map(String::as_str)).unwrap(),
            selected
        );
        let target = TcpDestination::parse("127.0.0.1").unwrap();
        assert!(selected.permits_request(&target, 80));
        assert!(!selected.permits_request(&target, 81));
        assert!(ScopedTcpPolicy::parse(["http-forward", "socks5-tcp"]).is_err());
        assert!(
            ScopedTcpPolicy::parse(["allow:example.com:80", "http-forward", "http-forward"])
                .is_err()
        );
    }

    #[test]
    fn independent_names_literals_and_deny_precedence() {
        let scope = ScopedTcpPolicy::parse([
            "allow:example.com:443",
            "allow:8.8.0.0/16:443",
            "deny:8.8.4.0/24:443",
            "allow-local:127.0.0.1:443",
        ])
        .unwrap();
        let name = TcpDestination::parse("EXAMPLE.COM.").unwrap();
        assert!(scope.permits_endpoint(&name, endpoint("8.8.8.8", 443), 443));
        assert!(!scope.permits_endpoint(&name, endpoint("8.8.4.4", 443), 443));
        assert!(!scope.permits_endpoint(&name, endpoint("127.0.0.1", 443), 443));
        assert!(!scope.permits_endpoint(&name, endpoint("8.8.8.8", 444), 443));
        let ip = TcpDestination::parse("8.8.8.8").unwrap();
        assert!(scope.permits_endpoint(&ip, endpoint("8.8.8.8", 443), 443));
        assert!(!scope.permits_endpoint(&ip, endpoint("8.8.8.9", 443), 443));
        let local = TcpDestination::parse("127.0.0.1").unwrap();
        assert!(scope.permits_endpoint(&local, endpoint("127.0.0.1", 443), 443));
        assert!(!scope.permits_request(&TcpDestination::parse("other.example.com").unwrap(), 443));
    }

    #[test]
    fn rejects_ambiguous_and_noncanonical_authority() {
        for rule in [
            "allow:0177.0.0.1:443",
            "allow:0x7f.0.0.1:443",
            "allow:127.1:443",
            "allow:example.com:0443",
            "allow:example.com:0",
            "allow:*.example.com:443",
            "allow:8.8.8.1/24:443",
            "allow:2001:4860::1:443",
            "allow-local:10.0.0.0/8:443",
            "allow-local:[fd00:ec2::254]:443",
            "allow-local:[fd20:ce::254]:443",
            "allow-local:169.254.169.254:80",
            "allow-local:168.63.129.16:80",
        ] {
            assert!(ScopedTcpPolicy::parse([rule]).is_err(), "{rule}");
        }
        assert!(ScopedTcpPolicy::parse(["deny:example.com:443"]).is_err());
    }

    #[test]
    fn canonical_round_trip_and_rule_bounds() {
        let scope = ScopedTcpPolicy::parse([
            "allow:[2001:4860::/32]:443",
            "allow:EXAMPLE.COM.:443",
            "isolated-loopback",
        ])
        .unwrap();
        let encoded = scope.encoded_rules().collect::<Vec<_>>();
        assert_eq!(
            scope,
            ScopedTcpPolicy::parse(encoded.iter().map(String::as_str)).unwrap()
        );
        assert!(scope.isolated_loopback_listeners());
        let too_many = (1..=33)
            .map(|p| format!("allow:example.com:{p}"))
            .collect::<Vec<_>>();
        assert!(ScopedTcpPolicy::parse(too_many.iter().map(String::as_str)).is_err());
        assert!(
            ScopedTcpPolicy::parse(["allow:example.com:443", "allow:EXAMPLE.COM.:443"]).is_err()
        );
    }

    #[test]
    fn denied_names_not_resolved_and_mapped_address_cannot_bypass() {
        let scope = ScopedTcpPolicy::parse([
            "allow:example.com:443",
            "deny:example.com:443",
            "allow:8.8.0.0/16:443",
            "deny:8.8.4.0/24:443",
        ])
        .unwrap();
        assert_eq!(scope.dns_targets().count(), 0);
        let ip = TcpDestination::parse("::ffff:8.8.4.4").unwrap();
        assert!(!scope.permits_endpoint(&ip, endpoint("::ffff:8.8.4.4", 443), 443));
    }
}
