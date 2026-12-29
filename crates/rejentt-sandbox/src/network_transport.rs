//! Bounded opt-in proxy protocol framing. No network effects or authority decisions occur here.
//!
//! Protocol reference: RFC 9112 (HTTP/1.1 absolute-form) and RFC 1928 (SOCKS5).
//! A caller must use the existing pinned-route authorization before dialing.
//! Only the existing trusted scoped broker may enable either protocol.

use crate::{split_tcp_authority, TcpDestination};
use std::io::{self, Read};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 32;
const MAX_SOCKS_METHODS: usize = 32;

/// A parsed client destination, not a grant or a network effect.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportDestination {
    pub target: TcpDestination,
    pub port: NonZeroU16,
}

/// One bounded HTTP forward request ready for the already-authorized origin.
#[derive(Debug, Eq, PartialEq)]
pub struct ForwardRequest {
    pub destination: TransportDestination,
    origin_request: Vec<u8>,
}

impl ForwardRequest {
    /// Origin-form request with canonical Host and Connection: close, never proxy credentials.
    pub fn origin_request(&self) -> &[u8] {
        &self.origin_request
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn http_authority(value: &str) -> io::Result<TransportDestination> {
    // An omitted port means HTTP port 80, including a bracketed bare IPv6 authority.
    let explicit = if value.starts_with('[') {
        !value.ends_with(']')
    } else {
        value.contains(':')
    };
    let (target, port) = if explicit {
        split_tcp_authority(value).map_err(invalid)?
    } else {
        let target = if let Some(inner) = value.strip_prefix('[') {
            let inner = inner
                .strip_suffix(']')
                .ok_or_else(|| invalid("invalid bracketed authority"))?;
            if !inner.contains(':') {
                return Err(invalid("brackets require IPv6"));
            }
            inner
        } else {
            value
        };
        (
            target,
            NonZeroU16::new(80).expect("nonzero default HTTP port"),
        )
    };
    let target = TcpDestination::parse(target).map_err(invalid)?;
    Ok(TransportDestination { target, port })
}

fn canonical_host(authority: &TransportDestination) -> String {
    let host = match &authority.target {
        TcpDestination::Dns(name) => name.clone(),
        TcpDestination::Address(address) if address.is_ipv6() => format!("[{address}]"),
        TcpDestination::Address(address) => address.to_string(),
    };
    if authority.port.get() == 80 {
        host
    } else {
        format!("{host}:{}", authority.port)
    }
}

/// Parse exactly one complete HTTP/1.1 absolute-form GET or HEAD message.
///
/// This intentionally narrow mode does not accept bodies, pipelining, upgrades, connect,
/// proxy authentication or non-HTTP schemes. The received Host must match the logical URI
/// authority; it is replaced with canonical origin authority before forwarding. End-to-end
/// request headers originate only from the supplied request; no host credentials are inserted.
pub fn parse_http_forward_request(bytes: &[u8]) -> io::Result<ForwardRequest> {
    if bytes.is_empty() || bytes.len() > MAX_HEADER_BYTES || !bytes.ends_with(b"\r\n\r\n") {
        return Err(invalid("incomplete or oversized HTTP forward header"));
    }
    // The library parser accepts some compatibility line endings; require a
    // single unambiguous CRLF framing grammar at this narrow security boundary.
    if bytes.iter().enumerate().any(|(index, byte)| match byte {
        b'\r' => bytes.get(index + 1) != Some(&b'\n'),
        b'\n' => index == 0 || bytes[index - 1] != b'\r',
        _ => false,
    }) {
        return Err(invalid("HTTP forward line framing requires CRLF"));
    }
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let consumed = match request
        .parse(bytes)
        .map_err(|_| invalid("invalid HTTP forward message"))?
    {
        httparse::Status::Complete(consumed) => consumed,
        httparse::Status::Partial => return Err(invalid("incomplete HTTP forward message")),
    };
    if consumed != bytes.len() || request.version != Some(1) {
        return Err(invalid("trailing data or unsupported HTTP version"));
    }
    let method = match request.method {
        Some("GET") => "GET",
        Some("HEAD") => "HEAD",
        _ => return Err(denied("HTTP forward method is not supported")),
    };
    let absolute = request
        .path
        .and_then(|path| path.strip_prefix("http://"))
        .ok_or_else(|| invalid("HTTP forward target must be absolute HTTP URI"))?;
    if absolute.is_empty()
        || absolute.contains(['#', '\\'])
        || !absolute.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(invalid("invalid absolute HTTP target"));
    }
    let split = absolute.find(['/', '?']).unwrap_or(absolute.len());
    let destination = http_authority(&absolute[..split])?;
    let rest = &absolute[split..];
    let origin = if rest.is_empty() {
        "/".to_owned()
    } else if rest.starts_with('?') {
        format!("/{rest}")
    } else {
        rest.to_owned()
    };

    let mut host = None;
    let mut forward = Vec::with_capacity(bytes.len().min(MAX_HEADER_BYTES));
    forward.extend_from_slice(
        format!(
            "{method} {origin} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            canonical_host(&destination)
        )
        .as_bytes(),
    );
    for (index, header) in request.headers.iter().enumerate() {
        if request.headers[..index]
            .iter()
            .any(|previous| previous.name.eq_ignore_ascii_case(header.name))
        {
            return Err(invalid("duplicate HTTP forward header"));
        }
        // Explicit flags that imply a different request boundary or another transport.
        if [
            "content-length",
            "transfer-encoding",
            "expect",
            "upgrade",
            "trailer",
            "te",
            "proxy-authorization",
            "proxy-authenticate",
        ]
        .iter()
        .any(|name| header.name.eq_ignore_ascii_case(name))
        {
            return Err(denied(
                "unsupported HTTP forward framing or proxy credentials",
            ));
        }
        if !header
            .value
            .iter()
            .all(|byte| *byte == b'\t' || (b' '..=b'~').contains(byte))
        {
            return Err(invalid("unsupported HTTP header bytes"));
        }
        if header.name.eq_ignore_ascii_case("host") {
            let value =
                std::str::from_utf8(header.value).map_err(|_| invalid("invalid Host value"))?;
            host = Some(http_authority(value)?);
            continue;
        }
        if header.name.eq_ignore_ascii_case("connection")
            || header.name.eq_ignore_ascii_case("proxy-connection")
        {
            let value = std::str::from_utf8(header.value)
                .map_err(|_| invalid("invalid connection header"))?;
            if !value.split(',').all(|token| {
                token.trim().eq_ignore_ascii_case("close")
                    || token.trim().eq_ignore_ascii_case("keep-alive")
            }) {
                return Err(denied("unsupported connection-specific token"));
            }
            continue;
        }
        if header.name.eq_ignore_ascii_case("keep-alive") {
            continue;
        }
        forward.extend_from_slice(header.name.as_bytes());
        forward.extend_from_slice(b": ");
        forward.extend_from_slice(header.value);
        forward.extend_from_slice(b"\r\n");
    }
    if host.as_ref() != Some(&destination) {
        return Err(invalid("URI authority and required Host disagree"));
    }
    forward.extend_from_slice(b"\r\n");
    if forward.len() > MAX_HEADER_BYTES {
        return Err(invalid("rewritten HTTP header exceeds limit"));
    }
    Ok(ForwardRequest {
        destination,
        origin_request: forward,
    })
}

/// Read a single bounded SOCKS5 greeting. True means the peer offered no-authentication.
/// An unauthenticated greeting is not permission; only a trusted isolated listener may use it.
/// No further request or pipelined bytes are consumed.
pub fn read_socks5_no_auth_greeting(input: &mut impl Read) -> io::Result<bool> {
    let mut header = [0; 2];
    input.read_exact(&mut header)?;
    let length = usize::from(header[1]);
    if header[0] != 5 || length == 0 || length > MAX_SOCKS_METHODS {
        return Err(invalid("invalid SOCKS5 greeting"));
    }
    let mut methods = [0; MAX_SOCKS_METHODS];
    input.read_exact(&mut methods[..length])?;
    Ok(methods[..length].contains(&0))
}

/// Read exactly one SOCKS5 TCP CONNECT request; reject BIND and UDP ASSOCIATE.
/// The input must be bounded by the existing broker's header I/O deadline.
/// No socket is opened, no DNS lookup performed, and following tunnel data is not consumed.
pub fn read_socks5_tcp_destination(input: &mut impl Read) -> io::Result<TransportDestination> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    if header[0] != 5 || header[2] != 0 {
        return Err(invalid("invalid SOCKS5 request version or reserved field"));
    }
    if header[1] != 1 {
        return Err(denied("only SOCKS5 TCP CONNECT is supported"));
    }
    let target = match header[3] {
        1 => {
            let mut bytes = [0; 4];
            input.read_exact(&mut bytes)?;
            TcpDestination::Address(Ipv4Addr::from(bytes).into())
        }
        4 => {
            let mut bytes = [0; 16];
            input.read_exact(&mut bytes)?;
            TcpDestination::Address(std::net::IpAddr::from(Ipv6Addr::from(bytes)).to_canonical())
        }
        3 => {
            let mut length = [0];
            input.read_exact(&mut length)?;
            if length[0] == 0 {
                return Err(invalid("empty SOCKS5 DNS authority"));
            }
            let mut name = [0; 255];
            let len = usize::from(length[0]);
            input.read_exact(&mut name[..len])?;
            let name = std::str::from_utf8(&name[..len])
                .map_err(|_| invalid("invalid SOCKS5 name bytes"))?;
            let target = TcpDestination::parse(name).map_err(invalid)?;
            if !matches!(target, TcpDestination::Dns(_)) {
                return Err(invalid("SOCKS5 literal requires address form"));
            }
            target
        }
        _ => return Err(invalid("unsupported SOCKS5 address type")),
    };
    let mut port = [0; 2];
    input.read_exact(&mut port)?;
    let port =
        NonZeroU16::new(u16::from_be_bytes(port)).ok_or_else(|| invalid("zero SOCKS5 TCP port"))?;
    Ok(TransportDestination { target, port })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn http_absolute_form_rewritten_with_canonical_host_and_close() {
        let parsed=parse_http_forward_request(b"GET http://EXAMPLE.COM:8080/path?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nConnection: keep-alive\r\nProxy-Connection: Keep-Alive\r\nAccept: text/plain\r\n\r\n").unwrap();
        assert_eq!(
            parsed.destination,
            TransportDestination {
                target: TcpDestination::Dns("example.com".into()),
                port: NonZeroU16::new(8080).unwrap()
            }
        );
        assert_eq!(parsed.origin_request(),b"GET /path?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nConnection: close\r\nAccept: text/plain\r\n\r\n");
        let parsed =
            parse_http_forward_request(b"HEAD http://[::1]?q=1 HTTP/1.1\r\nHost: [::1]:80\r\n\r\n")
                .unwrap();
        assert_eq!(
            parsed.origin_request(),
            b"HEAD /?q=1 HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn http_rejects_smuggling_mismatch_and_unsupported_boundary() {
        for value in [
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: evil.example.com\r\n\r\n",
            "GET http://example.com:81/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: private\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            "GET http://user@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://example.com/#fragment HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://0x7f.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\nHost: example.com\n\n",
            "GET http://example.com/ HTTP/1.1\nHost: example.com\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n X: continuation\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\nGET http://other.example.com/ HTTP/1.1\r\nHost: other.example.com\r\n\r\n",
            "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ] {assert!(parse_http_forward_request(value.as_bytes()).is_err(),"{value:?}");}
        let oversized = format!(
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX: {}\r\n\r\n",
            "x".repeat(MAX_HEADER_BYTES)
        );
        assert!(parse_http_forward_request(oversized.as_bytes()).is_err());
        let many = (0..MAX_HEADERS)
            .map(|index| format!("X-{index}: 1\r\n"))
            .collect::<String>();
        assert!(parse_http_forward_request(
            format!("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{many}\r\n")
                .as_bytes()
        )
        .is_err());
    }

    #[test]
    fn socks_exact_frames_preserve_unconsumed_tunnel_data() {
        let mut input = Cursor::new([5, 2, 2, 0, 5, 1, 0, 1, 8, 8, 8, 8, 1, 187, b'x']);
        assert!(read_socks5_no_auth_greeting(&mut input).unwrap());
        let target = read_socks5_tcp_destination(&mut input).unwrap();
        assert_eq!(
            target,
            TransportDestination {
                target: TcpDestination::Address("8.8.8.8".parse().unwrap()),
                port: NonZeroU16::new(443).unwrap()
            }
        );
        let mut trailing = [0];
        input.read_exact(&mut trailing).unwrap();
        assert_eq!(trailing, [b'x']);
        let mut domain = vec![5, 1, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            read_socks5_tcp_destination(&mut Cursor::new(domain))
                .unwrap()
                .target,
            TcpDestination::Dns("example.com".into())
        );
        let mut v6 = vec![5, 1, 0, 4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&80u16.to_be_bytes());
        assert_eq!(
            read_socks5_tcp_destination(&mut Cursor::new(v6))
                .unwrap()
                .target,
            TcpDestination::Address(Ipv6Addr::LOCALHOST.into())
        );
    }

    #[test]
    fn socks_fragmented_reader_consumes_only_exact_frame_and_rejects_truncation() {
        struct Fragmented(Cursor<Vec<u8>>);
        impl Read for Fragmented {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let max = buffer.len().min(1);
                self.0.read(&mut buffer[..max])
            }
        }
        let mut bytes = vec![5, 1, 0, 5, 1, 0, 3, 11];
        bytes.extend_from_slice(b"example.com");
        bytes.extend_from_slice(&443u16.to_be_bytes());
        bytes.extend_from_slice(b"payload");
        let mut input = Fragmented(Cursor::new(bytes));
        assert!(read_socks5_no_auth_greeting(&mut input).unwrap());
        assert_eq!(
            read_socks5_tcp_destination(&mut input).unwrap().target,
            TcpDestination::Dns("example.com".into())
        );
        let mut tail = Vec::new();
        input.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"payload");
        let mut input = Fragmented(Cursor::new(vec![5, 1, 0, 3, 11, b'e', b'x']));
        assert_eq!(
            read_socks5_tcp_destination(&mut input).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn socks_rejects_bad_version_method_reserved_command_address_or_port() {
        assert!(!read_socks5_no_auth_greeting(&mut Cursor::new([5, 1, 2])).unwrap());
        for greeting in [&[4, 1, 0][..], &[5, 0], &[5, 33], &[5, 2, 0]] {
            assert!(read_socks5_no_auth_greeting(&mut Cursor::new(greeting)).is_err());
        }
        for frame in [
            &[4, 1, 0, 1, 8, 8, 8, 8, 0, 80][..],
            &[5, 2, 0, 1, 8, 8, 8, 8, 0, 80],
            &[5, 3, 0, 1, 8, 8, 8, 8, 0, 80],
            &[5, 1, 1, 1, 8, 8, 8, 8, 0, 80],
            &[5, 1, 0, 2, 8, 8, 8, 8, 0, 80],
            &[5, 1, 0, 1, 8, 8, 8, 8, 0, 0],
            &[5, 1, 0, 3, 0, 0, 80],
            &[5, 1, 0, 3, 4, b'a'],
            &[5, 1, 0, 4, 0, 0],
        ] {
            assert!(read_socks5_tcp_destination(&mut Cursor::new(frame)).is_err());
        }
        let mut literal = vec![5, 1, 0, 3, 7];
        literal.extend_from_slice(b"8.8.8.8");
        literal.extend_from_slice(&80u16.to_be_bytes());
        assert!(read_socks5_tcp_destination(&mut Cursor::new(literal)).is_err());
    }
}
