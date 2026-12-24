// Verify the affected Rama dependency behavior through public interfaces,
// using local fixtures only; no external DNS server or system policy change.

use rama_dns::hickory::resolver::{
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    proto::{
        op::Message,
        rr::{
            RData, Record, RecordType,
            rdata::{A, AAAA, TXT},
        },
    },
};
use rama_dns::{DnsResolver, HickoryDns};
use rama_http::headers::x_robots_tag::DirectiveDateTime;
use rama_net::address::Domain;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::net::UdpSocket;

#[tokio::test]
async fn patched_resolver_preserves_absolute_name_and_typed_answers() -> anyhow::Result<()> {
    let fixture = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = fixture.local_addr()?;
    let origin = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut bytes = [0u8; 2048];
        for _ in 0..3 {
            let (size, peer) = fixture.recv_from(&mut bytes).await.unwrap();
            let request = Message::from_vec(&bytes[..size]).unwrap();
            assert_eq!(request.queries.len(), 1);
            let query = &request.queries[0];
            assert!(query.name().is_fqdn());
            assert_eq!(
                query.name().to_utf8().to_ascii_lowercase(),
                "fixture.rejentt.testing."
            );
            received.push(query.query_type());
            let data = match query.query_type() {
                RecordType::A => RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                RecordType::AAAA => RData::AAAA(AAAA("2001:db8::1".parse().unwrap())),
                RecordType::TXT => RData::TXT(
                    TXT::try_new([b"first".as_slice(), b"second".as_slice()].into_iter()).unwrap(),
                ),
                other => panic!("unexpected DNS query: {other:?}"),
            };
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.recursion_desired = request.metadata.recursion_desired;
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
            fixture
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
        received
    });
    let mut connection = ConnectionConfig::udp();
    connection.port = addr.port();
    let resolver = HickoryDns::builder()
        .with_config(ResolverConfig::from_parts(
            None,
            vec![],
            vec![NameServerConfig::new(addr.ip(), true, vec![connection])],
        ))
        .build();
    let domain: Domain = "fixture.rejentt.testing".parse()?;
    tokio::time::timeout(Duration::from_secs(10), async {
        assert_eq!(
            resolver.ipv4_lookup(domain.clone()).await.unwrap(),
            [Ipv4Addr::new(192, 0, 2, 1)]
        );
        assert_eq!(
            resolver.ipv6_lookup(domain.clone()).await.unwrap(),
            ["2001:db8::1".parse::<Ipv6Addr>().unwrap()]
        );
        assert_eq!(
            resolver.txt_lookup(domain).await.unwrap(),
            [b"first".to_vec(), b"second".to_vec()]
        );
        assert_eq!(
            origin.await.unwrap(),
            [RecordType::A, RecordType::AAAA, RecordType::TXT]
        );
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn invalid_explicit_dns_configuration_fails_closed() -> anyhow::Result<()> {
    let resolver = HickoryDns::builder()
        .with_config(ResolverConfig::from_name_servers(vec![]))
        .build();
    let domain: Domain = "fixture.rejentt.testing".parse()?;
    let result = tokio::time::timeout(Duration::from_secs(2), resolver.ipv4_lookup(domain)).await?;
    assert!(
        result.is_err(),
        "empty DNS configuration unexpectedly granted lookup"
    );
    Ok(())
}

#[test]
fn patched_header_dates_preserve_formats_and_reject_invalid_calendar_values() {
    let value: DirectiveDateTime = "2025-02-02T14:30:00.123456789Z".parse().unwrap();
    assert_eq!(
        value.with_format_rfc3339().to_string(),
        "2025-02-02T14:30:00.123456789+00:00"
    );
    let value = DirectiveDateTime::try_new_ymd_and_hms(2025, 2, 2, 14, 30, 0).unwrap();
    assert_eq!(
        value.with_format_rfc2822().to_string(),
        "Sun, 2 Feb 2025 14:30:00 +0000"
    );
    assert_eq!(
        DirectiveDateTime::try_new_ymd_and_hms(2025, 2, 2, 14, 30, 0)
            .unwrap()
            .with_format_rfc855()
            .to_string(),
        "Sunday, 02-Feb-25 14:30:00 GMT"
    );
    assert!(DirectiveDateTime::try_new_ymd_and_hms(2025, 2, 30, 0, 0, 0).is_err());
    assert!(DirectiveDateTime::try_new_ymd_and_hms(2025, 2, 2, 25, 0, 0).is_err());
    assert!("2025-02-30T00:00:00Z".parse::<DirectiveDateTime>().is_err());
}
