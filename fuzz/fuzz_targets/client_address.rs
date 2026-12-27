//! Client address from forwarding headers (routing.md §7): no panic; the `Forwarded`
//! parser and the right-to-left walk never return a skipped address, and an
//! untrusted peer's headers are never read.
#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use abalone_core::config::{ClientIpHeader, ExternalScheme};
use abalone_proxy::client_ip::{TrustPolicy, forwarded_for};
use http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let _ = forwarded_for(rest);
    let explicit = selector & 4 != 0;
    let policy = TrustPolicy {
        peer_cidrs: explicit.then(|| vec!["172.16.0.0/16".parse().unwrap()]),
        cidrs: vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()],
        skip_cidrs: vec!["34.120.0.0/16".parse().unwrap()],
        client_ip_header: match selector % 3 {
            0 => ClientIpHeader::XForwardedFor,
            1 => ClientIpHeader::CfConnectingIp,
            _ => ClientIpHeader::Forwarded,
        },
        proto_header: "x-forwarded-proto".to_owned(),
        external_scheme: ExternalScheme::Https,
    };
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    for value in rest.split(|&b| b == b'\n') {
        if let Ok(v) = HeaderValue::from_bytes(value) {
            let name = match selector % 3 {
                0 => "x-forwarded-for",
                1 => "cf-connecting-ip",
                _ => "forwarded",
            };
            headers.append(name, v);
        }
    }
    let untrusted = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(policy.client_address(untrusted, &headers), Ok(untrusted));
    let trusted = if explicit {
        IpAddr::V4(Ipv4Addr::new(172, 16, 2, 3))
    } else {
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))
    };
    assert!(policy.trusts(trusted));
    if let Ok(ip) = policy.client_address(trusted, &headers)
        && selector % 3 != 1
    {
        assert!(!policy.cidrs.iter().any(|c| c.contains(ip)), "{ip}");
        assert!(!policy.skip_cidrs.iter().any(|c| c.contains(ip)), "{ip}");
    }
});
