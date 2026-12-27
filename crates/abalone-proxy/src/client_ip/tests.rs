//! routing.md §7 and vectors 39–41, 89–91.

use super::*;
use http::HeaderValue;

fn policy(header: ClientIpHeader, cidrs: &[&str], skip: &[&str]) -> TrustPolicy {
    TrustPolicy {
        peer_cidrs: None,
        cidrs: cidrs.iter().map(|c| c.parse().unwrap()).collect(),
        skip_cidrs: skip.iter().map(|c| c.parse().unwrap()).collect(),
        client_ip_header: header,
        proto_header: "x-forwarded-proto".to_owned(),
        external_scheme: ExternalScheme::Https,
    }
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const PEER: &str = "10.42.0.9";

#[test]
fn shared_subnet_legacy_rejects_all_skipped() {
    let p = policy(ClientIpHeader::XForwardedFor, &["10.42.0.0/24"], &[]);
    let h = headers(&[
        ("x-forwarded-for", "10.42.0.20"),
        ("x-forwarded-proto", "https"),
    ]);
    assert_eq!(p.client_address(ip("10.42.0.10"), &h), Err(ForwardingError));
}

#[test]
fn shared_subnet_peer_is_independent_of_chain() {
    let peer = ip("10.42.0.10");
    let client = ip("10.42.0.20");
    let proto = ("x-forwarded-proto", "https");
    for (kind, name, prefix) in [
        (ClientIpHeader::XForwardedFor, "x-forwarded-for", ""),
        (ClientIpHeader::Forwarded, "forwarded", "for="),
    ] {
        let mut p = policy(kind, &[], &[]);
        p.peer_cidrs = Some(vec!["10.42.0.0/24".parse().unwrap()]);
        let chain = |ips: &[&str]| {
            let value = ips
                .iter()
                .map(|ip| format!("{prefix}{ip}"))
                .collect::<Vec<_>>()
                .join(", ");
            headers(&[(name, &value), proto])
        };
        let single = chain(&["10.42.0.20"]);
        assert_eq!(p.client_address(peer, &single), Ok(client));
        let spoof = chain(&["192.0.2.99", "10.42.0.20"]);
        assert_eq!(
            p.client_address(ip("::ffff:10.42.0.10"), &spoof),
            Ok(client)
        );
        let bad = chain(&["garbage", "10.42.0.20"]);
        assert_eq!(p.client_address(peer, &bad), Err(ForwardingError));
        assert_eq!(
            p.client_address(peer, &headers(&[proto])),
            Err(ForwardingError)
        );
        let mut wrong_scheme = single.clone();
        wrong_scheme.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(p.client_address(peer, &wrong_scheme), Err(ForwardingError));

        p.cidrs.push("10.43.0.0/24".parse().unwrap());
        p.skip_cidrs.push("10.44.0.0/24".parse().unwrap());
        let hops = chain(&["192.0.2.99", "10.42.0.20", "10.43.0.1", "10.44.0.1"]);
        assert_eq!(p.client_address(peer, &hops), Ok(client));
        let skipped = chain(&["10.43.0.1", "10.44.0.1"]);
        assert_eq!(p.client_address(peer, &skipped), Err(ForwardingError));
        for other in [ip("10.43.0.1"), ip("10.44.0.1"), ip("10.42.1.1")] {
            assert_eq!(p.client_address(other, &bad), Ok(other));
        }
        p.peer_cidrs = Some(vec![]);
        assert_eq!(
            p.client_address(ip("10.43.0.1"), &single),
            Ok(ip("10.43.0.1"))
        );
    }
}

#[test]
fn untrusted_peer_ignores_headers() {
    // Vector 39.
    let p = policy(ClientIpHeader::XForwardedFor, &["10.42.0.0/16"], &[]);
    let h = headers(&[("x-forwarded-for", "1.2.3.4")]);
    assert_eq!(
        p.client_address(ip("203.0.113.5"), &h),
        Ok(ip("203.0.113.5"))
    );
    // Garbage from an untrusted peer is not even read.
    let h = headers(&[("x-forwarded-for", "garbage")]);
    assert_eq!(
        p.client_address(ip("203.0.113.5"), &h),
        Ok(ip("203.0.113.5"))
    );
    // IPv4-mapped peers compare as IPv4.
    assert_eq!(
        p.client_address(ip("::ffff:203.0.113.5"), &h),
        Ok(ip("203.0.113.5"))
    );
}

#[test]
fn x_forwarded_for_walk() {
    let p = policy(
        ClientIpHeader::XForwardedFor,
        &["10.42.0.0/16"],
        &["34.120.0.1/32"],
    );
    let ok = |xff: &[&str]| {
        let mut pairs: Vec<(&str, &str)> = xff.iter().map(|v| ("x-forwarded-for", *v)).collect();
        pairs.push(("x-forwarded-proto", "https"));
        p.client_address(ip(PEER), &headers(&pairs))
    };
    // Vector 40.
    assert_eq!(ok(&["1.2.3.4, 10.42.0.9"]), Ok(ip("1.2.3.4")));
    // Vector 41.
    assert_eq!(ok(&["garbage"]), Err(ForwardingError));
    assert_eq!(ok(&["1.2.3.4:80"]), Err(ForwardingError));
    assert_eq!(ok(&["1.2.3.4,"]), Err(ForwardingError));
    // Vector 89.
    assert_eq!(ok(&["10.42.0.7"]), Err(ForwardingError));
    assert_eq!(ok(&[]), Err(ForwardingError));
    // Vector 90.
    assert_eq!(ok(&["203.0.113.9, 34.120.0.1"]), Ok(ip("203.0.113.9")));
    // The leftmost is never trusted beyond the walk; several headers concatenate.
    assert_eq!(
        ok(&["6.6.6.6, 203.0.113.9", "10.42.1.1"]),
        Ok(ip("203.0.113.9"))
    );
    assert_eq!(ok(&["2001:db8::1"]), Ok(ip("2001:db8::1")));
    assert_eq!(ok(&["::ffff:1.2.3.4"]), Ok(ip("1.2.3.4")));
}

#[test]
fn proto_header() {
    let p = policy(ClientIpHeader::XForwardedFor, &["10.42.0.0/16"], &[]);
    let x = ("x-forwarded-for", "1.2.3.4");
    // Vector 91.
    assert!(p.client_address(ip(PEER), &headers(&[x])).is_err());
    assert!(
        p.client_address(ip(PEER), &headers(&[x, ("x-forwarded-proto", "http")]))
            .is_err()
    );
    assert!(
        p.client_address(
            ip(PEER),
            &headers(&[
                x,
                ("x-forwarded-proto", "https"),
                ("x-forwarded-proto", "https")
            ])
        )
        .is_err()
    );
    assert!(
        p.client_address(ip(PEER), &headers(&[x, ("x-forwarded-proto", "https")]))
            .is_ok()
    );
}

#[test]
fn cf_connecting_ip() {
    let p = policy(ClientIpHeader::CfConnectingIp, &["10.42.0.0/16"], &[]);
    let proto = ("x-forwarded-proto", "https");
    let h = headers(&[("cf-connecting-ip", " 198.51.100.7 "), proto]);
    assert_eq!(p.client_address(ip(PEER), &h), Ok(ip("198.51.100.7")));
    for bad in [
        vec![proto],
        vec![("cf-connecting-ip", "1.2.3.4, 5.6.7.8"), proto],
        vec![
            ("cf-connecting-ip", "1.2.3.4"),
            ("cf-connecting-ip", "1.2.3.4"),
            proto,
        ],
        vec![("cf-connecting-ip", "nope"), proto],
    ] {
        assert!(
            p.client_address(ip(PEER), &headers(&bad)).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn forwarded_header() {
    let p = policy(ClientIpHeader::Forwarded, &["10.42.0.0/16"], &[]);
    let get = |v: &str| {
        p.client_address(
            ip(PEER),
            &headers(&[("forwarded", v), ("x-forwarded-proto", "https")]),
        )
    };
    assert_eq!(get("for=192.0.2.43"), Ok(ip("192.0.2.43")));
    assert_eq!(
        get(r#"for="[2001:db8:cafe::17]:4711";proto=https, for=10.42.0.1"#),
        Ok(ip("2001:db8:cafe::17"))
    );
    assert_eq!(get("For=\"192.0.2.43:47011\""), Ok(ip("192.0.2.43")));
    assert_eq!(
        get("for=192.0.2.43;by=203.0.113.60;proto=http;host=example.com"),
        Ok(ip("192.0.2.43"))
    );
    for bad in [
        "for=unknown",
        "for=_hidden",
        "for=\"_mdn\"",
        "by=1.2.3.4",
        "for=1.2.3.4;for=5.6.7.8",
        "for=\"[2001:db8::1]:x\"",
        "for=2001:db8::1",
        "for=\"1.2.3.4",
        "for=10.42.0.1",
        "garbage",
        "for=1.2.3.4:99999",
    ] {
        assert!(get(bad).is_err(), "{bad}");
    }
}

#[test]
fn forwarded_parser_never_panics_on_short_input() {
    for s in [
        "", "\"", "\\", "=", ";", ",", "for=\"\\", "for=\"[", "for=[::1",
    ] {
        let _ = forwarded_for(s.as_bytes());
    }
}
