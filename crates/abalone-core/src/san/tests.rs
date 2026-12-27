//! Typed client certificate names (configuration.md §2.9.2 `client_cert_subjects`).

use super::*;

#[test]
fn entries_are_typed_by_form() {
    for (entry, want) in [
        (
            "spiffe://cluster.local/ns/wiki/sa/wiki",
            Some(San::Uri("spiffe://cluster.local/ns/wiki/sa/wiki".into())),
        ),
        (
            "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66",
            Some(San::Uri(
                "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66".into(),
            )),
        ),
        (
            "https://user@[2001:db8::1]:8443/a%20b?x=1/2",
            Some(San::Uri(
                "https://user@[2001:db8::1]:8443/a%20b?x=1/2".into(),
            )),
        ),
        // A host name followed by a port has a scheme: it is a URI, never a DNS name.
        (
            "admin.example.com:443",
            Some(San::Uri("admin.example.com:443".into())),
        ),
        ("wiki.apps.svc", Some(San::Dns("wiki.apps.svc".into()))),
        // Case is kept: comparison is exact.
        ("Wiki.Apps.svc", Some(San::Dns("Wiki.Apps.svc".into()))),
        ("localhost", Some(San::Dns("localhost".into()))),
        ("a-1.b2", Some(San::Dns("a-1.b2".into()))),
    ] {
        assert_eq!(San::subject(entry), want, "{entry}");
    }
}

#[test]
fn entries_that_are_neither_are_refused() {
    let long_label = format!("{}.example", "a".repeat(64));
    let long_name = format!(
        "{}.example",
        std::iter::repeat_n("a".repeat(63), 4)
            .collect::<Vec<_>>()
            .join(".")
    );
    for entry in [
        "",
        " ",
        "admin example.com",
        "*.example.com",
        "example.com.",
        ".example.com",
        "a..example.com",
        "-a.example.com",
        "a-.example.com",
        "under_score.example.com",
        "10.0.0.1",
        "example.123",
        "example.0x1f",
        "bücher.example",
        long_label.as_str(),
        long_name.as_str(),
        // Not absolute URIs: no scheme, a bad scheme, a fragment, bad escapes, spaces,
        // non-ASCII, an IP literal that is not IPv6.
        "//example.com/path",
        "1spiffe://example.com",
        "sp iffe://example.com",
        "spiffe://example.com/a#b",
        "spiffe://example.com/a%2",
        "spiffe://example.com/a%zz",
        "spiffe://example.com/a b",
        "spiffe://exämple.com/a",
        "spiffe://[192.0.2.1]/a",
        "spiffe://[v1.x]/a",
        "spiffe://[2001:db8::1/a",
        "spiffe://[2001:db8::1]x/a",
        "spiffe://example.com:44a/a",
        "spiffe://a@b@example.com/a",
        "spiffe://exa<mple.com/a",
    ] {
        assert_eq!(San::subject(entry), None, "{entry:?}");
    }
}

#[test]
fn sans_keep_their_type() {
    // A URI SAN spelled like a DNS name is not an absolute URI: it is ignored, and in no
    // case becomes a DNS name.
    assert_eq!(San::uri("admin.example.com"), None);
    assert_eq!(
        San::uri("spiffe://example.com/a"),
        Some(San::Uri("spiffe://example.com/a".into()))
    );
    // A DNS SAN spelled like a URI is not a DNS name.
    assert_eq!(San::dns("spiffe://example.com/a"), None);
    assert_eq!(San::dns("*.example.com"), None);
    assert_eq!(
        San::dns("admin.example.com"),
        Some(San::Dns("admin.example.com".into()))
    );
    assert_ne!(
        San::Uri("admin.example.com".into()),
        San::Dns("admin.example.com".into())
    );
}
