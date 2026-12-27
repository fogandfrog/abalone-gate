//! UTS #46 canonical email domains and the last two labels of a host (rule 21).

use super::*;

#[test]
fn canonical_domain_maps_case_width_and_root_dot() {
    for (input, want) in [
        ("example.com", "example.com"),
        ("Example.COM", "example.com"),
        ("example.com.", "example.com"),
        ("EXAMPLE.com.", "example.com"),
        // Fullwidth letters and the ideographic full stop are mapped by UTS #46.
        ("ｅｘａｍｐｌｅ.com", "example.com"),
        ("example\u{3002}com", "example.com"),
        // A soft hyphen is ignored by UTS #46.
        ("exam\u{ad}ple.com", "example.com"),
        // Unicode labels become A-labels; A-labels stay as they are, lowercased.
        ("exämple.com", "xn--exmple-cua.com"),
        ("EXÄMPLE.com", "xn--exmple-cua.com"),
        ("xn--exmple-cua.com", "xn--exmple-cua.com"),
        ("XN--EXMPLE-CUA.COM", "xn--exmple-cua.com"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("公司.cn", "xn--55qx5d.cn"),
        // Nontransitional processing: ß is kept, not mapped to "ss".
        ("straße.de", "xn--strae-oqa.de"),
        ("sub.example.co.uk", "sub.example.co.uk"),
        ("a-b.example", "a-b.example"),
    ] {
        assert_eq!(canonical_domain(input).as_deref(), Some(want), "{input}");
    }
}

#[test]
fn canonical_domain_refuses_invalid_names() {
    let long_label = format!("{}.com", "a".repeat(64));
    let long_name = ["abcdefghi"; 26].join(".");
    for input in [
        "",
        ".",
        "example..com",
        ".example.com",
        "example.com..",
        "exa mple.com",
        "exa_mple.com",
        "-example.com",
        "example-.com",
        "[192.0.2.1]",
        "192.0.2.1",
        "example.com/x",
        "a@example.com",
        // Invalid Punycode in an A-label.
        "xn--a.com",
        "xn--.com",
        // Disallowed code points.
        "exa\u{0}mple.com",
        "exa\u{7f}mple.com",
        "\u{fffd}.com",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        assert_eq!(canonical_domain(input), None, "{input:?}");
    }
}

/// Lookalike domains stay distinct: UTS #46 maps case and compatibility forms, never one
/// script's letter to another's (configuration.md §2.11.1).
#[test]
fn confusable_domains_stay_distinct() {
    let latin = canonical_domain("example.com").unwrap();
    // U+0430 CYRILLIC SMALL LETTER A in place of the Latin a.
    let cyrillic = canonical_domain("ex\u{430}mple.com").unwrap();
    assert_ne!(latin, cyrillic);
    assert!(cyrillic.starts_with("xn--"), "{cyrillic}");
    // U+0131 dotless i, U+0130 dotted capital I and U+212A Kelvin sign.
    assert_ne!(canonical_domain("l\u{131}nk.com").unwrap(), "link.com");
    assert_eq!(canonical_domain("\u{212a}ey.com").unwrap(), "key.com");
    assert_ne!(canonical_domain("\u{130}nfo.com").unwrap(), "info.com");
}

#[test]
fn last_two_labels_of_names_addresses_and_single_labels() {
    for (host, want) in [
        ("example.com", "example.com"),
        ("app.example.com", "example.com"),
        ("a.b.c.example.com", "example.com"),
        // No list: a multi-label public suffix is two labels like any other.
        ("shop.co.uk", "co.uk"),
        ("a.shop.co.uk", "co.uk"),
        ("co.uk", "co.uk"),
        ("alice.github.io", "github.io"),
        // A-labels are labels like any other.
        ("www.xn--80aswg.xn--p1ai", "xn--80aswg.xn--p1ai"),
        // A single label is its own key.
        ("localhost", "localhost"),
        ("intranet", "intranet"),
        // IP addresses are compared whole, in normal form.
        ("192.0.2.1", "192.0.2.1"),
        ("10.0.2.1", "10.0.2.1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("[2001:DB8:0::1]", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        // Lowercase, without trailing dots (the auth origin's host is only lowercased).
        ("App.Example.COM", "example.com"),
        ("auth.example.com.", "example.com"),
        ("auth.example.com..", "example.com"),
        ("192.0.2.1.", "192.0.2.1"),
        ("localhost.", "localhost"),
    ] {
        assert_eq!(last_two_labels(host), want, "{host}");
    }
}

/// An address never shares its key with a name whose last two labels are its last two
/// octets.
#[test]
fn addresses_are_not_split_into_labels() {
    assert_ne!(last_two_labels("192.0.2.1"), last_two_labels("x.2.1"));
    assert_ne!(last_two_labels("192.0.2.1"), last_two_labels("2.1"));
    // A single label never equals two labels ending in it.
    assert_ne!(last_two_labels("example"), last_two_labels("app.example"));
}
