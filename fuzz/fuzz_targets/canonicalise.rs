//! Host and path canonicalisation (routing.md §1): no panic, idempotence, and the
//! forwarded target canonicalises to the matching form used for the decision.
#![no_main]

use abalone_core::canon::{
    CanonicalHost, HostInput, canonical_host, canonical_target, is_canonical_host_name,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    if selector & 1 == 0 {
        if let Ok(t) = canonical_target(rest, 8192) {
            let forwarded = t.forwarded();
            let again = canonical_target(forwarded.as_bytes(), 8192)
                .expect("a canonical target canonicalises again");
            assert_eq!(again, t);
            assert!(t.path.starts_with('/'));
            assert!(!t.matching_path.split('/').any(|s| s == "." || s == ".."));
            assert!(!t.path.contains("//"));
            assert!(t.path.is_ascii());
        }
    } else {
        // Split the rest into a Host header and an HTTP/2 :authority at the first 0.
        let (a, b) = match rest.iter().position(|&x| x == 0) {
            Some(i) => (&rest[..i], Some(&rest[i + 1..])),
            None => (rest, None),
        };
        let hosts = [a];
        let input = HostInput {
            host_headers: &hosts,
            authority: b,
            absolute_form_authority: None,
            is_http2: b.is_some() && selector & 2 == 0,
            external_port: 443,
        };
        if let Ok(CanonicalHost::Name(n)) = canonical_host(&input) {
            assert!(is_canonical_host_name(&n));
            let again = [n.as_bytes()];
            let again = canonical_host(&HostInput {
                host_headers: &again,
                authority: None,
                absolute_form_authority: None,
                is_http2: false,
                external_port: 443,
            });
            assert_eq!(again, Ok(CanonicalHost::Name(n)));
        }
    }
});
