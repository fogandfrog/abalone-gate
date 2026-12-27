//! The sealed-record decoder: arbitrary bytes never open (no forgery without the key) and
//! never panic; a valid seal with any single change never opens.
#![no_main]

use std::sync::OnceLock;

use abalone_core::secret::Key32;
use abalone_session::seal::parse_sealed;
use abalone_session::{RecordType, Sealed, Sealer, StoreKey, StoreKeys};
use libfuzzer_sys::fuzz_target;

fn sealer() -> &'static Sealer {
    static S: OnceLock<Sealer> = OnceLock::new();
    S.get_or_init(|| {
        let keys = StoreKeys::derive(&Key32::new([7; 32]), Some(&Key32::new([8; 32])))
            .unwrap_or_else(|_| std::process::abort());
        Sealer::new(keys)
    })
}

fuzz_target!(|data: &[u8]| {
    let s = sealer();
    let key = StoreKey(b"abalone:c:fuzz".to_vec());
    let _ = parse_sealed(data);
    for t in RecordType::ALL {
        assert!(s.open(t, &key, &Sealed(data.to_vec())).is_err());
    }
    // Round trip, then flip one byte chosen by the input.
    let Ok(sealed) = s.seal(RecordType::Hop, &key, data) else { return };
    let opened = s.open(RecordType::Hop, &key, &sealed).ok();
    assert_eq!(opened.as_deref().map(|v| v.as_slice()), Some(data));
    if let Some(first) = data.first() {
        let mut t = sealed.0.clone();
        let i = usize::from(*first) % t.len();
        t[i] ^= 0x80;
        assert!(s.open(RecordType::Hop, &key, &Sealed(t)).is_err());
    }
});
