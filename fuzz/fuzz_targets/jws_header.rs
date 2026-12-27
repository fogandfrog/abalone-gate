//! JOSE header decoding and the strict (duplicate-refusing) JSON parser.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = abalone_verify::fuzz_parse_header(data);
});
