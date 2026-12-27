//! Integration tests of the transport: an in-process proxy in front of in-process
//! upstreams on 127.0.0.1, driven by hyper clients, raw sockets and raw HTTP/2 frames.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

mod harness;

mod backpressure;
mod framing;
mod h2;
mod hold;
mod hygiene;
mod limits;
mod plaintext;
mod redteam;
mod routing;
mod shutdown;
mod summary;
mod tls;
mod upgrade;
