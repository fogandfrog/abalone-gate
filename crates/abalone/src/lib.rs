//! Abalone Gate: wiring of the core, session, OIDC, JWT, proxy and telemetry
//! crates into one process (ADR 0003). The binary (`main.rs`) is a thin CLI over this.

pub mod admin;
pub mod app;
pub mod audit;
pub mod backend;
pub mod endpoints;
pub mod gate;
pub mod internal_tls;
pub mod load;
pub mod lookup_store;
pub mod observer;
pub mod online;
pub mod outbound;
pub mod picture;
pub mod rules;
pub mod serve;
