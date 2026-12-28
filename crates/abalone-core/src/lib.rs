//! Configuration, route table, canonicalisation and the transport-independent policy core.
//!
//! The types here are the contract between the wave B tracks: the proxy builds a
//! [`policy::RequestMeta`], the core returns a [`policy::Decision`], the session crate
//! supplies a [`policy::SessionState`].

pub mod addr;
pub mod bucket;
pub mod canon;
pub mod claims;
pub mod config;
pub mod domain;
pub mod dsn;
pub mod explain;
pub mod policy;
pub mod request_limit;
pub mod route;
pub mod san;
pub mod secret;
pub mod units;
pub mod validate;

#[cfg(test)]
mod tests;
