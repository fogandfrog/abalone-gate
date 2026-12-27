//! Configuration parsing and validation (configuration.md): no panic on any input, and a
//! parsed configuration can be validated, turned into a route table and explained.
#![no_main]

use abalone_core::config;
use abalone_core::explain::explain;
use abalone_core::policy::Core;
use abalone_core::validate::{ValidatedConfig, ValidationOptions, check};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(c) = config::parse(text) else {
        return;
    };
    let report = check(
        &c,
        ValidationOptions {
            debug_build: false,
            read_files: false,
        },
    );
    for issue in &report.issues {
        let _ = issue.to_string();
    }
    let hosts: Vec<String> = c.routes.iter().map(|r| r.host.clone()).collect();
    let core = Core::new(ValidatedConfig::assume_valid(c));
    let _ = abalone_core::explain::route_table(core.config().config());
    for host in hosts.iter().take(8) {
        let _ = explain(&core, "GET", &format!("https://{host}/x/"));
    }
});
