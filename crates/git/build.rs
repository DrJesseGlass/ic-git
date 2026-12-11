//! The site host module the git canister carries (src/site_hosts.rs,
//! docs/LARGE_SITES.md section 1): the gzipped wasm of canisters/site,
//! built before this crate (tools/build-site-host.sh), at
//! `IC_GIT_SITE_HOST_WASM` or `target/site-host/site_host.wasm.gz`. Its
//! bytes are taken as they are, so the module every site host runs is the
//! file the reproducible build exports and the `ic-git#site-host` record
//! names. Without the file the build carries none, and a site host cannot
//! be created (`site_hosts::MODULE` is empty): unit tests, and builds of
//! the other canisters, need no site host.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=IC_GIT_SITE_HOST_WASM");
    let path = match std::env::var("IC_GIT_SITE_HOST_WASM") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../target/site-host/site_host.wasm.gz"),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    let bytes = std::fs::read(&path).unwrap_or_default();
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("site_host.wasm.gz");
    std::fs::write(out, bytes).unwrap();
}
