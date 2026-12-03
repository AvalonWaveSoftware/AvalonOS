#!/usr/bin/env bash
# Source this to build rust/ offline against the Fedora 44 crate registry
# (/usr/share/cargo/registry, rust-*-devel RPMs). Never contacts crates.io.
# (sourced: does not change the caller's shell options)
_aos_rust_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../rust" && pwd)"
export CARGO_HOME="${CARGO_HOME:-$_aos_rust_root/target/cargo-home}"
mkdir -p "$CARGO_HOME"
cat > "$CARGO_HOME/config.toml" <<'CFG'
[source.crates-io]
replace-with = "fedora-registry"
[source.fedora-registry]
directory = "/usr/share/cargo/registry"
[net]
offline = true
CFG
export CARGO_NET_OFFLINE=true
