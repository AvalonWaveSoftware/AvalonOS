fn main() {
    println!("cargo:rustc-check-cfg=cfg(avalonos_test_hooks)");
    println!("cargo:rerun-if-env-changed=PROFILE");
    // `cargo test` compiles CARGO_BIN_EXE without cfg(test). That binary uses
    // the debug profile. The rpm profile inherits release, so PROFILE=release
    // and the shipped binary does not get this cfg. `%build` also does not
    // pass `--features test-hooks`.
    let profile = std::env::var("PROFILE").unwrap_or_default();
    if profile == "debug" {
        println!("cargo:rustc-cfg=avalonos_test_hooks");
    }
}
