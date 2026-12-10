use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_versions_env(repo_root: &Path) -> (String, String) {
    let env_path = repo_root.join("scripts/versions.env");
    let contents = fs::read_to_string(&env_path).unwrap_or_else(|e| {
        panic!("failed to read {}: {e}", env_path.display());
    });

    let mut version = None;
    let mut sha256 = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "SLANG_VERSION" => version = Some(val),
                "SLANG_SHA256" => sha256 = Some(val),
                _ => {}
            }
        }
    }

    let version = version.expect("SLANG_VERSION missing from scripts/versions.env");
    let sha256 = sha256.expect("SLANG_SHA256 missing from scripts/versions.env");
    (version, sha256)
}

fn resolve_slang_prefix(repo_root: &Path) -> PathBuf {
    println!("cargo:rerun-if-env-changed=VERICORE_SLANG_PREFIX");
    println!("cargo:rerun-if-env-changed=VERICORE_SLANG_CACHE_DIR");

    if let Ok(prefix) = env::var("VERICORE_SLANG_PREFIX") {
        let path = PathBuf::from(prefix);
        if path.join("lib/libsvlang.a").is_file() {
            return path;
        }
        panic!(
            "VERICORE_SLANG_PREFIX={} does not contain lib/libsvlang.a",
            path.display()
        );
    }

    let (version, sha256) = parse_versions_env(repo_root);
    let short_sha: String = sha256.chars().take(12).collect();
    let cache_base = env::var("VERICORE_SLANG_CACHE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| repo_root.join(".cache/slang"));
    let prefix = cache_base
        .join(format!("{version}-{short_sha}"))
        .join("install");

    if !prefix.join("lib/libsvlang.a").is_file() {
        let fetch_script = repo_root.join("scripts/fetch-slang.sh");
        let status = Command::new("bash")
            .arg(&fetch_script)
            .current_dir(repo_root)
            .status()
            .unwrap_or_else(|e| {
                panic!(
                    "failed to invoke {} to provision libsvlang.a: {e}",
                    fetch_script.display()
                )
            });
        if !status.success() {
            panic!(
                "scripts/fetch-slang.sh exited with status {status}; run `bash scripts/fetch-slang.sh` or set VERICORE_SLANG_PREFIX"
            );
        }
    }

    assert!(
        prefix.join("lib/libsvlang.a").is_file(),
        "libsvlang.a not found at {}",
        prefix.join("lib/libsvlang.a").display()
    );
    prefix
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("crate lives under <repo>/crates/<crate>")
        .to_path_buf();

    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("scripts/versions.env").display()
    );
    println!("cargo:rerun-if-changed=src/ffi.rs");
    println!("cargo:rerun-if-changed=cpp/bridge.hpp");
    println!("cargo:rerun-if-changed=cpp/bridge.cpp");

    let slang_prefix = resolve_slang_prefix(&repo_root);
    let slang_include = slang_prefix.join("include");
    let slang_lib = slang_prefix.join("lib");

    println!("cargo:rustc-link-search=native={}", slang_lib.display());
    println!("cargo:rustc-link-lib=static=svlang");

    cxx_build::bridge("src/ffi.rs")
        .file("cpp/bridge.cpp")
        .std("c++20")
        .include(&slang_include)
        .include("cpp")
        .compile("vericore-slang-bridge-cpp");
}
