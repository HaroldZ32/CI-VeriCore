use std::env;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SLANG_ARCHIVE: &str = "lib/libsvlang.a";

fn resolve_slang_prefix(repo_root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=VERICORE_SLANG_PREFIX");
    if let Some(prefix) = env::var_os("VERICORE_SLANG_PREFIX") {
        let path = PathBuf::from(prefix);
        if path.join(SLANG_ARCHIVE).is_file() {
            return Ok(path);
        }
        return Err(format!(
            "VERICORE_SLANG_PREFIX={} does not contain {SLANG_ARCHIVE}",
            path.display()
        )
        .into());
    }

    for key in [
        "VERICORE_SLANG_CACHE_DIR",
        "VERICORE_SLANG_TARBALL",
        "PATH",
        "CC",
        "CXX",
        "CFLAGS",
        "CXXFLAGS",
        "LDFLAGS",
        "CMAKE_TOOLCHAIN_FILE",
        "CMAKE_PREFIX_PATH",
        "CMAKE_GENERATOR_PLATFORM",
        "CMAKE_GENERATOR_TOOLSET",
        "CMAKE_GENERATOR_INSTANCE",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    if let Some(path) = env::var_os("CMAKE_TOOLCHAIN_FILE").filter(|path| !path.is_empty()) {
        println!("cargo:rerun-if-changed={}", repo_root.join(path).display());
    }

    let fetch_script = repo_root.join("scripts/fetch-slang.sh");
    let output = Command::new("bash")
        .arg(&fetch_script)
        .arg("--cargo-inputs")
        .current_dir(repo_root)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| {
            io::Error::other(format!("failed to run {}: {error}", fetch_script.display()))
        })?;
    if !output.status.success() {
        return Err(format!("{} failed with {}", fetch_script.display(), output.status).into());
    }
    let stdout = String::from_utf8(output.stdout)?;
    let mut lines = stdout.lines();
    let prefix = lines
        .next()
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .ok_or("fetch-slang.sh returned no install prefix")?;
    for path in lines {
        println!("cargo:rerun-if-changed={path}");
    }
    for path in [
        SLANG_ARCHIVE,
        ".build-stamp",
        "include/slang/analysis/AnalysisManager.h",
    ] {
        println!("cargo:rerun-if-changed={}", prefix.join(path).display());
    }
    Ok(prefix)
}

fn validate_bridge_flags(helper: &Path) -> Result<(), Box<dyn Error>> {
    let target = env::var("TARGET")?;
    let kind = if target == env::var("HOST")? {
        "HOST"
    } else {
        "TARGET"
    };
    let normalized_target = target.replace(['-', '.'], "_");
    let mut has_overrides = false;
    for base in ["CPPFLAGS", "CXXFLAGS", "CXX"] {
        for key in [
            format!("{base}_{target}"),
            format!("{base}_{normalized_target}"),
            format!("{kind}_{base}"),
            base.to_owned(),
        ] {
            println!("cargo:rerun-if-env-changed={key}");
            has_overrides |= env::var_os(key).is_some();
        }
    }
    println!("cargo:rerun-if-env-changed=CC_SHELL_ESCAPED_FLAGS");
    if has_overrides {
        let status = Command::new("python3")
            .arg(helper)
            .arg("bridge")
            .status()
            .map_err(|error| {
                io::Error::other(format!("failed to run {}: {error}", helper.display()))
            })?;
        if !status.success() {
            return Err("x86-64 C++ bridge compiler flags could not be validated".into());
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("crate must live under <repo>/crates/<crate>")?;
    let helper = repo_root.join("scripts/native-baseline.py");

    for path in [
        repo_root.join("scripts/versions.env"),
        repo_root.join("scripts/fetch-slang.sh"),
        helper.clone(),
        PathBuf::from("src/ffi.rs"),
        PathBuf::from("cpp/bridge.hpp"),
        PathBuf::from("cpp/bridge.cpp"),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    let x86_64 = env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64");
    if x86_64 {
        validate_bridge_flags(&helper)?;
    }
    let slang_prefix = resolve_slang_prefix(repo_root)?;
    let slang_include = slang_prefix.join("include");
    let slang_lib = slang_prefix.join("lib");

    println!("cargo:rustc-link-search=native={}", slang_lib.display());
    println!("cargo:rustc-link-lib=static=svlang");

    let mut build = cxx_build::bridge("src/ffi.rs");
    build
        .file("cpp/bridge.cpp")
        .std("c++20")
        .include(&slang_include)
        .include("cpp");
    if x86_64 {
        // cc can inherit CPU features from Rust flags, which are independent of this C++ baseline.
        build.inherit_rustflags(false);
        if !build.try_get_compiler()?.is_like_msvc() {
            build.flag("-march=x86-64").flag("-mtune=generic");
        }
    }
    build.try_compile("vericore-slang-bridge-cpp")?;
    Ok(())
}
