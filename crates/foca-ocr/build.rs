//! Links Tesseract 5 + Leptonica when the `tesseract` feature is on.
//!
//! The static libraries are built from source by `scripts/build-tesseract.sh` and cached under
//! `<cargo target dir>/native/<target>` (nothing prebuilt lives in the repository). Set
//! `FOCA_OCR_PREFIX` to a directory with `lib/libtesseract.a` and `lib/libleptonica.a` to reuse
//! an existing build. Unsupported targets, a failed library build or a missing NDK build without
//! the engine (OCR reports `unavailable`) with a build warning; `FOCA_OCR_REQUIRED=1` turns that
//! into a build error for release builds that must ship OCR.

use std::path::{Path, PathBuf};
use std::process::Command;

const SUPPORTED: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-linux-android",
    "x86_64-linux-android",
];

fn main() {
    println!("cargo:rustc-check-cfg=cfg(tesseract_linked)");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=FOCA_OCR_PREFIX");
    println!("cargo:rerun-if-env-changed=FOCA_OCR_REQUIRED");
    if std::env::var_os("CARGO_FEATURE_TESSERACT").is_none() {
        return;
    }
    let target = std::env::var("TARGET").unwrap_or_default();
    if !SUPPORTED.contains(&target.as_str()) {
        skip(&format!("no Tesseract build recipe for {target}"));
        return;
    }
    match link(&target) {
        Ok(()) => println!("cargo:rustc-cfg=tesseract_linked"),
        Err(why) => skip(&why),
    }
}

/// Builds without the engine (OCR reports `unavailable`) and says so in the build output. A
/// release build that must ship OCR sets `FOCA_OCR_REQUIRED=1` to fail instead.
fn skip(why: &str) {
    if std::env::var_os("FOCA_OCR_REQUIRED").is_some_and(|v| v != "0" && !v.is_empty()) {
        panic!("foca-ocr: {why} (FOCA_OCR_REQUIRED is set)");
    }
    println!("cargo:warning=foca-ocr: {why}; built without Tesseract, OCR is unavailable");
}

/// Emits the link lines for Tesseract, Leptonica and the C++ runtime, or says why it cannot.
/// Nothing is emitted unless every piece is in place: a half-linked crate fails at link time.
fn link(target: &str) -> Result<(), String> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let script = manifest.join("../../scripts/build-tesseract.sh");
    println!("cargo:rerun-if-changed={}", script.display());
    let libs = ["libtesseract.a", "libleptonica.a"];
    let prefix = match std::env::var_os("FOCA_OCR_PREFIX") {
        Some(p) => PathBuf::from(p),
        None => {
            let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default());
            let prefix = target_root(&out).join("native").join(target);
            // the script trusts its stamp: a cache that lost a library must build again
            if libs.iter().any(|l| !prefix.join("lib").join(l).is_file()) {
                let _ = std::fs::remove_file(prefix.join(".stamp"));
            }
            let status = Command::new("bash")
                .arg(&script)
                .arg(target)
                .arg(&prefix)
                .status();
            match status {
                Ok(s) if s.success() => {}
                // Exit code 3: the script found no cmake (its message is in the build output).
                Ok(s) if s.code() == Some(3) => {
                    return Err(format!(
                        "cmake not found, cannot build Tesseract for {target}; install cmake or \
                         set FOCA_OCR_PREFIX to a directory with lib/libtesseract.a and \
                         lib/libleptonica.a"
                    ))
                }
                Ok(s) => {
                    return Err(format!(
                        "scripts/build-tesseract.sh failed for {target}: {s}"
                    ))
                }
                Err(e) => return Err(format!("cannot run scripts/build-tesseract.sh: {e}")),
            }
            prefix
        }
    };
    let lib = prefix.join("lib");
    for name in libs {
        let f = lib.join(name);
        // a removed or rebuilt library runs this script again
        println!("cargo:rerun-if-changed={}", f.display());
        if !f.is_file() {
            return Err(format!("{} is missing", f.display()));
        }
    }
    let cpp = if target.contains("android") {
        Some(android_cpp(target)?)
    } else {
        None
    };
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=tesseract");
    println!("cargo:rustc-link-lib=static=leptonica");
    match cpp {
        Some(dir) => {
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!("cargo:rustc-link-lib=static=c++_static");
            println!("cargo:rustc-link-lib=static=c++abi");
        }
        None => println!("cargo:rustc-link-lib=dylib=stdc++"),
    }
    Ok(())
}

/// Copies only libc++_static.a and libc++abi.a into OUT_DIR instead of putting the NDK sysroot
/// lib directory on the linker search path: that directory also holds static libc.a/libm.a/
/// libdl.a, which shadows the API-level libc.so/libm.so/libdl.so and crashes on Android with
/// SIGSEGV (uninitialized static bionic globals). Returns the directory with both copies.
fn android_cpp(target: &str) -> Result<PathBuf, String> {
    let dir = ndk_lib_dir(target).ok_or_else(|| {
        format!("no Android NDK with libc++_static.a for {target} (set ANDROID_NDK_HOME)")
    })?;
    let out_cpp = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default()).join("cpp");
    std::fs::create_dir_all(&out_cpp).map_err(|e| format!("{}: {e}", out_cpp.display()))?;
    for lib_name in ["libc++_static.a", "libc++abi.a"] {
        let src = dir.join(lib_name);
        std::fs::copy(&src, out_cpp.join(lib_name))
            .map_err(|e| format!("cannot copy {}: {e}", src.display()))?;
    }
    Ok(out_cpp)
}

/// `<ndk>/toolchains/llvm/prebuilt/<host>/sysroot/usr/lib/<triple>`.
fn ndk_lib_dir(target: &str) -> Option<PathBuf> {
    for v in ["ANDROID_NDK_HOME", "NDK_HOME", "ANDROID_NDK_ROOT"] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    let ndk = ["ANDROID_NDK_HOME", "NDK_HOME", "ANDROID_NDK_ROOT"]
        .iter()
        .find_map(std::env::var_os)
        .map(PathBuf::from)?;
    let prebuilt = std::fs::read_dir(ndk.join("toolchains/llvm/prebuilt"))
        .ok()?
        .flatten()
        .next()?
        .path();
    let dir = prebuilt.join("sysroot/usr/lib").join(target);
    dir.join("libc++_static.a").is_file().then_some(dir)
}

/// The cargo target directory (the one holding `CACHEDIR.TAG`) above `OUT_DIR`.
fn target_root(out: &Path) -> PathBuf {
    out.ancestors()
        .find(|p| p.join("CACHEDIR.TAG").is_file())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| out.to_path_buf())
}
