//! Links Tesseract 5 + Leptonica when the `tesseract` feature is on.
//!
//! The static libraries are built from source by `scripts/build-tesseract.sh` and cached under
//! `<cargo target dir>/native/<target>` (nothing prebuilt lives in the repository). Set
//! `FOCA_OCR_PREFIX` to a directory with `lib/libtesseract.a` and `lib/libleptonica.a` to reuse
//! an existing build. Unsupported targets build without the engine (OCR reports `unavailable`).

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
    if std::env::var_os("CARGO_FEATURE_TESSERACT").is_none() {
        return;
    }
    let target = std::env::var("TARGET").unwrap_or_default();
    if !SUPPORTED.contains(&target.as_str()) {
        println!("cargo:warning=foca-ocr: no Tesseract build recipe for {target}, OCR disabled");
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let script = manifest.join("../../scripts/build-tesseract.sh");
    println!("cargo:rerun-if-changed={}", script.display());

    let prefix = match std::env::var_os("FOCA_OCR_PREFIX") {
        Some(p) => PathBuf::from(p),
        None => {
            let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default());
            let prefix = target_root(&out).join("native").join(&target);
            let status = Command::new("bash")
                .arg(&script)
                .arg(&target)
                .arg(&prefix)
                .status();
            match status {
                Ok(s) if s.success() => {}
                Ok(s) => panic!("scripts/build-tesseract.sh failed for {target}: {s}"),
                Err(e) => panic!("cannot run scripts/build-tesseract.sh: {e}"),
            }
            prefix
        }
    };
    let lib = prefix.join("lib");
    for name in ["libtesseract.a", "libleptonica.a"] {
        if !lib.join(name).is_file() {
            panic!("{} is missing", lib.join(name).display());
        }
    }
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=tesseract");
    println!("cargo:rustc-link-lib=static=leptonica");
    if target.contains("android") {
        // Copy only libc++_static.a and libc++abi.a into OUT_DIR instead of putting the NDK
        // sysroot lib directory on the linker search path: that directory also holds static
        // libc.a/libm.a/libdl.a, which shadows the API-level libc.so/libm.so/libdl.so and
        // crashes on Android with SIGSEGV (uninitialized static bionic globals).
        if let Some(dir) = ndk_lib_dir(&target) {
            let out_cpp = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default()).join("cpp");
            let _ = std::fs::create_dir_all(&out_cpp);
            for lib_name in ["libc++_static.a", "libc++abi.a"] {
                let src = dir.join(lib_name);
                let dst = out_cpp.join(lib_name);
                if src.is_file() {
                    let _ = std::fs::copy(&src, &dst);
                }
            }
            println!("cargo:rustc-link-search=native={}", out_cpp.display());
            println!("cargo:rustc-link-lib=static=c++_static");
            println!("cargo:rustc-link-lib=static=c++abi");
        }
    } else {
        println!("cargo:rustc-link-lib=dylib=stdc++");
    }
    println!("cargo:rustc-cfg=tesseract_linked");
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
