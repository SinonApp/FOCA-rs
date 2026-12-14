#!/usr/bin/env bash
# Builds static Leptonica + Tesseract (LSTM engine only) for one Rust target triple.
#
#   scripts/build-tesseract.sh <rust-target> <prefix>
#
# Result: <prefix>/lib/libleptonica.a and <prefix>/lib/libtesseract.a, plus <prefix>/.stamp.
# Nothing prebuilt is committed: crates/foca-ocr/build.rs calls this script and caches the
# output under the cargo target dir. Sources are downloaded once and checked against the
# pinned SHA-256 below; set FOCA_OCR_SRC_DIR to a directory that already holds the two
# tarballs for an offline build (F-Droid srclibs, CI caches).
#
# Features are kept minimal: no image codecs in Leptonica (the app feeds raw pixels), no curl,
# no libarchive, no OpenMP, no OpenCL, no training tools, no legacy OCR engine.
#
# Needs cmake (3.18+) and a C/C++ compiler; Android targets need the NDK (ANDROID_NDK_HOME,
# NDK_HOME or ANDROID_NDK_ROOT).
set -euo pipefail

TESS_VER=5.5.5
TESS_SHA=b02cf6f37cfc95be5bf7e4b2d39e51997b1ac41f7beb4e2bd16777bb67561c79
TESS_URL="https://github.com/tesseract-ocr/tesseract/archive/refs/tags/${TESS_VER}.tar.gz"
LEPT_VER=1.87.0
LEPT_SHA=c73363397f96eb1295602bf44d708a994ad42046c791bf03ea0505d829bdb6a7
LEPT_URL="https://github.com/DanBloomberg/leptonica/releases/download/${LEPT_VER}/leptonica-${LEPT_VER}.tar.gz"
ANDROID_API=24

target=${1:?usage: build-tesseract.sh <rust-target> <prefix>}
prefix=${2:?usage: build-tesseract.sh <rust-target> <prefix>}
jobs=${FOCA_OCR_JOBS:-2}
stamp="tesseract-${TESS_VER} leptonica-${LEPT_VER} ${target} r3"

if [[ -f "$prefix/.stamp" && "$(cat "$prefix/.stamp")" == "$stamp" ]]; then
  echo "build-tesseract: up to date in $prefix"
  exit 0
fi

# Fail early and clearly (before any download) when the build tools are missing.
if ! command -v cmake >/dev/null; then
  echo "build-tesseract: cmake not found. Install cmake 3.18+ (apt-get install cmake ninja-build)," >&2
  echo "  or set FOCA_OCR_PREFIX to a directory with lib/libtesseract.a and lib/libleptonica.a" >&2
  echo "  to reuse an existing build. Without either, foca-ocr builds with OCR unavailable." >&2
  exit 3
fi

work="$prefix/work"
src_cache=${FOCA_OCR_SRC_DIR:-$prefix/../src}
mkdir -p "$work" "$src_cache" "$prefix/lib"

# Parallel builds share the source cache: one downloader at a time, unpredictable temp names, and
# an archive only gets its final name after the checksum matched.
# A read-only offline cache (FOCA_OCR_SRC_DIR) cannot hold the lock file and needs no download.
if { exec 9>"$src_cache/.fetch.lock"; } 2>/dev/null; then
  flock 9
fi
fetch() { # url sha file
  local url=$1 sha=$2 file="$src_cache/$3" part got
  if [[ -f "$file" ]]; then
    got=$(sha256sum "$file" | cut -d' ' -f1)
    [[ "$got" == "$sha" ]] && return 0
    echo "build-tesseract: cached $file has sha256 $got, downloading again" >&2
  fi
  echo "build-tesseract: downloading $url"
  part=$(mktemp "$src_cache/.$3.XXXXXX")
  if ! curl -fsSL --retry 3 -o "$part" "$url"; then
    rm -f "$part"
    exit 1
  fi
  got=$(sha256sum "$part" | cut -d' ' -f1)
  if [[ "$got" != "$sha" ]]; then
    echo "build-tesseract: sha256 mismatch for $url: $got" >&2
    rm -f "$part"
    exit 1
  fi
  mv -f "$part" "$file"
}

fetch "$TESS_URL" "$TESS_SHA" "tesseract-${TESS_VER}.tar.gz"
fetch "$LEPT_URL" "$LEPT_SHA" "leptonica-${LEPT_VER}.tar.gz"
exec 9>&-

rm -rf "$work/src" && mkdir -p "$work/src"
tar -xzf "$src_cache/tesseract-${TESS_VER}.tar.gz" -C "$work/src"
tar -xzf "$src_cache/leptonica-${LEPT_VER}.tar.gz" -C "$work/src"

common=(-DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  -DCMAKE_INSTALL_PREFIX="$work/install" -DCMAKE_INSTALL_LIBDIR=lib)
if command -v ninja >/dev/null; then common+=(-G Ninja); fi

case "$target" in
  aarch64-linux-android | x86_64-linux-android)
    ndk=${ANDROID_NDK_HOME:-${NDK_HOME:-${ANDROID_NDK_ROOT:-}}}
    [[ -d "$ndk" ]] || { echo "build-tesseract: NDK not found (set ANDROID_NDK_HOME)" >&2; exit 1; }
    case "$target" in
      aarch64-*) abi=arm64-v8a ;;
      x86_64-*) abi=x86_64 ;;
    esac
    common+=(-DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake"
      -DANDROID_ABI="$abi" -DANDROID_PLATFORM="android-$ANDROID_API" -DANDROID_STL=c++_static)
    ;;
  x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu) ;;
  *)
    echo "build-tesseract: unsupported target $target" >&2
    exit 1
    ;;
esac

# Release (-O3) keeps the LSTM loops fast; section flags let the final link drop unused code.
cflags="-ffunction-sections -fdata-sections"

lept_src="$work/src/leptonica-${LEPT_VER}"
cmake -S "$lept_src" -B "$work/build-lept" "${common[@]}" \
  -DCMAKE_C_FLAGS="$cflags" \
  -DBUILD_PROG=OFF -DSW_BUILD=OFF -DENABLE_ZLIB=OFF -DENABLE_PNG=OFF -DENABLE_GIF=OFF \
  -DENABLE_JPEG=OFF -DENABLE_TIFF=OFF -DENABLE_WEBP=OFF -DENABLE_OPENJPEG=OFF
cmake --build "$work/build-lept" -j "$jobs"
cmake --install "$work/build-lept"

tess_src="$work/src/tesseract-${TESS_VER}"
# The NDK cpu-features shim is only used for NEON detection on 32-bit ARM (not supported here);
# 64-bit targets use getauxval/cpuid, so drop the hard requirement.
sed -i '/find_package(CpuFeaturesNdkCompat REQUIRED)/,/CpuFeatures::ndk_compat)/d' "$tess_src/CMakeLists.txt"
cmake -S "$tess_src" -B "$work/build-tess" "${common[@]}" \
  -DCMAKE_C_FLAGS="$cflags" -DCMAKE_CXX_FLAGS="$cflags" \
  -DCMAKE_PREFIX_PATH="$work/install" -DLeptonica_DIR="$work/install/lib/cmake/leptonica" \
  -DBUILD_TRAINING_TOOLS=OFF -DBUILD_TESTS=OFF -DGRAPHICS_DISABLED=ON -DDISABLED_LEGACY_ENGINE=ON \
  -DOPENMP_BUILD=OFF -DENABLE_OPENCL=OFF -DDISABLE_ARCHIVE=ON -DDISABLE_CURL=ON -DDISABLE_TIFF=ON \
  -DSW_BUILD=OFF -DENABLE_LTO=OFF -DINSTALL_CONFIGS=OFF -DUSE_SYSTEM_ICU=OFF \
  -DLEPT_TIFF_RESULT=1
cmake --build "$work/build-tess" -j "$jobs" --target libtesseract

cp "$work/install/lib/libleptonica.a" "$prefix/lib/"
find "$work/build-tess" -maxdepth 2 -name 'libtesseract*.a' -exec cp {} "$prefix/lib/libtesseract.a" \;
[[ -f "$prefix/lib/libtesseract.a" ]] || { echo "build-tesseract: libtesseract.a not produced" >&2; exit 1; }
rm -rf "$work"
echo "$stamp" >"$prefix/.stamp"
echo "build-tesseract: done in $prefix"
