#!/usr/bin/env bash
#
# Build and package a noskscan release for macOS or Linux.
#
# Usage:
#   scripts/package.sh [--target TRIPLE] [--out DIR]
#
#   --target TRIPLE  Rust target triple to build (default: the rustc host triple).
#   --out DIR        Output directory for the tarball and checksum
#                    (default: <repo>/dist).
#
# The script is intentionally self-contained: no sudo, no network calls beyond
# what `cargo build --locked` needs, and it only ever removes its own staging
# directory. Running it twice is safe.
#
# Artifacts:
#   <out>/noskscan-<version>-<triple>.tar.gz
#   <out>/noskscan-<version>-<triple>.tar.gz.sha256
#   <out>/nosk-<version>-<triple>            (standalone executable)
#   <out>/nosk-<version>-<triple>.sha256
#
# The tarball unpacks to:
#   noskscan-<version>-<triple>/
#     bin/nosk
#     packs/{service.nosk,os.nosk,manifest.toml}
#     examples/noskscan.toml
#     README.md, README.tr.md
#     LICENSE
#     VERSION

set -euo pipefail

usage() {
    sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '==> %s\n' "$*"
}

target=""
out_dir=""
invocation_dir=$(pwd)

while (($# > 0)); do
    case "$1" in
        --target)
            (($# >= 2)) || die "--target requires a value"
            target=$2
            shift 2
            ;;
        --target=*)
            target=${1#*=}
            shift
            ;;
        --out)
            (($# >= 2)) || die "--out requires a value"
            out_dir=$2
            shift 2
            ;;
        --out=*)
            out_dir=${1#*=}
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
done

if [[ -n "$target" && ! "$target" =~ ^[A-Za-z0-9_.-]+$ ]]; then
    die "invalid target triple: $target"
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "$script_dir/.." && pwd)
cd "$repo_root"

[[ -f Cargo.toml ]] || die "not a noskscan checkout: $repo_root (missing Cargo.toml)"
[[ -f rust-toolchain.toml ]] || die "missing rust-toolchain.toml in $repo_root"

if [[ -z "$out_dir" ]]; then
    out_dir="$repo_root/dist"
elif [[ "$out_dir" != /* ]]; then
    out_dir="$invocation_dir/$out_dir"
fi
mkdir -p "$out_dir"
out_dir=$(cd -- "$out_dir" && pwd)

# --- Version: read [workspace.package] version, with cargo as a fallback. ----
version=$(awk '
    /^\[workspace\.package\]$/ { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section && $1 == "version" {
        value = $3
        gsub(/["[:space:]]/, "", value)
        print value
        exit
    }
' Cargo.toml)
if [[ -z "$version" ]]; then
    version=$(cargo pkgid -p nosk-cli 2>/dev/null | sed -n 's/.*#//p' | head -n 1 || true)
fi
[[ -n "$version" ]] || die "could not determine the workspace version from Cargo.toml"
info "version $version"

# --- Target and host triple. -------------------------------------------------
host_triple=$(rustc -vV | sed -n 's/^host: //p')
if [[ -z "$target" ]]; then
    target=$host_triple
fi
[[ -n "$target" ]] || die "could not determine the host triple from rustc -vV"
info "target $target (host $host_triple)"

# --- Build. ------------------------------------------------------------------
build_args=(build --release --locked)
if [[ "$target" != "$host_triple" ]]; then
    build_args+=(--target "$target")
fi
info "cargo ${build_args[*]}"
cargo "${build_args[@]}"

if [[ "$target" == "$host_triple" ]]; then
    binary="$repo_root/target/release/nosk"
else
    binary="$repo_root/target/$target/release/nosk"
fi
[[ -x "$binary" ]] || die "expected binary at $binary after the build"
info "binary $binary"

# --- Stage the package. ------------------------------------------------------
name="noskscan-${version}-${target}"
stage="$out_dir/$name"

# Idempotency: remove only this package's own staging directory.
rm -rf -- "$stage"
mkdir -p "$stage/bin" "$stage/packs" "$stage/examples"

cp "$binary" "$stage/bin/nosk"
chmod 0755 "$stage/bin/nosk"

for file in service.nosk os.nosk manifest.toml; do
    [[ -f "packs/$file" ]] || die "missing packs/$file (signed packs are committed?)"
    cp "packs/$file" "$stage/packs/$file"
done

[[ -f examples/noskscan.toml ]] || die "missing examples/noskscan.toml"
cp examples/noskscan.toml "$stage/examples/noskscan.toml"

[[ -f README.md ]] || die "missing README.md"
cp README.md "$stage/README.md"
[[ -f README.tr.md ]] && cp README.tr.md "$stage/README.tr.md"
[[ -f LICENSE ]] || die "missing LICENSE (Apache-2.0)"
cp LICENSE "$stage/LICENSE"

printf '%s\n' "$version" > "$stage/VERSION"

# Verify the signed packs that were just copied, when the packaged binary can
# actually run on this host (it cannot for a cross-compiled target).
if [[ "$target" == "$host_triple" ]]; then
    info "verifying packaged packs with $name/bin/nosk"
    "$stage/bin/nosk" --packs-dir "$stage/packs" packs verify
else
    info "skipping pack verification: $target cannot execute on $host_triple"
fi

# --- Expose the standalone binary next to the tarball. ----------------------
raw_binary="$out_dir/nosk-${version}-${target}"
rm -f -- "$raw_binary"
cp "$binary" "$raw_binary"
chmod 0755 "$raw_binary"
info "standalone binary: $raw_binary"

# --- Create the tarball and checksum. ---------------------------------------
tarball="$out_dir/$name.tar.gz"
checksum="$tarball.sha256"
rm -f -- "$tarball" "$checksum"

# Keep macOS from adding extended-attribute members to the archive.
COPYFILE_DISABLE=1 tar -C "$out_dir" -czf "$tarball" "$name"

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    else
        shasum -a 256 "$1"
    fi
}

(cd "$out_dir" && sha256_file "$name.tar.gz" > "$name.tar.gz.sha256")
(cd "$out_dir" && sha256_file "$(basename "$raw_binary")" > "$(basename "$raw_binary").sha256")

info "package contents:"
tar -tzf "$tarball" | LC_ALL=C sort | sed 's/^/    /'

printf '\nartifact: %s\n' "$tarball"
printf 'checksum: %s\n' "$checksum"
printf 'staged:   %s\n' "$stage"
