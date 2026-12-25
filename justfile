# agesh — build, test, and run recipes
#
# Prerequisites: just, crystal >= 1.20.0
# See `just --list` for available recipes.

# --- Settings ---
ncpus := `nproc`

# Release-mode compiler flags for production binaries.
#   --release   -O3 + single-module LTO across all files
#   --no-debug  strip debug info
#   --mcpu native  optimize for the exact CPU on this build machine
release_flags := "--release --no-debug --mcpu native"

# Output directory for binaries
bin_dir := "bin"

# --- List available recipes (runs when you type `just`) ---
list:
  @just --list

# --- Build both binaries (release) ---
build:
  @mkdir -p {{bin_dir}}
  crystal build src/cli/server.cr  -o {{bin_dir}}/agesh-server {{release_flags}} --threads {{ncpus}}
  crystal build src/cli/client.cr  -o {{bin_dir}}/agesh         {{release_flags}} --threads {{ncpus}}
  strip {{bin_dir}}/agesh-server {{bin_dir}}/agesh
  @echo "  ✓ Server  ({{bin_dir}}/agesh-server, $(ls -lh {{bin_dir}}/agesh-server | awk '{print $5}'))"
  @echo "  ✓ Client  ({{bin_dir}}/agesh, $(ls -lh {{bin_dir}}/agesh | awk '{print $5}'))"

# --- Run tests (minitest; seed is randomized per run) ---
spec:
  crystal spec

# --- Clean artifacts ---
clean:
  @rm -rf {{bin_dir}}/agesh-server {{bin_dir}}/agesh
  @rm -rf .crystal_cache
  @echo "  ✓ Cleaned"

# --- Run linter (same gate as .githooks/pre-commit) ---
lint:
  crystal tool format --check src/ spec/
  @if [ ! -x lib/ameba/bin/ameba ]; then crystal build lib/ameba/bin/ameba.cr -o lib/ameba/bin/ameba; fi
  lib/ameba/bin/ameba src/ spec/

# --- Statically linked binaries ---
#
# Requires libzstd.a in .local/lib (Debian doesn't ship a static zstd library).
# Build from source:
#   git clone --depth 1 https://github.com/facebook/zstd.git /tmp/zstd
#   cd /tmp/zstd && make lib-release
#   mkdir -p .local/lib && cp lib/libzstd.a .local/lib/
#
# Note: intentionally omits --mcpu native for portable releases.
build-static:
  #!/usr/bin/env bash
  set -euo pipefail
  mkdir -p {{bin_dir}}
  if [[ ! -f .local/lib/libzstd.a ]]; then
    echo "  ⚠ .local/lib/libzstd.a not found — see justfile header for build instructions"
    exit 1
  fi
  # Use LIBRARY_PATH so the linker resolves -lzstd from our local static lib.
  # age-crystal v0.3.0+ is pure Crystal — no OpenSSL static libs required.
  export LIBRARY_PATH="$PWD/.local/lib"
  static_flags="--release --no-debug --static"
  crystal build src/cli/server.cr  -o {{bin_dir}}/agesh-server $static_flags --threads {{ncpus}}
  crystal build src/cli/client.cr  -o {{bin_dir}}/agesh         $static_flags --threads {{ncpus}}
  strip {{bin_dir}}/agesh-server {{bin_dir}}/agesh
  echo "  ✓ Server  ({{bin_dir}}/agesh-server, static, $(ls -lh {{bin_dir}}/agesh-server | awk '{print $5}'))"
  echo "  ✓ Client  ({{bin_dir}}/agesh, static, $(ls -lh {{bin_dir}}/agesh | awk '{print $5}'))"

# --- Statically linked binaries via Docker (Alpine/musl) ---
#
# Builds portable static binaries inside a Crystal Alpine container, for the
# architecture of the host (x86_64 or aarch64). The release workflow uses this.
#
# Supply chain: the image is pinned to a version tag *and* its manifest digest,
# so a moved tag cannot change what goes into the binaries. The pin is updated
# by hand when versions move.
#
# The image ships every static library the link needs except zstd, which only
# age-cp uses and which is installed first.
# Skips development dependencies (ameba) during shards install.
build-static-with-docker:
  #!/usr/bin/env bash
  set -euo pipefail
  mkdir -p {{bin_dir}}
  # crystallang/crystal 1.22.3-alpine pinned to the multi-arch manifest digest
  # published for that tag on Docker Hub; the tag and digest name one image.
  crystal_image="docker.io/crystallang/crystal:1.22.3-alpine@sha256:450f111328d83be86117c96a795e3ebb1694f6249c45041f94e1a571ccf935ec"
  docker run --rm \
    -v "$PWD":/src \
    -w /src \
    "$crystal_image" \
    sh -ec 'apk add --no-cache zstd-static
            shards install --without-development --frozen
            for target in server:agesh-server client:agesh copy_main:age-cp; do
              out="{{bin_dir}}/${target#*:}"
              crystal build "src/cli/${target%:*}.cr" -o "$out" --release --no-debug --static
              strip "$out"
            done'
  for name in agesh-server agesh age-cp; do
    echo "  ✓ {{bin_dir}}/$name (static, $(ls -lh {{bin_dir}}/$name | awk '{print $5}'))"
  done
