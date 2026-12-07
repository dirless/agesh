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
# Builds portable static binaries inside a Crystal Alpine container.
#
# Supply chain: the image is pinned to a version tag *and* its manifest digest,
# and the GMP tarball is checked against a published SHA-256 before it is
# unpacked, so neither a moved tag nor a compromised mirror can change what
# goes into the binaries. Both pins are updated by hand when versions move.
#
# No local static libraries required — Alpine's zstd-dev provides libzstd.a.
# Skips development dependencies (ameba) during shards install.
build-static-with-docker:
  #!/usr/bin/env bash
  set -euo pipefail
  mkdir -p {{bin_dir}}
  # crystallang/crystal 1.22.3-alpine pinned to the multi-arch manifest digest
  # published for that tag on Docker Hub; the tag and digest name one image.
  crystal_image="crystallang/crystal:1.22.3-alpine@sha256:450f111328d83be86117c96a795e3ebb1694f6249c45041f94e1a571ccf935ec"
  # SHA-256 of https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz, computed from the
  # published tarball and cross-checked against Fedora's SHA-512 of the same
  # file. Bump it only when the GMP version moves.
  gmp_sha256="a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898"
  docker run --rm \
    -v "$PWD":/src \
    -w /src \
    "$crystal_image" \
    sh -c "apk add --no-cache zstd-dev gmp-dev build-base wget m4 && \
             wget -q -O gmp-6.3.0.tar.xz https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz && \
             echo '$gmp_sha256  gmp-6.3.0.tar.xz' | sha256sum -c - && \
             tar xf gmp-6.3.0.tar.xz && cd gmp-6.3.0 && \
             ./configure --enable-static --disable-shared --prefix=/usr && \
             make -j\$(nproc) install && cd .. && rm -rf gmp-6.3.0 gmp-6.3.0.tar.xz && \
             shards install --without-development && \
             crystal build src/cli/server.cr -o {{bin_dir}}/agesh-server --release --no-debug --static && \
             crystal build src/cli/client.cr  -o {{bin_dir}}/agesh         --release --no-debug --static && \
             strip {{bin_dir}}/agesh-server {{bin_dir}}/agesh"
  echo "  ✓ Server  ({{bin_dir}}/agesh-server, static, $(ls -lh {{bin_dir}}/agesh-server | awk '{print $5}'))"
  echo "  ✓ Client  ({{bin_dir}}/agesh, static, $(ls -lh {{bin_dir}}/agesh | awk '{print $5}'))"

