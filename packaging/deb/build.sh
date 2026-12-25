#!/bin/sh
# Builds agesh_<version>_<arch>.deb from the static binaries.
#
#   packaging/deb/build.sh ARCH BINDIR OUTDIR
#
# ARCH is amd64 or arm64 (x86_64 and aarch64 are accepted). BINDIR holds the
# built agesh, agesh-server and age-cp. The version comes from shard.yml;
# DEB_VERSION overrides it (the install test builds an upgrade that way).
# Set SOURCE_DATE_EPOCH to make the package reproducible; it defaults to the
# time of the last commit.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 ARCH BINDIR OUTDIR" >&2; exit 2; }
case "$1" in
	amd64 | x86_64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) echo "unknown architecture: $1" >&2; exit 2 ;;
esac
bindir=$(cd "$2" && pwd)
mkdir -p "$3"
outdir=$(cd "$3" && pwd)

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
version=${DEB_VERSION:-$(sed -n 's/^version: *//p' "$root/shard.yml")}
[ -n "$version" ] || { echo "no version in shard.yml" >&2; exit 1; }
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH="$epoch"

umask 022
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
pkg=$stage/pkg
doc=$pkg/usr/share/doc/agesh

mkdir -p "$pkg/DEBIAN" "$pkg/usr/bin" "$pkg/usr/sbin" "$pkg/usr/lib/systemd/system" \
	"$pkg/usr/share/lintian/overrides" "$pkg/etc/agesh" "$doc"
install -m 755 "$bindir/agesh" "$bindir/age-cp" "$pkg/usr/bin/"
install -m 755 "$bindir/agesh-server" "$pkg/usr/sbin/"
install -m 644 "$here/agesh-server.service" "$pkg/usr/lib/systemd/system/"
install -m 644 "$here/lintian-overrides" "$pkg/usr/share/lintian/overrides/agesh"
install -m 644 "$here/copyright" "$doc/copyright"

# The shipped config is the example with the host key moved to /etc/agesh;
# every other key stays commented out at its default.
conf=$pkg/etc/agesh/agesh-server.toml
sed 's|^#host_key = .*|host_key = "/etc/agesh/host_key"|' "$root/agesh-server.toml.example" >"$conf"
grep -qx 'host_key = "/etc/agesh/host_key"' "$conf" || { echo "host_key line not found in the example config" >&2; exit 1; }
chmod 644 "$conf"
chmod 700 "$pkg/etc/agesh"

gzip -9n -c "$root/README.md" >"$doc/README.md.gz"
gzip -9n -c "$root/PROTOCOL.md" >"$doc/PROTOCOL.md.gz"
gzip -9n -c "$root/SECURITY.md" >"$doc/SECURITY.md.gz"
{
	printf 'agesh (%s) unstable; urgency=medium\n\n' "$version"
	printf '  * Release %s. See https://github.com/dirless/agesh/releases\n\n' "$version"
	printf ' -- Dirless <info@dirless.com>  %s\n' "$(date -u -d "@$epoch" '+%a, %d %b %Y %H:%M:%S +0000')"
} | gzip -9n >"$doc/changelog.gz"
chmod 644 "$doc"/*

for f in postinst prerm postrm; do install -m 755 "$here/$f" "$pkg/DEBIAN/$f"; done
echo /etc/agesh/agesh-server.toml >"$pkg/DEBIAN/conffiles"

size=$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
cat >"$pkg/DEBIAN/control" <<CONTROL
Package: agesh
Version: $version
Architecture: $arch
Maintainer: Dirless <info@dirless.com>
Installed-Size: $size
Depends: init-system-helpers (>= 1.60)
Recommends: rsync
Section: net
Priority: optional
Homepage: https://github.com/dirless/agesh
Description: post-quantum AGE-encrypted remote shell
 agesh is a remote shell that authenticates users with age post-quantum
 (X-Wing, ML-KEM-768 plus X25519) public keys in ~/.age/authorized_keys and
 encrypts the session with ChaCha20-Poly1305. There is no classical fallback.
 .
 This package contains the agesh-server daemon, which it enables and starts as
 a systemd service, the agesh client and age-cp, a file copy tool that speaks
 the rsync protocol itself. The host key is generated on first start in
 /etc/agesh.
CONTROL

# Timestamps are clamped so the same inputs give the same package.
find "$pkg" -exec touch -h -d "@$epoch" {} +
out=$outdir/agesh_${version}_${arch}.deb
dpkg-deb --root-owner-group -Zxz -b "$pkg" "$out" >/dev/null
echo "$out"
