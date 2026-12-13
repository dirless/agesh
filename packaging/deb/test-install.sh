#!/bin/bash
# Installs the .deb on this machine, which must run systemd, and checks the
# service, the host key, a real login, upgrade, remove and purge.
#
#   sudo packaging/deb/test-install.sh DEB BINDIR
#
# DEB is the package under test. BINDIR holds the binaries it was built from;
# the test builds a second package from them with a bumped version to test the
# upgrade. It changes the machine (installs and purges agesh, adds a user), so
# run it on a disposable one such as a CI runner.
set -euo pipefail

deb=$(realpath "$1")
bindir=$(realpath "$2")
here=$(cd "$(dirname "$0")" && pwd)
user=agtest
port=2202
work=$(mktemp -d)
# The test user cannot enter the runner's checkout, and programs that stat their
# working directory fail there.
cd /
export DEBIAN_FRONTEND=noninteractive

fail() {
	echo "FAIL: $*" >&2
	systemctl status agesh-server --no-pager >&2 || true
	journalctl -u agesh-server --no-pager -n 40 >&2 || true
	exit 1
}
ok() { echo "ok: $*"; }
check() { # check DESCRIPTION COMMAND...
	local what=$1
	shift
	"$@" >/dev/null 2>&1 || fail "$what"
	ok "$what"
}
mode() { stat -c '%a %U:%G' "$1"; }
wait_for() { # wait_for DESCRIPTION COMMAND...
	local what=$1
	shift
	for _ in $(seq 1 30); do
		"$@" >/dev/null 2>&1 && return 0
		sleep 1
	done
	fail "timed out waiting for $what"
}
listening() { ss -ltn "sport = :$port" | grep -q LISTEN; }
as_user() { sudo -H -u "$user" "$@"; }

# A login over loopback with the test user's key: a command session through
# age-cp, then a shell session on a PTY (through script) that must be recorded
# in utmp.
login() {
	local out
	out=$(as_user age-cp -l "$user" -p "$port" 127.0.0.1 -- id -un) || fail "command login"
	[ "$out" = "$user" ] || fail "command login ran as '$out', not $user"
	# script ends the session when its input ends, so the input is paced: the
	# connection takes a moment to come up.
	# shellcheck disable=SC2016 # the arithmetic is for the remote shell
	out=$({
		sleep 4
		printf 'id -un; who; echo marker-$((6 * 7)); exit\n'
		sleep 4
	} | as_user script -qfc "agesh -p $port $user@127.0.0.1" /dev/null) || true
	grep -q 'marker-42' <<<"$out" || fail "shell login printed no marker: $out"
	grep -q "^$user " <<<"$out" || fail "shell login: no utmp entry for $user: $out"
	ok "command and shell login"
}

# --- install -----------------------------------------------------------------
apt-get install -y "$deb"
check "service is enabled" systemctl is-enabled agesh-server
check "service is active" systemctl is-active agesh-server
wait_for "the server to listen on port $port" listening
ok "listening on port $port"
[ "$(mode /etc/agesh/host_key)" = "600 root:root" ] || fail "host key mode is $(mode /etc/agesh/host_key)"
[ "$(mode /etc/agesh)" = "700 root:root" ] || fail "/etc/agesh mode is $(mode /etc/agesh)"
[ "$(mode /etc/agesh/agesh-server.toml)" = "644 root:root" ] || fail "config mode is $(mode /etc/agesh/agesh-server.toml)"
ok "host key 0600, /etc/agesh 0700, config 0644"
check "config is valid" /usr/sbin/agesh-server -c /etc/agesh/agesh-server.toml --check-config
journalctl -u agesh-server --no-pager | grep -q 'Host key fingerprint: SHA256:' || fail "no host key fingerprint in the journal"
ok "host key fingerprint is in the journal"
first_key_hash=$(sha256sum /etc/agesh/host_key)

# --- login -------------------------------------------------------------------
useradd -m -s /bin/bash "$user"
as_user agesh keygen >/dev/null
as_user sh -c 'chmod 700 ~/.age && cat ~/.age/identity.pub >> ~/.age/authorized_keys && chmod 600 ~/.age/authorized_keys'
login
pinned=$(as_user sh -c 'cat ~/.age/known_hosts')
served=$(journalctl -u agesh-server --no-pager | sed -n 's/.*Host key: //p' | tail -1)
grep -qF "$served" <<<"$pinned" || fail "the pinned key is not the one in the journal"
ok "the client pinned the host key the journal shows"

# --- upgrade keeps the edited config and the host key ------------------------
echo 'allow_users = ["agtest"]  # local edit' >>/etc/agesh/agesh-server.toml
pid_before=$(systemctl show -p MainPID --value agesh-server)
version=$(dpkg-query -W -f '${Version}' agesh)
new_version="$version.1"
DEB_VERSION=$new_version "$here/build.sh" "$(dpkg --print-architecture)" "$bindir" "$work" >/dev/null
apt-get install -y "$work/agesh_${new_version}_$(dpkg --print-architecture).deb"
[ "$(dpkg-query -W -f '${Version}' agesh)" = "$new_version" ] || fail "upgrade did not install $new_version"
grep -qF 'allow_users = ["agtest"]  # local edit' /etc/agesh/agesh-server.toml || fail "upgrade lost the edited config"
[ "$(sha256sum /etc/agesh/host_key)" = "$first_key_hash" ] || fail "upgrade changed the host key"
check "service is active after the upgrade" systemctl is-active agesh-server
[ "$(systemctl show -p MainPID --value agesh-server)" != "$pid_before" ] || fail "upgrade did not restart the service"
wait_for "the server to listen again" listening
login
ok "upgrade kept the edited config and the host key, and restarted the service"

# --- remove stops the service and keeps the host key and the config ----------
apt-get remove -y agesh
systemctl is-active agesh-server >/dev/null 2>&1 && fail "service still active after remove"
ok "service stopped by remove"
[ "$(sha256sum /etc/agesh/host_key)" = "$first_key_hash" ] || fail "remove lost the host key"
grep -qF 'local edit' /etc/agesh/agesh-server.toml || fail "remove lost the config"
[ ! -e /usr/sbin/agesh-server ] || fail "remove left the binary"
ok "remove kept the host key and the config"

# --- reinstalling after remove keeps the host key ----------------------------
apt-get install -y "$deb"
check "service is enabled after reinstall" systemctl is-enabled agesh-server
check "service is active after reinstall" systemctl is-active agesh-server
[ "$(sha256sum /etc/agesh/host_key)" = "$first_key_hash" ] || fail "reinstall changed the host key"
ok "reinstall after remove kept the host key"

# --- purge deletes the host key, the config and the directory ----------------
apt-get purge -y agesh
[ ! -e /etc/agesh/host_key ] || fail "purge left the host key"
[ ! -e /etc/agesh/agesh-server.toml ] || fail "purge left the config"
[ ! -e /etc/agesh ] || fail "purge left /etc/agesh"
ls /etc/systemd/system/multi-user.target.wants/agesh-server.service >/dev/null 2>&1 && fail "purge left the enablement symlink"
systemctl is-enabled agesh-server >/dev/null 2>&1 && fail "service still enabled after purge"
ok "purge deleted the host key, the config and /etc/agesh"

# --- a fresh install after purge makes a new host key ------------------------
apt-get install -y "$deb"
check "service is active after a fresh install" systemctl is-active agesh-server
wait_for "the new host key" test -f /etc/agesh/host_key
[ "$(sha256sum /etc/agesh/host_key)" != "$first_key_hash" ] || fail "install after purge reused the old host key"
ok "install after purge generated a new host key"

# --- purge keeps /etc/agesh when something else is in it ---------------------
touch /etc/agesh/other
apt-get purge -y agesh
[ -e /etc/agesh/other ] || fail "purge removed /etc/agesh although it was not empty"
[ ! -e /etc/agesh/host_key ] || fail "purge left the host key"
rm -rf /etc/agesh
ok "purge kept /etc/agesh because it was not empty"

userdel -r "$user" || true
rm -rf "$work"
echo "all package checks passed"
