#!/usr/bin/env bash
# Install the locally built HSS on a systemd Linux host, or upgrade it in place.
set -euo pipefail

usage() {
    echo "Usage: sudo ./deploy/install.sh"
    echo "First build the HSS as your normal user from the repository root:"
    echo "  CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/..."
}

fail() { echo "Installation failed: $*" >&2; exit 1; }

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac
[[ $# == 0 ]] || { usage >&2; exit 2; }
[[ $(id -u) == 0 ]] || fail "run the installer with sudo"

here=$(cd -- "$(dirname -- "$0")" && pwd)
binary_source="$here/../bin/hyperion-hss"
probe_source="$here/../bin/hyperion-probe"
unit=hyperion-hss.service
unit_file="/usr/local/lib/systemd/system/$unit"
marker='# Managed by the Hyperion HSS installer.'
account=hyperion-hss
config_dir=/etc/hyperion-hss
config="$config_dir/hss.yaml"
key="$config_dir/master.key"
state_dir=/var/lib/hyperion-hss
binary=/usr/local/bin/hyperion-hss

[[ -x $binary_source ]] || { usage >&2; fail "missing built binary at $binary_source"; }
version=$("$binary_source" version)
[[ -r $here/systemd/hss.yaml ]] || fail "missing default configuration at $here/systemd/hss.yaml"
grep -Fxq -- "$marker" "$here/$unit" || fail "missing or invalid bundled service unit"

# Serialize first-time provisioning and upgrades before inspecting or replacing files.
umask 077
exec 9>/run/hyperion-hss-install.lock
flock -x 9
load_state=$(systemctl show --property=LoadState --value "$unit") || fail "cannot reach the systemd system manager"
case "$load_state" in
    not-found) ;;
    loaded)
        fragment=$(systemctl show --property=FragmentPath --value "$unit")
        [[ $(realpath -m -- "$fragment") == "$unit_file" ]] ||
            fail "$unit already uses $fragment. Keep its existing installation or migrate it explicitly."
        ;;
    *) fail "$unit is $load_state. Inspect systemctl status $unit before installing." ;;
esac
if [[ -e $unit_file || -L $unit_file ]]; then
    [[ -f $unit_file && ! -L $unit_file ]] && grep -Fxq -- "$marker" "$unit_file" ||
        fail "an existing unit at $unit_file is managed separately"
fi

if [[ -e $config || -L $config ]]; then
    [[ -f $config && -s $config ]] || fail "restore the existing configuration at $config"
    if grep -Eq "^[[:space:]]*master_key_file:[[:space:]]*[\"']?/etc/hyperion-hss/master[.]key[\"']?([[:space:]]|$)" "$config"; then
        [[ -f $key && -s $key ]] || fail "restore the original $key for the existing configuration"
    fi
elif [[ -f $unit_file || ( -d $state_dir && -n $(find "$state_dir" -mindepth 1 -maxdepth 1 -print -quit) ) ]]; then
    fail "found an existing HSS installation or state without $config. Restore its configuration and original encryption key."
fi

getent group "$account" >/dev/null || groupadd --system "$account"
if ! id "$account" >/dev/null 2>&1; then
    useradd --system --gid "$account" --home-dir "$state_dir" --no-create-home --shell "$(command -v nologin)" "$account"
fi
[[ $(id -u "$account") != 0 && $(getent group "$account" | cut -d: -f3) != 0 ]] ||
    fail "$account needs a dedicated non-root user and group"

install -d -o root -g "$account" -m 0750 "$config_dir"
install -d -o "$account" -g "$account" -m 0700 "$state_dir"
(umask 022; mkdir -p -- /usr/local/bin "$(dirname -- "$unit_file")")

# Stage replacements on the destination filesystem. A partially copied binary
# must never replace the running one, and a first-time key must never be overwritten.
staged=
trap 'if [[ -n $staged ]]; then rm -f -- "$staged"; fi' EXIT
replace_file() {
    local source=$1 destination=$2 mode=$3
    staged=$(mktemp -- "${destination}.new.XXXXXXXX")
    install -o root -g root -m "$mode" -- "$source" "$staged"
    mv -fT -- "$staged" "$destination"
    staged=
}

new_config=false
if [[ ! -e $config ]]; then
    if [[ -e $key || -L $key ]]; then
        [[ -f $key && -s $key ]] || fail "restore the original key at $key"
    else
        staged=$(mktemp -- "$config_dir/.master-key.XXXXXXXX")
        "$binary_source" keygen >"$staged"
        chown root:"$account" "$staged"
        chmod 0640 "$staged"
        ln -T -- "$staged" "$key"
        rm -- "$staged"
        staged=
    fi
    staged=$(mktemp -- "$config_dir/.hss-yaml.XXXXXXXX")
    install -o root -g "$account" -m 0640 -- "$here/systemd/hss.yaml" "$staged"
    ln -T -- "$staged" "$config"
    rm -- "$staged"
    staged=
    new_config=true
fi

replace_file "$binary_source" "$binary" 0755
if [[ -x $probe_source ]]; then
    replace_file "$probe_source" /usr/local/bin/hyperion-probe 0755
fi
replace_file "$here/$unit" "$unit_file" 0644
systemctl daemon-reload
fragment=$(systemctl show --property=FragmentPath --value "$unit")
[[ -n $fragment && $(realpath -m -- "$fragment") == "$unit_file" ]] ||
    fail "systemd selected $fragment instead of $unit_file. Check local unit overrides."
systemctl enable "$unit"
if ! systemctl restart "$unit" || ! systemctl is-active --quiet "$unit"; then
    fail "the service did not start. Inspect journalctl -u $unit -b and $config, then rerun the installer."
fi

echo "Hyperion HSS $version is running and enabled at boot."
echo "Configuration: $config"
echo "Status: systemctl status $unit"
if [[ $new_config == true ]]; then
    echo "Dashboard on this host: http://127.0.0.8:18080/"
    echo "To sign in as admin, read the first-login password with:"
    echo "  sudo cat $state_dir/initial-admin-password"
fi
