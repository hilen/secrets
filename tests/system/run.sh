set -eu
root=$(mktemp -d)
cleanup() {
    for pid in ${keeper:-} ${bus:-}; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf "$root"
}
trap cleanup EXIT
export XDG_DATA_HOME="$root/data" XDG_RUNTIME_DIR="$root/run" XDG_CONFIG_HOME="$root/config"
mkdir -m 700 "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME"
unset GNOME_KEYRING_CONTROL
export DBUS_SESSION_BUS_ADDRESS="unix:path=$root/bus"
config="$(dirname "$(command -v dbus-daemon)")/../share/dbus-1/session.conf"
dbus-daemon --config-file="$config" --address="$DBUS_SESSION_BUS_ADDRESS" --nofork --print-address=1 > "$root/address" &
bus=$!
for i in {1..100}; do
    if test -s "$root/address"; then break; fi
    sleep 0.02
done
test -s "$root/address"
printf "\n" | gnome-keyring-daemon --foreground --unlock --components=secrets > "$root/agent" &
keeper=$!
timeout 10 gdbus wait --session org.freedesktop.secrets
HILEN_TEST_KEYRING=disposable hl test tests/system
