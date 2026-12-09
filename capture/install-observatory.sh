#!/usr/bin/env bash
# Install the capture broker and loopback dashboard for one local Pi desktop owner.
set -euo pipefail
operator=${1:-${SUDO_USER:-}}
[[ $EUID == 0 && "$operator" =~ ^[a-z_][a-z0-9_-]*$ && "$operator" != root ]]
getent passwd "$operator" >/dev/null
group=$(id -gn "$operator")
# This dedicated lab's desktop uses a private primary group. Reject a shared one.
[[ $group == "$operator" ]] || { echo "A private primary group is required for local capture access." >&2; exit 2; }
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-install-recommends tshark wireshark fonts-noto-cjk acl
getent passwd ulab-capture >/dev/null || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin ulab-capture
install -d -m 0755 /opt/ulab/{capture,dissectors} /etc/systemd/system/ulab-capture.service.d /etc/systemd/system/ulab-relay.service.d
install -m 0644 "$repo/capture/ulab_capture.py" /opt/ulab/capture/
install -m 0644 "$repo/apps/raspberrypi/"{dashboard.py,dashboard.html,translator.py} /opt/ulab/
install -m 0644 "$repo/dissectors/ulab.lua" /opt/ulab/dissectors/
install -m 0644 "$repo/capture/ulab-capture.service" /etc/systemd/system/
printf '[Service]\nGroup=%s\n' "$group" > /etc/systemd/system/ulab-capture.service.d/operator.conf
printf '[Service]\nSupplementaryGroups=%s\nEnvironment=ULAB_OPERATOR_GROUP=%s\n' "$group" "$group" > /etc/systemd/system/ulab-relay.service.d/operator.conf
if [[ -r "$repo/REVISION" ]]; then
    install -m 0644 "$repo/REVISION" /opt/ulab/capture/REVISION
elif git -C "$repo" rev-parse HEAD >/dev/null 2>&1; then
    git -C "$repo" rev-parse HEAD > /opt/ulab/capture/REVISION
fi
install -d -m 0755 /etc/systemd/user
install -m 0644 "$repo/apps/raspberrypi/systemd/ulab-dashboard.service" /etc/systemd/user/
if [[ -s /etc/ulab/iphone.udid ]]; then
    install -m 0640 -o root -g ulab-capture /etc/ulab/iphone.udid /etc/ulab/capture-device
    # Owner-specific ACL also works with the service's desktop group override.
    setfacl -m u:ulab-capture:r /etc/ulab/capture-device
fi
if modprobe usbmon; then
    # Only this non-login service user gets read access. The broker matches the selected device's current bus/address.
    printf '%s\n' 'usbmon' > /etc/modules-load.d/ulab-usbmon.conf
    printf '%s\n' 'SUBSYSTEM=="usbmon", KERNEL=="usbmon[0-9]*", RUN+="/usr/bin/setfacl -m u:ulab-capture:r /dev/%k"' > /etc/udev/rules.d/75-ulab-usbmon.rules
    udevadm control --reload
    for dev in /dev/usbmon[0-9]*; do [[ ! -e "$dev" ]] || setfacl -m u:ulab-capture:r "$dev"; done
fi
systemctl daemon-reload
systemctl enable --now ulab-capture.service
systemctl restart ulab-capture.service
if systemctl is-active --quiet ulab-relay.service; then
    systemctl restart ulab-relay.service
fi
# `enable --now` does not restart an already running unit, so an updated install would keep
# serving the old dashboard code and file paths. Restart the operator's running dashboard.
dashboard_restarted=0
if systemctl --user --machine="$operator@" is-active --quiet ulab-dashboard.service 2>/dev/null; then
    systemctl --user --machine="$operator@" daemon-reload
    systemctl --user --machine="$operator@" restart ulab-dashboard.service
    dashboard_restarted=1
fi
cat <<EOF
As the desktop user ($operator) run:
  systemctl --user daemon-reload
  systemctl --user enable ulab-dashboard
  systemctl --user restart ulab-dashboard      # always restart: 'enable --now' keeps an old running process
Then verify the updated dashboard and relay paths:
  systemctl --user is-active ulab-dashboard
  ls -l /run/ulab-relay/private/               # translations.json 0640, control.sock 0660, group $group
  curl -s http://127.0.0.1:8765/api/status | python3 -c 'import json,sys; t=json.load(sys.stdin)["translation"]; print("relay_synced", t["relay_synced"], "provider", t["config"]["provider"])'
Expected: relay_synced True (requires ulab-relay to be running).
EOF
if [[ $dashboard_restarted == 1 ]]; then
    echo "The running ulab-dashboard for $operator was restarted with the new code."
fi
