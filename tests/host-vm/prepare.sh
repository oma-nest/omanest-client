#!/bin/bash
# Runs ONLY inside a rootless preparation container; never source on the host.
set -euo pipefail
# Fedora need not have Python before installation. Validate both kernel maps
# using Bash builtins, independently of the host's inspection/PID checks.
check_map() {
  local expected="$1" path="$2" line
  local -a rows=() fields
  [[ "$expected" =~ ^[1-9][0-9]{0,4}$ ]]
  while IFS= read -r line || test -n "$line"; do rows+=("$line"); done < "$path"
  test "${#rows[@]}" = 2
  read -r -a fields <<< "${rows[0]}"
  test "${fields[*]}" = "0 $expected 1"
  read -r -a fields <<< "${rows[1]}"
  test "${fields[*]}" = '1 100000 65536'
}
check_map "${OMANEST_HOST_UID:-}" /proc/self/uid_map
check_map "${OMANEST_HOST_GID:-}" /proc/self/gid_map
test "$(cat /sys/fs/cgroup/memory.max)" = 5368709120
test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
test "$(cat /sys/fs/cgroup/pids.max)" = 128
test "$(cat /sys/fs/cgroup/cpu.max)" = '200000 100000'
test "$(cat /proc/self/cgroup)" = '0::/'
test ! -e /dev/kvm
# Only the host can publish this file in the existing read-only input mount.
# No package/filesystem mutation until running-container inspection succeeds.
deadline=$((SECONDS + 30))
until test -f /input/permit; do
  test "$SECONDS" -lt "$deadline"
  sleep 0.2
done
# The digest-pinned Fedora base supplies its distribution repository keys.
# No third-party repositories, unsigned RPMs or host package managers.
dnf -y --setopt=gpgcheck=1 --setopt=localpkg_gpgcheck=1 \
  --setopt='*.gpgcheck=1' --setopt=install_weak_deps=False install \
  python3 qemu-system-x86-core qemu-device-display-virtio-vga qemu-img edk2-ovmf openssh-clients
dnf clean all
install -d -m 0755 /opt/omanest-vm
install -m 0444 /input/guest.py /opt/omanest-vm/guest.py
rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' \
  | LC_ALL=C sort > /opt/omanest-vm/packages.txt
python3 -I /opt/omanest-vm/guest.py packages
