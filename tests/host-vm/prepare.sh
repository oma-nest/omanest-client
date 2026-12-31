#!/bin/bash
# Runs ONLY inside a rootless preparation container; never source on the host.
set -euo pipefail
test "$(cat /sys/fs/cgroup/memory.max)" = 5368709120
test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
test "$(cat /sys/fs/cgroup/pids.max)" = 128
test "$(cat /sys/fs/cgroup/cpu.max)" = '200000 100000'
test "$(cat /proc/self/cgroup)" = '0::/'
test ! -e /dev/kvm
# The digest-pinned Fedora base supplies its distribution repository keys.
# No third-party repositories, unsigned RPMs or host package managers.
dnf -y --setopt=gpgcheck=1 --setopt=localpkg_gpgcheck=1 \
  --setopt='*.gpgcheck=1' --setopt=install_weak_deps=False install \
  python3 qemu-system-x86-core qemu-img edk2-ovmf openssh-clients
dnf clean all
install -d -m 0755 /opt/omanest-vm
install -m 0444 /input/guest.py /opt/omanest-vm/guest.py
rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' \
  | LC_ALL=C sort > /opt/omanest-vm/packages.txt
python3 -I /opt/omanest-vm/guest.py packages
