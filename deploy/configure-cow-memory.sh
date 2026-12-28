#!/usr/bin/env bash
# Veklom ActiveCore — Copy-on-Write (CoW) Database Memory Hardening Script
#
# Configures the host kernel for safe CoW database branching (SQLite/LMDB/Postgres/Redis):
#   1. Caps logical database working set at 50% of physical RAM (prevents 2x CoW fork OOM).
#   2. Sets vm.overcommit_memory = 1 (required for safe CoW fork() without spurious ENOMEM).
#   3. Explicitly disables Transparent Huge Pages (THP) to prevent CoW write-amplification latency spikes.
#
# Usage: sudo bash deploy/configure-cow-memory.sh [--dry-run]

set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
  echo "[DRY-RUN] Previewing CoW memory configuration (no system files will be modified)."
fi

# 1. Calculate 50% Physical RAM Logical Working Set Cap
TOTAL_MEM_KB=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
if [[ "${TOTAL_MEM_KB}" -le 0 ]]; then
  echo "ERROR: Unable to read /proc/meminfo (run on Linux/WSL2 host)." >&2
  exit 1
fi
TOTAL_MEM_MB=$(( TOTAL_MEM_KB / 1024 ))
WORKING_SET_CAP_MB=$(( TOTAL_MEM_MB / 2 ))
WORKING_SET_CAP_BYTES=$(( WORKING_SET_CAP_MB * 1024 * 1024 ))

IS_WSL2=0
if grep -qi microsoft /proc/version 2>/dev/null; then
  IS_WSL2=1
fi

echo "=== Veklom ActiveCore CoW Memory Configuration ==="
if [[ "${IS_WSL2}" -eq 1 ]]; then
  echo "  Environment                 : WSL 2 Utility VM (/proc/meminfo = VM slice, not raw Windows RAM)"
  echo "  WSL 2 VM RAM detected       : ${TOTAL_MEM_MB} MB"
  if ! grep -qi 'systemd\s*=\s*true' /etc/wsl.conf 2>/dev/null; then
    echo "  [WARN] /etc/wsl.conf does not enable systemd=true — systemd THP persistence will not run after 'wsl --shutdown'."
    echo "         Add [boot] systemd=true to /etc/wsl.conf and set memory= + autoMemoryReclaim=gradual in %UserProfile%\\.wslconfig."
  fi
else
  echo "  Environment                 : Bare-metal / VM Linux"
  echo "  Physical RAM detected       : ${TOTAL_MEM_MB} MB"
fi
echo "  Logical Working Set Cap (50%): ${WORKING_SET_CAP_MB} MB (${WORKING_SET_CAP_BYTES} bytes)"

# 2. Configure vm.overcommit_memory = 1
SYSCTL_FILE="/etc/sysctl.d/99-veklom-cow-memory.conf"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "  [DRY-RUN] Would set: sysctl -w vm.overcommit_memory=1"
  echo "  [DRY-RUN] Would write: ${SYSCTL_FILE}"
else
  sysctl -w vm.overcommit_memory=1
  cat <<EOF > "${SYSCTL_FILE}"
# Managed by Veklom ActiveCore CoW Memory Hardening
# Required so CoW fork() / snapshot operations do not fail with ENOMEM
vm.overcommit_memory = 1
EOF
  sysctl --system >/dev/null
  echo "  [OK] vm.overcommit_memory = $(cat /proc/sys/vm/overcommit_memory)"
fi

# 3. Explicitly Disable Transparent Huge Pages (THP)
THP_ENABLED="/sys/kernel/mm/transparent_hugepage/enabled"
THP_DEFRAG="/sys/kernel/mm/transparent_hugepage/defrag"
THP_SERVICE="/etc/systemd/system/veklom-disable-thp.service"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "  [DRY-RUN] Would write 'never' to ${THP_ENABLED} and ${THP_DEFRAG}"
  echo "  [DRY-RUN] Would install systemd unit ${THP_SERVICE}"
else
  if [[ -w "${THP_ENABLED}" ]]; then
    echo never > "${THP_ENABLED}"
    echo "  [OK] THP enabled = $(cat "${THP_ENABLED}")"
  else
    echo "  [WARN] ${THP_ENABLED} not writable in this container/kernel."
  fi

  if [[ -w "${THP_DEFRAG}" ]]; then
    echo never > "${THP_DEFRAG}"
    echo "  [OK] THP defrag  = $(cat "${THP_DEFRAG}")"
  fi

  if command -v systemctl >/dev/null 2>&1; then
    cat <<'EOF' > "${THP_SERVICE}"
[Unit]
Description=Veklom ActiveCore — Disable Transparent Huge Pages (CoW DB Safety)
DefaultDependencies=no
After=sysinit.target local-fs.target
Before=basic.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo never > /sys/kernel/mm/transparent_hugepage/enabled && echo never > /sys/kernel/mm/transparent_hugepage/defrag'

[Install]
WantedBy=basic.target
EOF
    systemctl daemon-reload
    systemctl enable veklom-disable-thp.service
    echo "  [OK] Persisted THP disable via ${THP_SERVICE}"
  fi
fi

# 4. Export Runtime Cap Env File for ActiveCore Control Plane
ENV_OUT="/etc/veklom-activecore-cow.env"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "  [DRY-RUN] Would write ACTIVECORE_COW_MAX_WORKING_SET_BYTES=${WORKING_SET_CAP_BYTES} to ${ENV_OUT}"
else
  cat <<EOF > "${ENV_OUT}"
ACTIVECORE_COW_MAX_WORKING_SET_BYTES=${WORKING_SET_CAP_BYTES}
ACTIVECORE_COW_MAX_WORKING_SET_PCT=50
EOF
  echo "  [OK] Wrote working-set cap environment to ${ENV_OUT}"
fi

echo "=== CoW Memory Hardening Complete ==="
