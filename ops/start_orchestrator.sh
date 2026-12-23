#!/usr/bin/env bash
# Start the orchestrator detached (no sudo/systemd needed). No-op if already running or CONTROL mode=STOP.
cd /mnt/FPGA_DISK/naved/mcsa-lite-v2 || exit 1
pgrep -f 'ops/orchestrator.py' >/dev/null && exit 0
grep -q '"mode": "STOP"' ops/CONTROL.json && exit 0
setsid -f bash -lc 'cd /mnt/FPGA_DISK/naved/mcsa-lite-v2 && source /mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh && exec /usr/bin/python3 -u ops/orchestrator.py' \
  >> logs/orch_claude_stdout.log 2>> logs/orch_claude_stderr.log < /dev/null
