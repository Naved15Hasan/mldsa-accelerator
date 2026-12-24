#!/usr/bin/env bash
# board_rej workstream: flash one bitstream and run every leancrypto rejection vector on it.
# MUST be called under the board lock:
#   flock /mnt/FPGA_DISK/naved/locks/board.lock host/board_rej_session.sh numctx1|numctx2 [--ctx N ...]
# numctx2 with no extra args runs ctx 0 and then ctx 1 on the same flash.
set -euo pipefail
BUILD="$1"; shift
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$BUILD" in
  numctx1) BIT="$REPO/vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit" ;;
  numctx2) BIT="$REPO/vivado/output/mcsa_lite_v2_nexys_a7_100t.bit" ;;
  *) echo "unknown build $BUILD" >&2; exit 2 ;;
esac
SCR="$REPO/sim_build/board_rej_flash"; mkdir -p "$SCR"
TCL="$SCR/program_${BUILD}.tcl"
{ echo "set bitfile \"$BIT\""; tail -n +2 "$REPO/vivado/program_nexys.tcl"; } > "$TCL"
LOG="$SCR/program_${BUILD}.log"
( cd "$SCR" && bash -lc "source /mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh && vivado -mode batch -nojournal -nolog -source '$TCL'" ) > "$LOG" 2>&1 || true
if ! grep -q "^SUCCESS: Programmed" "$LOG"; then
  echo "[board_rej_session] flashing $BIT failed, see $LOG" >&2; tail -20 "$LOG" >&2; exit 3
fi
echo "[board_rej_session] flashed $BIT sha256=$(sha256sum "$BIT" | cut -d' ' -f1)"
sleep 2
cd "$REPO"
rc=0
if [[ $# -gt 0 ]]; then
  python3 host/board_rejvec.py --build "$BUILD" --bitstream "$BIT" "$@" || rc=$?
else
  python3 host/board_rejvec.py --build "$BUILD" --bitstream "$BIT" --ctx 0 || rc=$?
  if [[ "$BUILD" == "numctx2" ]]; then
    python3 host/board_rejvec.py --build "$BUILD" --bitstream "$BIT" --ctx 1 || rc=$((rc | 2))
  fi
fi
exit $rc
