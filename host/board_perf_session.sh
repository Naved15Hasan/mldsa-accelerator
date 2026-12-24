#!/usr/bin/env bash
# board_perf workstream: flash one bitstream, then run the requested benches on it.
# MUST run under the board lock:
#   flock /mnt/FPGA_DISK/naved/locks/board.lock host/board_perf_session.sh numctx1 "throughput e2e sign_dist" [sign_dist args]
set -euo pipefail
BUILD="$1"; STEPS="${2-throughput e2e sign_dist}"; shift 2 || shift $#
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$BUILD" in
  numctx1) BIT="$REPO/vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit" ;;
  numctx2) BIT="$REPO/vivado/output/mcsa_lite_v2_nexys_a7_100t.bit" ;;
  *) echo "unknown build $BUILD" >&2; exit 2 ;;
esac
SCR="$REPO/sim_build/board_perf_flash"; mkdir -p "$SCR"
TCL="$SCR/program_${BUILD}.tcl"
{ echo "set bitfile \"$BIT\""; tail -n +2 "$REPO/vivado/program_nexys.tcl"; } > "$TCL"
LOG="$SCR/program_${BUILD}.log"
( cd "$SCR" && bash -lc "source /mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh && vivado -mode batch -nojournal -nolog -source '$TCL'" ) > "$LOG" 2>&1 || true
if ! grep -q "^SUCCESS: Programmed" "$LOG"; then
  echo "[board_perf_session] flashing $BIT failed, see $LOG" >&2; tail -20 "$LOG" >&2; exit 3
fi
echo "[board_perf_session] $(date +%T) flashed $BIT sha256=$(sha256sum "$BIT" | cut -d' ' -f1)"
sleep 2
cd "$REPO"
rc=0
for s in $STEPS; do
  echo "[board_perf_session] $(date +%T) step $s"
  case "$s" in
    throughput) python3 host/bench_throughput.py --build "$BUILD" --bitstream "$BIT" || rc=$((rc | 1)) ;;
    e2e)        python3 host/bench_e2e.py --build "$BUILD" --bitstream "$BIT" || rc=$((rc | 2)) ;;
    sign_dist)  python3 host/bench_sign_dist.py --build "$BUILD" --bitstream "$BIT" "$@" || rc=$((rc | 4)) ;;
    pilot)      python3 host/bench_sign_dist.py --build "$BUILD" --bitstream "$BIT" --tag _pilot "$@" || rc=$((rc | 8)) ;;
    *) echo "unknown step $s" >&2; rc=$((rc | 16)) ;;
  esac
done
echo "[board_perf_session] $(date +%T) done rc=$rc"
exit $rc
