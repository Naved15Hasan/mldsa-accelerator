#!/usr/bin/env bash
# board_conf_seed workstream: flash one bitstream and run the C2SP Wycheproof sign_seed suite on it
# (hardware KeyGen from privateSeed, then Sign with the hardware-derived key) plus its negative control.
# numctx2 runs ctx 0 and then ctx 1 on the same flash. Writes conformance_seed_<tag>.json only; the
# board_conf results (conformance_<build>.json, negative_control_<build>.json) are not touched.
# MUST be called under the board lock:
#   flock /mnt/FPGA_DISK/naved/locks/board.lock host/board_conf_seed_session.sh numctx1|numctx2 [runner args]
set -euo pipefail
BUILD="$1"; shift
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${BOARD_PORT:-/dev/ttyUSB1}"
case "$BUILD" in
  numctx1) BIT="$REPO/vivado/output/mcsa_lite_v2_nexys_a7_100t_numctx1.bit" ;;
  numctx2) BIT="$REPO/vivado/output/mcsa_lite_v2_nexys_a7_100t.bit" ;;
  *) echo "unknown build $BUILD" >&2; exit 2 ;;
esac
SCR="$REPO/sim_build/board_conf_seed_flash"; mkdir -p "$SCR"
TCL="$SCR/program_${BUILD}.tcl"
{ echo "set bitfile \"$BIT\""; tail -n +2 "$REPO/vivado/program_nexys.tcl"; } > "$TCL"
LOG="$SCR/program_${BUILD}.log"
( cd "$SCR" && bash -lc "source /mnt/FPGA_DISK/Xilinx/Vivado/2024.2/settings64.sh && vivado -mode batch -nojournal -nolog -source '$TCL'" ) > "$LOG" 2>&1 || true
if ! grep -q "^SUCCESS: Programmed" "$LOG"; then
  echo "[board_conf_seed_session] flashing $BIT failed, see $LOG" >&2; tail -20 "$LOG" >&2; exit 3
fi
echo "[board_conf_seed_session] flashed $BIT sha256=$(sha256sum "$BIT" | cut -d' ' -f1)"
sleep 2
cd "$REPO"
CTXS="0"; [[ "$BUILD" == "numctx2" ]] && CTXS="0 1"
rc=0
for C in $CTXS; do
  python3 host/board_vector_runner.py --seed --build "$BUILD" --bitstream "$BIT" --port "$PORT" --ctx "$C" "$@" || rc=$((rc | 1))
  if [[ "${BOARD_CONF_NEG:-1}" == "1" ]]; then
    python3 host/board_vector_runner.py --seed --negative-control --build "$BUILD" --bitstream "$BIT" --port "$PORT" --ctx "$C" || rc=$((rc | 4))
  fi
done
exit $rc
