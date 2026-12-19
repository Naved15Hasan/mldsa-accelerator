#!/usr/bin/env python3
"""Parse Vivado post-route timing & utilization reports and enforce Sprint 1 signoff ceilings."""

import argparse
import re
import sys
from pathlib import Path


def parse_timing(timing_path: Path) -> tuple[float, float]:
    text = timing_path.read_text(encoding="utf-8", errors="replace")
    # Match the Design Timing Summary row: WNS(ns) TNS(ns) TNS Failing Endpoints ...
    match = re.search(
        r"WNS\(ns\)\s+TNS\(ns\)\s+.*?\n\s*-+\s+-+.*?\n\s*([-+]?\d+(?:\.\d+)?)\s+([-+]?\d+(?:\.\d+)?)",
        text,
        re.DOTALL,
    )
    if not match:
        raise ValueError(f"Could not parse WNS/TNS from {timing_path}")
    return float(match.group(1)), float(match.group(2))


def parse_utilization(util_path: Path) -> tuple[int, int, float]:
    text = util_path.read_text(encoding="utf-8", errors="replace")

    def extract_used(pattern: str, label: str) -> float:
        m = re.search(pattern, text)
        if not m:
            raise ValueError(f"Could not parse {label} from {util_path}")
        return float(m.group(1))

    luts = int(extract_used(r"\|\s*Slice LUTs\*?\s*\|\s*(\d+)\s*\|", "Slice LUTs"))
    dsps = int(extract_used(r"\|\s*DSPs\s*\|\s*(\d+)\s*\|", "DSPs"))
    brams = extract_used(r"\|\s*Block RAM Tile\s*\|\s*(\d+(?:\.\d+)?)\s*\|", "Block RAM Tile")
    return luts, dsps, brams


def main() -> int:
    ap = argparse.ArgumentParser(description="Check Vivado post-route timing and resource signoff.")
    ap.add_argument("--timing", required=True, type=Path, help="Path to post_route_timing.rpt")
    ap.add_argument("--util", required=True, type=Path, help="Path to post_route_util.rpt")
    ap.add_argument("--min-wns", type=float, default=0.0, help="Minimum allowed WNS in ns")
    ap.add_argument("--max-luts", type=int, default=35000, help="Maximum allowed Slice LUTs")
    ap.add_argument("--max-dsps", type=int, default=32, help="Maximum allowed DSP48E1 slices")
    ap.add_argument("--max-brams", type=float, default=44.0, help="Maximum allowed BRAM36 tiles")
    args = ap.parse_args()

    if not args.timing.is_file() or not args.util.is_file():
        print(f"ERROR: Missing report file(s): timing={args.timing}, util={args.util}", file=sys.stderr)
        return 1

    try:
        wns, tns = parse_timing(args.timing)
        luts, dsps, brams = parse_utilization(args.util)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    checks = [
        ("WNS (ns)", wns, f">= {args.min_wns}", wns >= args.min_wns),
        ("TNS (ns)", tns, "== 0.0", tns == 0.0),
        ("Slice LUTs", luts, f"<= {args.max_luts}", luts <= args.max_luts),
        ("DSP48E1", dsps, f"<= {args.max_dsps}", dsps <= args.max_dsps),
        ("BRAM36", brams, f"<= {args.max_brams}", brams <= args.max_brams),
    ]

    all_ok = True
    print("=== MCSA-Lite v2.0 Vivado Signoff Check ===")
    for name, val, target, ok in checks:
        status = "PASS" if ok else "FAIL"
        print(f"  {name:<12}: {val:<10} (target {target}) -> {status}")
        if not ok:
            all_ok = False

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
