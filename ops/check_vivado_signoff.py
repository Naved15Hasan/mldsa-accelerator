#!/usr/bin/env python3
"""Parse Vivado post-route timing & utilization reports and enforce Sprint 1/2 signoff ceilings."""

import argparse
import re
import sys
from pathlib import Path


def parse_timing(timing_path: Path) -> tuple[float, float, float]:
    text = timing_path.read_text(encoding="utf-8", errors="replace")
    # Match the Design Timing Summary row:
    # WNS(ns) TNS(ns) TNS Failing Endpoints TNS Total Endpoints WHS(ns) THS(ns) ...
    match = re.search(
        r"WNS\(ns\)\s+TNS\(ns\)\s+.*?\n\s*-+\s+-+.*?\n\s*"
        r"([-+]?\d+(?:\.\d+)?)\s+([-+]?\d+(?:\.\d+)?)\s+\d+\s+\d+\s+([-+]?\d+(?:\.\d+)?)",
        text,
        re.DOTALL,
    )
    if not match:
        raise ValueError(f"Could not parse WNS/TNS/WHS from {timing_path}")
    return float(match.group(1)), float(match.group(2)), float(match.group(3))


def parse_async_recovery(async_path: Path) -> float | None:
    text = async_path.read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r"^\s*\*\*async_default\*\*\s+\S+\s+\S+\s+([-+]?\d+(?:\.\d+)?)",
        text,
        re.MULTILINE,
    )
    if not match:
        return None
    return float(match.group(1))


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


def parse_control_sets(cs_path: Path) -> int:
    text = cs_path.read_text(encoding="utf-8", errors="replace")
    patterns = (
        r"Number of unique control sets\s*:\s*(\d+)",
        r"Unique Control Sets\s*\|\s*(\d+)",
        r"Number of control sets\s*:\s*(\d+)",
    )
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return int(m.group(1))
    raise ValueError(f"Could not parse unique control sets from {cs_path}")


def parse_drc_counts(drc_path: Path, drc_ids: list[str]) -> dict[str, int]:
    text = drc_path.read_text(encoding="utf-8", errors="replace")
    counts: dict[str, int] = {}
    for drc_id in drc_ids:
        # Match detailed DRC violation headers (e.g. "ULMTCS-1#1 Warning") or summary rows with >0 count
        detail_hits = re.findall(rf"\b{re.escape(drc_id)}#\d+\b", text)
        summary_match = re.search(
            rf"\|\s*{re.escape(drc_id)}\s*\|[^|\n]*\|[^|\n]*\|\s*(\d+)\s*\|",
            text,
        )
        summary_cnt = int(summary_match.group(1)) if summary_match else 0
        counts[drc_id] = max(len(detail_hits), summary_cnt)
    return counts


def parse_hier_module_luts(util_hier_path: Path, inst_name: str) -> int:
    text = util_hier_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(
        rf"^\|\s*{re.escape(inst_name)}\s*\|\s*[^|\n]+\|\s*(\d+)\s*\|",
        text,
        re.MULTILINE,
    )
    if not m:
        raise ValueError(f"Could not find instance '{inst_name}' in {util_hier_path}")
    return int(m.group(1))


def main() -> int:
    ap = argparse.ArgumentParser(description="Check Vivado post-route timing and resource signoff.")
    ap.add_argument("--timing", required=True, type=Path, help="Path to post_route_timing.rpt")
    ap.add_argument("--util", required=True, type=Path, help="Path to post_route_util.rpt")
    ap.add_argument("--min-wns", type=float, default=0.0, help="Minimum allowed WNS in ns")
    ap.add_argument("--min-whs", type=float, default=None, help="Minimum allowed WHS in ns")
    ap.add_argument("--max-luts", type=int, default=35000, help="Maximum allowed Slice LUTs")
    ap.add_argument("--max-dsps", type=int, default=32, help="Maximum allowed DSP48E1 slices")
    ap.add_argument("--max-brams", type=float, default=44.0, help="Maximum allowed BRAM36 tiles")
    ap.add_argument("--control-sets", type=Path, default=None, help="Path to post_route_control_sets.rpt")
    ap.add_argument("--max-control-sets", type=int, default=None, help="Maximum allowed unique control sets")
    ap.add_argument("--drc", type=Path, default=None, help="Path to post_route_drc.rpt")
    ap.add_argument(
        "--forbid-drc",
        type=str,
        default=None,
        help="Comma-separated DRC rule IDs that must have 0 occurrences (e.g. ULMTCS-1,REQP-1839)",
    )
    ap.add_argument("--async-timing", type=Path, default=None, help="Path to post_route_async_timing.rpt")
    ap.add_argument(
        "--min-async-recovery",
        type=float,
        default=None,
        help="Minimum allowed **async_default** recovery WNS in ns",
    )
    ap.add_argument("--util-hier", type=Path, default=None, help="Path to post_route_util_hier.rpt")
    ap.add_argument(
        "--max-module-luts",
        action="append",
        default=[],
        help="Hierarchical instance LUT ceiling as inst:limit (e.g. u_k1_sponge:3200)",
    )
    args = ap.parse_args()

    if not args.timing.is_file() or not args.util.is_file():
        print(f"ERROR: Missing report file(s): timing={args.timing}, util={args.util}", file=sys.stderr)
        return 1

    try:
        wns, tns, whs = parse_timing(args.timing)
        luts, dsps, brams = parse_utilization(args.util)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    checks: list[tuple[str, object, str, bool]] = [
        ("WNS (ns)", wns, f">= {args.min_wns}", wns >= args.min_wns),
        ("TNS (ns)", tns, "== 0.0", tns == 0.0),
    ]
    if args.min_whs is not None:
        checks.append(("WHS (ns)", whs, f">= {args.min_whs}", whs >= args.min_whs))

    checks.extend(
        [
            ("Slice LUTs", luts, f"<= {args.max_luts}", luts <= args.max_luts),
            ("DSP48E1", dsps, f"<= {args.max_dsps}", dsps <= args.max_dsps),
            ("BRAM36", brams, f"<= {args.max_brams}", brams <= args.max_brams),
        ]
    )

    if args.max_control_sets is not None:
        if args.control_sets is None or not args.control_sets.is_file():
            print("ERROR: --max-control-sets requires a valid --control-sets report", file=sys.stderr)
            return 1
        try:
            cs_count = parse_control_sets(args.control_sets)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        checks.append(
            ("Control Sets", cs_count, f"<= {args.max_control_sets}", cs_count <= args.max_control_sets)
        )

    if args.forbid_drc:
        if args.drc is None or not args.drc.is_file():
            print("ERROR: --forbid-drc requires a valid --drc report", file=sys.stderr)
            return 1
        drc_ids = [item.strip() for item in args.forbid_drc.split(",") if item.strip()]
        drc_counts = parse_drc_counts(args.drc, drc_ids)
        for drc_id in drc_ids:
            cnt = drc_counts[drc_id]
            checks.append((f"DRC {drc_id}", cnt, "== 0", cnt == 0))

    if args.min_async_recovery is not None:
        async_rpt = args.async_timing if args.async_timing is not None else args.timing
        if not async_rpt.is_file():
            print(f"ERROR: Missing async timing report: {async_rpt}", file=sys.stderr)
            return 1
        async_rec = parse_async_recovery(async_rpt)
        if async_rec is None:
            checks.append(("Async Recov", "0 paths", f">= {args.min_async_recovery}", True))
        else:
            checks.append(
                ("Async Recov", async_rec, f">= {args.min_async_recovery}", async_rec >= args.min_async_recovery)
            )

    if args.max_module_luts:
        if args.util_hier is None or not args.util_hier.is_file():
            print("ERROR: --max-module-luts requires a valid --util-hier report", file=sys.stderr)
            return 1
        for spec in args.max_module_luts:
            for item in spec.split(","):
                item = item.strip()
                if not item:
                    continue
                if ":" not in item:
                    print(f"ERROR: Invalid --max-module-luts '{item}', expected inst:limit", file=sys.stderr)
                    return 1
                inst_name, limit_str = item.split(":", 1)
                limit = int(limit_str)
                try:
                    mod_luts = parse_hier_module_luts(args.util_hier, inst_name.strip())
                except ValueError as exc:
                    print(f"ERROR: {exc}", file=sys.stderr)
                    return 1
                checks.append((f"LUT {inst_name.strip()}", mod_luts, f"<= {limit}", mod_luts <= limit))

    all_ok = True
    print("=== MCSA-Lite v2.0 Vivado Signoff Check ===")
    for name, val, target, ok in checks:
        status = "PASS" if ok else "FAIL"
        print(f"  {name:<16}: {str(val):<10} (target {target}) -> {status}")
        if not ok:
            all_ok = False

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
