# Board results: Cold-A and Warm-A, all three levels

Measured on a Digilent Nexys A7-100T (XC7A100T-1CSG324C) at 150 MHz, with the on-chip 64-bit
HPM cycle counter (`total_cyc`). The bitstreams were rebuilt on 2026-12-24 with the hint-FIFO
fix (`docs/hint_fifo_silicon_bug.md`). Signoff for both builds: WNS +0.148 / +0.139 ns,
TNS 0, WHS +0.111 ns, and 0 `ULMTCS-1` / `REQP-1839` / `REQP-1840` / `RBOR-1` DRCs.
The post-route reports are next to this file.

- **Cold-A** (headline): host write to `BANK_MAT_A` invalidates the rho tag before the job, so Matrix A
  is regenerated from rho (`cache_hit = 0` asserted).
- **Warm-A**: the same key (Sign/KeyGen) or the same public key (Verify) as the previous job, so Matrix A
  is reused from the BRAM cache (`cache_hit = 1` asserted). This is a separate result, not the headline.
- **Correctness:** every measured job is checked against NIST ACVP on the board:
  - KeyGen pk/sk;
  - all 15 deterministic SigGen vectors per level, bit-exact signature, Cold-A and Warm-A;
  - SigVer `valid`.

  That is 90 board signatures per build and 180 in total, all bit-exact.

Reproduce: `python3 host/bench_cold_warm.py --build-tag NUM_CTX1 --json docs/bench/cold_warm_numctx1.json`
then `python3 host/bench_report.py --run <json>:<post_route_util.rpt> ...`.

## Area (post-route, XC7A100T-1)
| Build | NUM_CTX | Clock | LUT | FF | DSP | BRAM tiles |
|---|---:|---:|---:|---:|---:|---:|
| NUM_CTX1 | 1 | 150 MHz | 34,492 | 21,647 | 32 | 30 |
| NUM_CTX2 | 2 | 150 MHz | 40,327 | 24,433 | 32 | 57 |

## Cold-A (headline: Matrix A expanded from rho on every job)

| Build | Level | Op | Cycles | µs | LUT·µs (×10⁶) | DSP·µs | BRAM·µs |
|---|---|---|---:|---:|---:|---:|---:|
| NUM_CTX1 | ML-DSA-44 | KeyGen | 6,735 | 44.90 | 1.549 | 1,437 | 1,347 |
| NUM_CTX1 | ML-DSA-44 | Sign | 23,102 | 154.01 | 5.312 | 4,928 | 4,620 |
| NUM_CTX1 | ML-DSA-44 | Verify | 7,134 | 47.56 | 1.640 | 1,522 | 1,427 |
| NUM_CTX1 | ML-DSA-65 | KeyGen | 11,788 | 78.59 | 2.711 | 2,515 | 2,358 |
| NUM_CTX1 | ML-DSA-65 | Sign | 37,711 | 251.41 | 8.671 | 8,045 | 7,542 |
| NUM_CTX1 | ML-DSA-65 | Verify | 12,413 | 82.75 | 2.854 | 2,648 | 2,483 |
| NUM_CTX1 | ML-DSA-87 | KeyGen | 20,874 | 139.16 | 4.800 | 4,453 | 4,175 |
| NUM_CTX1 | ML-DSA-87 | Sign | 52,012 | 346.75 | 11.960 | 11,096 | 10,402 |
| NUM_CTX1 | ML-DSA-87 | Verify | 21,823 | 145.49 | 5.018 | 4,656 | 4,365 |
| NUM_CTX2 | ML-DSA-44 | KeyGen | 6,756 | 45.04 | 1.816 | 1,441 | 2,567 |
| NUM_CTX2 | ML-DSA-44 | Sign | 23,497 | 156.65 | 6.317 | 5,013 | 8,929 |
| NUM_CTX2 | ML-DSA-44 | Verify | 7,159 | 47.73 | 1.925 | 1,527 | 2,720 |
| NUM_CTX2 | ML-DSA-65 | KeyGen | 11,821 | 78.81 | 3.178 | 2,522 | 4,492 |
| NUM_CTX2 | ML-DSA-65 | Sign | 37,933 | 252.88 | 10.198 | 8,092 | 14,414 |
| NUM_CTX2 | ML-DSA-65 | Verify | 12,454 | 83.03 | 3.348 | 2,657 | 4,733 |
| NUM_CTX2 | ML-DSA-87 | KeyGen | 20,939 | 139.59 | 5.629 | 4,467 | 7,957 |
| NUM_CTX2 | ML-DSA-87 | Sign | 52,259 | 348.39 | 14.050 | 11,149 | 19,858 |
| NUM_CTX2 | ML-DSA-87 | Verify | 21,894 | 145.96 | 5.886 | 4,671 | 8,320 |

## Warm-A (same key / same public key: rho-cache hit, Matrix A reused)

| Build | Level | Op | Cycles | µs | LUT·µs (×10⁶) | DSP·µs | BRAM·µs |
|---|---|---|---:|---:|---:|---:|---:|
| NUM_CTX1 | ML-DSA-44 | KeyGen | 2,898 | 19.32 | 0.666 | 618 | 580 |
| NUM_CTX1 | ML-DSA-44 | Sign | 19,146 | 127.64 | 4.403 | 4,084 | 3,829 |
| NUM_CTX1 | ML-DSA-44 | Verify | 2,901 | 19.34 | 0.667 | 619 | 580 |
| NUM_CTX1 | ML-DSA-65 | KeyGen | 4,238 | 28.25 | 0.975 | 904 | 848 |
| NUM_CTX1 | ML-DSA-65 | Sign | 29,437 | 196.24 | 6.769 | 6,280 | 5,887 |
| NUM_CTX1 | ML-DSA-65 | Verify | 4,005 | 26.70 | 0.921 | 854 | 801 |
| NUM_CTX1 | ML-DSA-87 | KeyGen | 5,153 | 34.35 | 1.185 | 1,099 | 1,031 |
| NUM_CTX1 | ML-DSA-87 | Sign | 35,478 | 236.52 | 8.158 | 7,569 | 7,096 |
| NUM_CTX1 | ML-DSA-87 | Verify | 5,792 | 38.61 | 1.332 | 1,236 | 1,158 |
| NUM_CTX2 | ML-DSA-44 | KeyGen | 2,942 | 19.61 | 0.791 | 628 | 1,118 |
| NUM_CTX2 | ML-DSA-44 | Sign | 19,527 | 130.18 | 5.250 | 4,166 | 7,420 |
| NUM_CTX2 | ML-DSA-44 | Verify | 2,909 | 19.39 | 0.782 | 621 | 1,105 |
| NUM_CTX2 | ML-DSA-65 | KeyGen | 4,264 | 28.43 | 1.146 | 910 | 1,620 |
| NUM_CTX2 | ML-DSA-65 | Sign | 29,662 | 197.75 | 7.975 | 6,328 | 11,272 |
| NUM_CTX2 | ML-DSA-65 | Verify | 4,022 | 26.81 | 1.081 | 858 | 1,528 |
| NUM_CTX2 | ML-DSA-87 | KeyGen | 5,192 | 34.61 | 1.396 | 1,108 | 1,973 |
| NUM_CTX2 | ML-DSA-87 | Sign | 35,679 | 237.86 | 9.592 | 7,612 | 13,558 |
| NUM_CTX2 | ML-DSA-87 | Verify | 5,814 | 38.76 | 1.563 | 1,240 | 2,209 |

Sign cycles are the least-squares fit `base + per_attempt × attempts` over all deterministic ACVP vectors, evaluated at the FIPS 204 expected attempt count. KeyGen and Verify use one ACVP vector each (fixed-latency operations). Area-time products use whole-design post-route area (including the UART/MMIO shell) for every operation.

### Sign attempt model (Cold-A, cycles = base + per_attempt × attempts)

| Build | Level | base | per attempt | vectors | mean attempts in vectors | FIPS 204 E[attempts] |
|---|---|---:|---:|---:|---:|---:|
| NUM_CTX1 | ML-DSA-44 | 9,163 | 3,280 | 15 | 3.60 | 4.25 |
| NUM_CTX1 | ML-DSA-65 | 15,595 | 4,336 | 15 | 4.80 | 5.10 |
| NUM_CTX1 | ML-DSA-87 | 27,868 | 6,271 | 15 | 4.93 | 3.85 |
| NUM_CTX2 | ML-DSA-44 | 9,261 | 3,350 | 15 | 3.60 | 4.25 |
| NUM_CTX2 | ML-DSA-65 | 15,750 | 4,349 | 15 | 4.80 | 5.10 |
| NUM_CTX2 | ML-DSA-87 | 28,055 | 6,287 | 15 | 4.93 | 3.85 |
