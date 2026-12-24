#!/usr/bin/env python3
"""Curated prior-work FPGA ML-DSA / Dilithium results (eval_plan claim C8) -> results/compare/prior_work.json.

Every non-null number below was read from the cited source document (fetched 2026-12-24 and 2026-12-25; the SHA-256
of the fetched file is recorded per entry) at the table/page given in "table_ref".  Nothing is filled
from memory: when a value is not in the fetched text the field is null and "notes" says why.
"secondary" entries were not available as primary full text; their numbers come from the
comparison table of another fetched paper, named in "fetched_from".

Values are recorded exactly as reported.  Derived quantities (e.g. us = cycles / f when a paper gives
only cycles, or Land et al.'s pre + op sums) are produced by host/compare_report.py and labelled there.

Usage: python3 host/compare_prior_work.py [--out docs/validation/results/compare/prior_work.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from ops.toolchain_manifest import manifest  # noqa: E402

MAP = {"Dilithium2": "ML-DSA-44", "Dilithium3": "ML-DSA-65", "Dilithium5": "ML-DSA-87"}


def r(param_paper, maps_to, *, kg_cyc=None, kg_us=None, sg_cyc=None, sg_us=None, sg_best_cyc=None, sg_best_us=None,
      vf_cyc=None, vf_us=None, freq=None, area=None, extra=None, table_ref=""):
    d = {"param_set_paper": param_paper, "maps_to": maps_to,
         "freq_mhz": freq, "area": area,
         "keygen": {"cycles": kg_cyc, "us": kg_us},
         "sign_avg": {"cycles": sg_cyc, "us": sg_us},
         "sign_best": {"cycles": sg_best_cyc, "us": sg_best_us},
         "verify": {"cycles": vf_cyc, "us": vf_us},
         "table_ref": table_ref}
    if extra:
        d["extra"] = extra
    return d


def area(lut, ff, dsp, bram, bram_unit, scope):
    return {"lut": lut, "ff": ff, "dsp": dsp, "bram": bram, "bram_unit": bram_unit, "scope": scope}


ENTRIES = [
    # ------------------------------------------------------------------------------------------
    {
        "id": "beckwith_fpt2021",
        "title": "High-Performance Hardware Implementation of CRYSTALS-Dilithium",
        "authors": "L. Beckwith, D. T. Nguyen, K. Gaj",
        "venue": "International Conference on Field-Programmable Technology (FPT)", "year": 2021,
        "doi_or_url": "IACR ePrint 2021/1451; https://people-ece.vse.gmu.edu/~kgaj/publications/conferences/GMU_FPT_2021_Dilithium.pdf",
        "fetched_from": "https://people-ece.vse.gmu.edu/~kgaj/publications/conferences/GMU_FPT_2021_Dilithium.pdf (author copy)",
        "fetched_sha256": "7f07925a24859910e54785123eb7a8330f468d63d21426e87666b61ff9a5326f",
        "source_type": "primary",
        "spec": "CRYSTALS-Dilithium round 3 (v3.1), pre-FIPS 204",
        "tool": "Vivado 2020.2; fmax from the Minerva optimisation tool",
        "levels_supported": "all three at run time (combined core)",
        "definitions": {
            "sign_definition": ("best (accepted on first attempt) and average; average 'largely depends on the average "
                                "number of attempts' 4.25/5.1/3.85 with 5.8K/8.1K/10.8K cycles per extra attempt "
                                "(Sec. VI) -> expected-attempt model (INFERRED: best + (E-1) x per-attempt reproduces Table V within ~0.3%), "
                                "not a measured mean"),
            "expand_a": "included in every operation (no Matrix-A cache)",
            "key_unpack": "included (Sign precomputation stage unpacks the secret key, Sec. V; Verify unpacks z and t1)",
            "mu_hash": None, "message_input": None,
            "output_pack": "Sign 'unloads the signature' (Sec. V); packing cost not separately stated",
            "io": None,
            "cache": "Cold-equivalent (A regenerated every operation)",
            "measurement": "cycle counts (simulation); fmax post-implementation via Minerva",
        },
        "results": [
            r("Dilithium-II", "ML-DSA-44", kg_cyc=4875, kg_us=19, sg_cyc=29876, sg_us=117, sg_best_cyc=10945, sg_best_us=43,
              vf_cyc=6582, vf_us=26, freq=256, area=area(53907, 28435, 16, 29, "BRAM36", "combined core, Virtex UltraScale+"),
              extra={"device_family": "Virtex UltraScale+"}, table_ref="Table V (Security Level 2, TW, VUS+)"),
            r("Dilithium-III", "ML-DSA-65", kg_cyc=8291, kg_us=32, sg_cyc=49437, sg_us=193, sg_best_cyc=16178, sg_best_us=63,
              vf_cyc=9724, vf_us=39, freq=256, area=area(53907, 28435, 16, 29, "BRAM36", "combined core, Virtex UltraScale+"),
              extra={"device_family": "Virtex UltraScale+"}, table_ref="Table V (Security Level 3, TW, VUS+)"),
            r("Dilithium-V", "ML-DSA-87", kg_cyc=14037, kg_us=121, sg_cyc=55070, sg_us=475, sg_best_cyc=24358, sg_best_us=210,
              vf_cyc=14642, vf_us=126, freq=116, area=area(53187, 28318, 16, 29, "BRAM36", "combined core, Artix-7"),
              extra={"device_family": "Artix-7"}, table_ref="Table V (Security Level 5, TW, A7)"),
            r("Dilithium-V", "ML-DSA-87", kg_cyc=14037, kg_us=81, sg_cyc=55070, sg_us=318, sg_best_cyc=23358, sg_best_us=141,
              vf_cyc=13642, vf_us=85, freq=173, area=area(54468, 28639, 16, 29, "BRAM36", "combined core, Kintex-7"),
              extra={"device_family": "Kintex-7"}, table_ref="Table V (Security Level 5, TW, K7)"),
            r("Dilithium-V", "ML-DSA-87", kg_cyc=14037, kg_us=55, sg_cyc=55070, sg_us=215, sg_best_cyc=23358, sg_best_us=95,
              vf_cyc=13642, vf_us=57, freq=256, area=area(53907, 28435, 16, 29, "BRAM36", "combined core, Virtex UltraScale+"),
              extra={"device_family": "Virtex UltraScale+"}, table_ref="Table V (Security Level 5, TW, VUS+)"),
        ],
        "notes": ["Table V lists Verify-V as 14,642 cycles on A7 but 13,642 on K7/VUS+, and Sign-best-V 24,358 (A7) vs "
                  "23,358; recorded as printed.",
                  "Table IV gives per-operation module areas (Keygen 29,021 LUT, Sign 42,440, Verify 39,341, Combined 53,187)."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "land_cardis2021",
        "title": "A Hard Crystal - Implementing Dilithium on Reconfigurable Hardware",
        "authors": "G. Land, P. Sasdrich, T. Güneysu",
        "venue": "CARDIS 2021 (Smart Card Research and Advanced Applications)", "year": 2021,
        "doi_or_url": "IACR ePrint 2021/355 (https://ia.cr/2021/355)",
        "fetched_from": "https://web.archive.org/web/2023id_/https://eprint.iacr.org/2021/355.pdf (ePrint behind a bot check)",
        "fetched_sha256": "a7ada56cc9c73925a67741f10a1b2767ff6bd58d5cd7376599458c550fb1406f",
        "source_type": "primary",
        "spec": "CRYSTALS-Dilithium round 3, pre-FIPS 204",
        "tool": "Vivado 2020.1, post place-and-route, XC7A100T",
        "levels_supported": "one parameter set per build (full core per level)",
        "definitions": {
            "sign_definition": ("measured average over 1000 executions on random inputs (Sec. 4.2); Sign excludes the "
                                "separate Sign_pre operation (ExpandA + NTT of s1, s2, t0); best case (first iteration) "
                                "19,423 / 26,979 / 36,609 cycles"),
            "expand_a": "NOT in Sign/Verify cycles: done by the separate Sign_pre / Verify_pre operations (A stored for reuse)",
            "key_unpack": "excluded (separate Store operation)",
            "mu_hash": "excluded (separate Digest_msg operation)",
            "message_input": "excluded", "output_pack": "excluded (separate Load operation)", "io": "excluded",
            "cache": ("Sign/Verify columns are Warm-equivalent (A precomputed); Sign_pre + Sign and Verify_pre + Verify "
                      "are Cold-equivalent (paper Table 5 us for level III match the sums)"),
            "measurement": "average over 1000 random inputs; Verify for valid signatures only",
        },
        "results": [
            r("Dilithium-II", "ML-DSA-44", kg_cyc=18761, sg_cyc=66966, vf_cyc=8770, freq=163,
              area=area(27433, 10681, 45, 15, "unspecified (text: 18K BRAM primitives for polynomial memory)", "full core"),
              extra={"sign_pre_cycles": 9647, "verify_pre_cycles": 10917, "sign_best_excl_pre_cycles": 19423,
                     "ops_per_s_reported": {"keygen": 8692, "sign_pre": 16905, "sign": 2435, "verify_pre": 14938, "verify": 18595},
                     "device_family": "Artix-7"},
              table_ref="Table 2 (II, full), Sec. 4.2 best case"),
            r("Dilithium-III", "ML-DSA-65", kg_cyc=33102, kg_us=229, sg_cyc=105129, sg_us=852, vf_cyc=12084, vf_us=222, freq=145,
              area=area(30900, 11372, 45, 21, "unspecified (text: 18K BRAM primitives for polynomial memory)", "full core"),
              extra={"sign_pre_cycles": 18089, "verify_pre_cycles": 19966, "sign_best_excl_pre_cycles": 26979,
                     "us_note": "Table 5 us (229/852/222) include Sign_pre / Verify_pre",
                     "ops_per_s_reported": {"keygen": 4368, "sign_pre": 7993, "sign": 1375, "verify_pre": 7242, "verify": 11966},
                     "device_family": "Artix-7"},
              table_ref="Table 2 (III, full); Table 5 (Dilithium-III F)"),
            r("Dilithium-V", "ML-DSA-87", kg_cyc=50982, sg_cyc=112145, vf_cyc=16462, freq=140,
              area=area(44653, 13814, 45, 31, "unspecified (text: 18K BRAM primitives for polynomial memory)", "full core"),
              extra={"sign_pre_cycles": 33767, "verify_pre_cycles": 36250, "sign_best_excl_pre_cycles": 36609,
                     "ops_per_s_reported": {"keygen": 2750, "sign_pre": 4152, "sign": 1250, "verify_pre": 3868, "verify": 8517},
                     "device_family": "Artix-7"},
              table_ref="Table 2 (V, full)"),
        ],
        "notes": ["Beckwith et al. FPT'21 Table V quotes Land et al. as Sign 29,057/76,613 (II) etc., i.e. pre + op sums; "
                  "the primary values are used here.",
                  "Table 2 also lists smaller single-task cores (keygen/sign/verify) per level; not used."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "zhao_tches2022",
        "title": "A Compact and High-Performance Hardware Architecture for CRYSTALS-Dilithium",
        "authors": "C. Zhao, N. Zhang, H. Wang, B. Yang, W. Zhu, Z. Li, M. Zhu, S. Yin, S. Wei, L. Liu",
        "venue": "IACR TCHES 2022(1), pp. 270-295", "year": 2022,
        "doi_or_url": "https://doi.org/10.46586/tches.v2022.i1.270-295",
        "fetched_from": "https://web.archive.org/web/20251121235517id_/https://tches.iacr.org/index.php/TCHES/article/download/9297/8863",
        "fetched_sha256": "6a78f67b30d321dd4ff4085badaff80d3b74689926f75667859cd7240eab73fe",
        "source_type": "primary",
        "spec": "CRYSTALS-Dilithium round 3, pre-FIPS 204",
        "tool": "Xilinx Artix-7 fabric (XC7Z020); tool version not stated in the fetched text",
        "levels_supported": "all three at run time",
        "definitions": {
            "sign_definition": ("averages over 10,000 simulations (Sec. 5.1): Sign_min / Sign_avg without changing the "
                                "secret key, and Sign_avg with new secret keys (includes key unpacking); Table 5 cycles "
                                "'are average values and do not include the execution time for precalculation'"),
            "expand_a": "included (Matrix A computed on the fly by the KECCAK module, Sec. 5.1)",
            "key_unpack": "excluded in Sign_avg(a); included in Sign_avg(b) 'with new keys'",
            "mu_hash": None,
            "message_input": "excluded ('do not include the time for message input')",
            "output_pack": "excluded (results stay in BRAM; core does not pack and send results, Sec. 5.2)",
            "io": "excluded",
            "cache": "Cold-equivalent for A (on the fly); key precalculation excluded from Table 5",
            "measurement": "average cycle counts over 10,000 simulations (KeyGen_avg, Verify_avg; Verify valid signatures only); fmax 96.9 MHz",
        },
        "results": [
            r("Dilithium2 (NIST level 2)", "ML-DSA-44", kg_cyc=4172, sg_cyc=28091, sg_best_cyc=8361, vf_cyc=4422, freq=96.9,
              area=area(29998, 10366, 10, 11, "BRAM36", "whole design (Table 3)"),
              extra={"sign_avg_new_keys_cycles": 31600, "device_family": "Artix-7 (XC7Z020)"}, table_ref="Table 3, Table 4"),
            r("Dilithium3 (NIST level 3)", "ML-DSA-65", kg_cyc=5851, sg_cyc=44706, sg_best_cyc=11399, vf_cyc=6181, freq=96.9,
              area=area(29998, 10366, 10, 11, "BRAM36", "whole design (Table 3)"),
              extra={"sign_avg_new_keys_cycles": 49496, "device_family": "Artix-7 (XC7Z020)"}, table_ref="Table 3, Table 4"),
            r("Dilithium5 (NIST level 5)", "ML-DSA-87", kg_cyc=8765, sg_cyc=48996, sg_best_cyc=15790, vf_cyc=9039, freq=96.9,
              area=area(29998, 10366, 10, 11, "BRAM36", "whole design (Table 3)"),
              extra={"sign_avg_new_keys_cycles": 55321, "device_family": "Artix-7 (XC7Z020)"}, table_ref="Table 3, Table 4"),
        ],
        "notes": ["Paper reports OP/s, not us; us in the comparison are derived as cycles / 96.9 MHz.",
                  "BRAM: 'nine dual-port 36k BRAMs' in the BRAM array (Sec. 3) + 2 in NTT = 11."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "truong_access2024",
        "title": "Efficient Low-Latency Hardware Architecture for Module-Lattice-Based Digital Signature Standard",
        "authors": "Q. D. Truong, P. N. Duong, H. Lee",
        "venue": "IEEE Access, vol. 12 (open access; fetched pages 32403-32406 hold the results)", "year": 2024,
        "doi_or_url": "https://doi.org/10.1109/ACCESS.2024.3370470",
        "fetched_from": ("https://web.archive.org/web/2025id_/https://ieeexplore.ieee.org/ielx7/6287639/10380310/"
                         "10445248.pdf (6-page extract; Table 3 is an image and was not readable)"),
        "fetched_sha256": "f88ef9a2f10cbab2039472137909834dfa55cf5b4c2a73f1e962a8d3f4469f12",
        "source_type": "primary",
        "spec": "FIPS 204 initial public draft (ipd, Aug. 2023)",
        "tool": "Vivado 2022.2, Virtex UltraScale+ (exact part not in the fetched text)",
        "levels_supported": "all three (combined architecture)",
        "definitions": {
            "sign_definition": ("best case (first-iteration accept) and average = best + per-attempt x (E[attempts]-1) "
                                "with E = 4.25/5.1/3.85 and per-attempt 5,665/7,658/10,340 cycles (Sec. IV-A) -> "
                                "expected-attempt model"),
            "expand_a": "included (A sampled per operation; KeyGen/Verify interval depends on A rejection rate)",
            "key_unpack": "included ('overall execution time, including the data input, unpack and pack signature and keypair')",
            "mu_hash": None,
            "message_input": "message processed at 8 bytes/cycle; whether included in the quoted average is not stated",
            "output_pack": "included", "io": "data input included (on-chip interface, not a host link)",
            "cache": "Cold-equivalent; Verify with unchanged public key quoted separately (3,179/4,819/7,232 cycles)",
            "measurement": "average of 1000 executions (KeyGen/Verify); Verify for valid signatures only",
        },
        "results": [
            r("ML-DSA-44 (ipd)", "ML-DSA-44", kg_cyc=3320, sg_cyc=29219, sg_best_cyc=10804, vf_cyc=4137, freq=300,
              area=area(49753, 23477, 16, 27.5, "BRAM36", "complete design (Sec. IV-A)"),
              extra={"verify_same_pk_cycles": 3179, "device_family": "Virtex UltraScale+"}, table_ref="Sec. IV-A text"),
            r("ML-DSA-65 (ipd)", "ML-DSA-65", kg_cyc=5330, sg_cyc=46274, sg_best_cyc=14859, vf_cyc=5846, freq=300,
              area=area(49753, 23477, 16, 27.5, "BRAM36", "complete design (Sec. IV-A)"),
              extra={"verify_same_pk_cycles": 4819, "device_family": "Virtex UltraScale+"}, table_ref="Sec. IV-A text"),
            r("ML-DSA-87 (ipd)", "ML-DSA-87", kg_cyc=8226, sg_cyc=50848, sg_best_cyc=21199, vf_cyc=8062, freq=300,
              area=area(49753, 23477, 16, 27.5, "BRAM36", "complete design (Sec. IV-A)"),
              extra={"verify_same_pk_cycles": 7232, "device_family": "Virtex UltraScale+"}, table_ref="Sec. IV-A text"),
        ],
        "notes": ["Reported us are in Table 3 (image, not extracted): us left null; comparison derives cycles / 300 MHz."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "norga_mldsa_osh_date2026",
        "title": "ML-DSA-OSH: An Efficient, Open-Source Hardware Implementation of ML-DSA",
        "authors": "Q. Norga, S. Kundu, I. Verbauwhede",
        "venue": "DATE 2026 (Design, Automation & Test in Europe); full version also IACR ePrint 2025/2337", "year": 2026,
        "doi_or_url": "https://doi.org/10.23919/DATE69613.2026.11539720; https://github.com/KULeuven-COSIC/ML-DSA-OSH",
        "fetched_from": "https://lirias.kuleuven.be/retrieve/b76a5425-31d5-419c-bf40-f2e8b1f1d371 (Full Version); venue from repo CITATION",
        "fetched_sha256": "91d135fe18ccf8b33d851143c080495133a3589e622395cfa5d36d6e482305b4",
        "source_type": "primary",
        "spec": "FIPS 204 (final)",
        "tool": "Vivado 2021.1, ZCU102 (Zynq UltraScale+), 230 MHz clock constraint",
        "levels_supported": "all three at run time (combined)",
        "definitions": {
            "sign_definition": "average clock cycles (method of averaging not stated in the fetched text)",
            "expand_a": "included (A sampled and fully stored per operation; derived from Beckwith et al.)",
            "key_unpack": "included (pre-computation stage decodes the secret key, Sec. III-D)",
            "mu_hash": None, "message_input": None, "output_pack": None, "io": None,
            "cache": "Cold-equivalent (no cross-operation A cache described)",
            "measurement": "simulation cycle counts; ACVP deterministic vectors used for functional check",
        },
        "results": [
            r("ML-DSA-44", "ML-DSA-44", kg_cyc=4872, kg_us=21, sg_cyc=24283, sg_us=106, vf_cyc=6637, vf_us=29, freq=230,
              area=area(54942, 29309, 16, 29, "BRAM36", "combined design (Table II)"),
              extra={"device_family": "Zynq UltraScale+ (ZCU102)"}, table_ref="Table II, Table III (Ours)"),
            r("ML-DSA-65", "ML-DSA-65", kg_cyc=8291, kg_us=36, sg_cyc=32800, sg_us=143, vf_cyc=9730, vf_us=42, freq=230,
              area=area(54942, 29309, 16, 29, "BRAM36", "combined design (Table II)"),
              extra={"device_family": "Zynq UltraScale+ (ZCU102)"}, table_ref="Table II, Table III (Ours)"),
            r("ML-DSA-87", "ML-DSA-87", kg_cyc=14033, kg_us=61, sg_cyc=37592, sg_us=160, vf_cyc=14642, vf_us=64, freq=230,
              area=area(54942, 29309, 16, 29, "BRAM36", "combined design (Table II)"),
              extra={"device_family": "Zynq UltraScale+ (ZCU102)"}, table_ref="Table II, Table III (Ours)"),
        ],
        "notes": ["Sec. IV-B text gives ML-DSA-65 Verify as 63.66 us, but Table III gives 9,730 cycles / 42 us "
                  "(63.66 us = 14,642 cycles / 230 MHz, the ML-DSA-87 Verify count); Table III is used.",
                  "Open source: re-synthesis on XC7A100T-1 is a Phase-B (P1) item, not done here."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "gupta_tcas1_2023",
        "title": "Lightweight hardware accelerator for post-quantum digital signature CRYSTALS-Dilithium",
        "authors": "N. Gupta, A. Jati, A. Chattopadhyay, G. Jha",
        "venue": "IEEE TCAS-I, vol. 70, no. 8, pp. 3234-3243", "year": 2023,
        "doi_or_url": None,
        "fetched_from": "SECONDARY: ML-DSA-OSH Full Version, Table III row [16]; Sign definition from Truong et al. 2024 Sec. IV-B",
        "fetched_sha256": "91d135fe18ccf8b33d851143c080495133a3589e622395cfa5d36d6e482305b4",
        "source_type": "secondary",
        "spec": "CRYSTALS-Dilithium round 3 (level V only), pre-FIPS 204",
        "tool": None, "levels_supported": "Dilithium-V only",
        "definitions": {
            "sign_definition": "best case only, per Truong et al. 2024 ('only provides data for the best-case scenario')",
            "expand_a": None, "key_unpack": None, "mu_hash": None, "message_input": None, "output_pack": None,
            "io": None, "cache": None, "measurement": None,
        },
        "results": [
            r("Dilithium-V", "ML-DSA-87", kg_cyc=63200, kg_us=161, sg_best_cyc=113900, sg_best_us=291, vf_cyc=67900, vf_us=173,
              freq=391, area=area(13975, 6845, 35, 4, "unspecified", "as quoted by ML-DSA-OSH Table III"),
              extra={"device_family": "UltraScale+ (Zynq UltraScale+ per Truong et al.)"},
              table_ref="ML-DSA-OSH Table III row [16]"),
        ],
        "notes": ["Primary paper (IEEE, paywalled) not fetched; numbers unverified against the original."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "wu_isp2024",
        "title": "An efficient hardware implementation of crystal-dilithium on FPGA",
        "authors": "Z. Wu, R. Chen, Y. Wang, Q. Wang, W. Peng",
        "venue": "Information Security and Privacy (ACISP 2024), Springer, pp. 64-83", "year": 2024,
        "doi_or_url": None,
        "fetched_from": "SECONDARY: ML-DSA-OSH Full Version, Table III row [17]",
        "fetched_sha256": "91d135fe18ccf8b33d851143c080495133a3589e622395cfa5d36d6e482305b4",
        "source_type": "secondary",
        "spec": "CRYSTALS-Dilithium round 3 (v3.1), pre-FIPS 204",
        "tool": None, "levels_supported": "one parameter set per build",
        "definitions": {"sign_definition": None, "expand_a": None, "key_unpack": None, "mu_hash": None,
                        "message_input": None, "output_pack": None, "io": None, "cache": None, "measurement": None},
        "results": [
            r("Dilithium-II", "ML-DSA-44", kg_cyc=5251, kg_us=46, sg_cyc=33503, sg_us=293, vf_cyc=4936, vf_us=43, freq=114.6,
              area=area(20621, 8104, 16, 8, "unspecified", "as quoted by ML-DSA-OSH Table III"),
              extra={"device_family": "Artix-7"}, table_ref="ML-DSA-OSH Table III row [17]"),
            r("Dilithium-III", "ML-DSA-65", kg_cyc=7871, kg_us=72, sg_cyc=53577, sg_us=491, vf_cyc=7610, vf_us=70, freq=109,
              area=area(23378, 9079, 8, 20, "unspecified", "as quoted by ML-DSA-OSH Table III"),
              extra={"device_family": "Artix-7"}, table_ref="ML-DSA-OSH Table III row [17]"),
            r("Dilithium-V", "ML-DSA-87", kg_cyc=12483, kg_us=109, sg_cyc=72179, sg_us=632, vf_cyc=11825, vf_us=103, freq=114.3,
              area=area(28791, 11338, 24, 8, "unspecified", "as quoted by ML-DSA-OSH Table III"),
              extra={"device_family": "Artix-7"}, table_ref="ML-DSA-OSH Table III row [17]"),
        ],
        "notes": ["Primary paper (Springer, paywalled) not fetched; operation definitions unknown. ML-DSA-OSH places "
                  "the Sign value in its 'SigGen' column, which it treats as average."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "wang_tvlsi2022",
        "title": "Efficient Implementation of Dilithium Signature Scheme on FPGA SoC Platform",
        "authors": "T. Wang, C. Zhang, P. Cao, D. Gu",
        "venue": "IEEE TVLSI, vol. 30, no. 9, pp. 1158-1171", "year": 2022,
        "doi_or_url": "https://doi.org/10.1109/TVLSI.2022.3179459",
        "fetched_from": "not fetched (paywalled); only bibliographic data and abstract seen",
        "fetched_sha256": None, "source_type": "not_obtained",
        "spec": "CRYSTALS-Dilithium round 3", "tool": None,
        "levels_supported": "three independent cores (per Truong et al. 2024)",
        "definitions": {"sign_definition": None, "expand_a": None,
                        "key_unpack": "bit packing/unpacking not in hardware (SW/HW co-design, per Truong et al. 2024)",
                        "mu_hash": None, "message_input": None, "output_pack": None, "io": None, "cache": None,
                        "measurement": None},
        "results": [],
        "notes": ["No numbers recorded: full text not available here. Zynq-7000 SW/HW co-design."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "adams_bridge_v3",
        "title": "Adams Bridge (Caliptra ML-DSA-87 accelerator) - ML-DSA documentation",
        "authors": "CHIPS Alliance", "venue": "open-source IP documentation (docs/AdamsBridge_MLDSA.md)", "year": 2026,
        "doi_or_url": "https://github.com/chipsalliance/adams-bridge",
        "fetched_from": "https://raw.githubusercontent.com/chipsalliance/adams-bridge/main/docs/AdamsBridge_MLDSA.md (2026-12-24)",
        "fetched_sha256": "01f43db4e23cb1b7192da783fdae12cc531f950af0c64bd0e391430db776a82c",
        "source_type": "primary", "platform_kind": "ASIC (no FPGA area published)",
        "spec": "FIPS 204, ML-DSA-87 only", "tool": "RTL simulation, SRAM_LATENCY = 1",
        "levels_supported": "ML-DSA-87 only",
        "definitions": {
            "sign_definition": ("v3.0 'Signing (Ave)' is a measured 4-round signature (FIPS 204 average is 3.85); "
                                "each extra round adds 26,694 cycles (unprotected)"),
            "expand_a": None, "key_unpack": None, "mu_hash": None,
            "message_input": "excluded ('excludes register input loading and output readback')",
            "output_pack": "readback excluded", "io": "excluded",
            "cache": None, "measurement": "RTL simulation, core busy rising to falling edge",
        },
        "results": [
            r("ML-DSA-87 (unprotected, v3.0)", "ML-DSA-87", kg_cyc=15199, sg_cyc=115093, sg_best_cyc=35012, vf_cyc=18252,
              freq=None, area=None,
              extra={"time_ms_at_400MHz": {"keygen": 0.038, "sign_avg": 0.288, "sign_1round": 0.088, "verify": 0.046},
                     "time_ms_at_600MHz": {"keygen": 0.025, "sign_avg": 0.192, "sign_1round": 0.058, "verify": 0.030},
                     "protected_v3_cycles": {"keygen": 17428, "sign_1round": 38036, "sign_avg": 126937, "verify": 18252},
                     "v2_cycles": {"keygen": 15600, "sign_1round": 26600, "sign_avg": 106400, "verify": 18800}},
              table_ref="'ML-DSA-87' performance tables (Unprotected / Protected)"),
        ],
        "notes": ["ASIC IP: shown as cycle-count context only; no LUT.us is computed."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "zhao_host2024",
        "title": "Sparse Polynomial Multiplication-Based High-Performance Hardware Implementation for CRYSTALS-Dilithium",
        "authors": "H. Zhao, C. Zhao, W. Zhu, B. Yang, S. Wei, L. Liu",
        "venue": "IEEE International Symposium on Hardware Oriented Security and Trust (HOST), pp. 150-159", "year": 2024,
        "doi_or_url": "https://doi.org/10.1109/HOST55342.2024.10545379",
        "fetched_from": ("article text from IEEE Xplore, supplied by the project owner on 2026-12-25 without table images; "
                         "table values from LightHD Table III row [21]"),
        "fetched_sha256": None, "source_type": "primary text, tables via LightHD",
        "spec": "CRYSTALS-Dilithium round 3, pre-FIPS 204",
        "tool": "Vivado 2020.2, default strategy; XC7A200T (speed grade not stated) and XCVU7P",
        "levels_supported": "all three at run time",
        "definitions": {
            "sign_definition": "average (method of averaging not stated in the text)",
            "expand_a": "included (rows are the ephemeral-key case, 'including the precomputation step', Sec. V-B)",
            "key_unpack": None, "mu_hash": None, "message_input": None, "output_pack": None, "io": None,
            "cache": "Cold-equivalent; static-key results (A precomputed) are reported separately",
            "measurement": "implementation results from Vivado; no board measurement stated",
        },
        "results": [
            r("Dilithium2", "ML-DSA-44", kg_cyc=3900, kg_us=32.8, sg_cyc=12800, sg_us=107.6, vf_cyc=4200, vf_us=35.3, freq=119,
              area=area(30304, 13559, 16, 28, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7 (XC7A200T)"}, table_ref="LightHD Table III row [21]"),
            r("Dilithium3", "ML-DSA-65", kg_cyc=6500, kg_us=54.6, sg_cyc=21400, sg_us=179.8, vf_cyc=6900, vf_us=58.0, freq=119,
              area=area(30304, 13559, 16, 28, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7 (XC7A200T)"}, table_ref="LightHD Table III row [21]"),
            r("Dilithium5", "ML-DSA-87", kg_cyc=10900, kg_us=91.6, sg_cyc=27600, sg_us=231.9, sg_best_cyc=14900, sg_best_us=126.0,
              vf_cyc=11500, vf_us=96.6, freq=119,
              area=area(30304, 13559, 16, 28, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7 (XC7A200T)", "sign_ops_ephemeral": 4313, "sign_ops_static": 5750},
              table_ref="LightHD Table III row [21]; Sec. V-B text (4,313 / 5,750 OP/s, best case 126 us)"),
        ],
        "notes": ["Cycle counts are rounded to 0.1k in the source. The level 5 average is confirmed by the primary text: "
                  "4,313 Sign OP/s with ephemeral keys = 231.9 us; 5,750 OP/s with static keys = 173.9 us.",
                  "Two-stage Sign: stage 2 of rejection loop n runs alongside stage 1 of loop n+1 (Sec. IV-B). "
                  "The paper says Beckwith et al. 2021 also overlaps the loop."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "lighthd_tc2026",
        "title": "LightHD: A Lightweight and High-Performance Hardware Accelerator of CRYSTALS-Dilithium",
        "authors": "Z. Ni, A. Khalid, Z. Zhang, Y. Cui, W. Liu, M. O'Neill",
        "venue": "IEEE Transactions on Computers, vol. 75, no. 5, pp. 2007-2019", "year": 2026,
        "doi_or_url": "https://doi.org/10.1109/TC.2026.3666457",
        "fetched_from": "IEEE Xplore PDF supplied by the project owner on 2026-12-25",
        "fetched_sha256": "20a4c9d49bc0eb3fb45cce5233c3f7a3f8c18c80d09994062bd04df309323307", "source_type": "primary",
        "spec": "CRYSTALS-Dilithium round 3 algorithms (256-bit tr), pre-FIPS 204",
        "tool": "Vivado 2020.1, XC7A200T; 212.8 MHz headline, 178.6 MHz on a -2 part",
        "levels_supported": "all three at run time (signer side; Verify is a separate side)",
        "definitions": {
            "sign_definition": "best case and average (method of averaging not stated)",
            "expand_a": "included (Algorithm 2 line 1; A is sampled into a small buffer during the operation, Sec. IV)",
            "key_unpack": None, "mu_hash": None, "message_input": None, "output_pack": None, "io": None,
            "cache": "Cold-equivalent (no stored A)", "measurement": "post place-and-route",
        },
        "results": [
            r("level 2", "ML-DSA-44", kg_cyc=4200, kg_us=19.7, sg_cyc=41400, sg_us=194.5, sg_best_cyc=12200, sg_best_us=57.3,
              vf_cyc=5500, vf_us=25.8, freq=212.8, area=area(20623, 13854, 8, 12, "unspecified", "signer side (Table II)"),
              extra={"device_family": "Artix-7 (XC7A200T)"}, table_ref="Table III"),
            r("level 3", "ML-DSA-65", kg_cyc=6400, kg_us=30.1, sg_cyc=68600, sg_us=322.4, sg_best_cyc=17800, sg_best_us=83.6,
              vf_cyc=8200, vf_us=38.5, freq=212.8, area=area(20623, 13854, 8, 12, "unspecified", "signer side (Table II)"),
              extra={"device_family": "Artix-7 (XC7A200T)"}, table_ref="Table III"),
            r("level 5", "ML-DSA-87", kg_cyc=10600, kg_us=49.8, sg_cyc=82900, sg_us=389.3, sg_best_cyc=25600, sg_best_us=120.3,
              vf_cyc=12400, vf_us=58.3, freq=212.8, area=area(20623, 13854, 8, 12, "unspecified", "signer side (Table II)"),
              extra={"device_family": "Artix-7 (XC7A200T)"}, table_ref="Table III"),
        ],
        "notes": ["Cycle counts are rounded to 0.1k in the source."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "cui_tc2025",
        "title": "High-performance hardware implementation of Crystals-Dilithium based on improved MDC-NTT",
        "authors": "Y. Cui, J. Zhong, B. Wang, T. Xu, C. Wang, W. Liu",
        "venue": "IEEE Transactions on Computers, vol. 74, no. 9, pp. 2896-2908", "year": 2025,
        "doi_or_url": None, "fetched_from": "SECONDARY: LightHD Table III row [23]",
        "fetched_sha256": "20a4c9d49bc0eb3fb45cce5233c3f7a3f8c18c80d09994062bd04df309323307", "source_type": "secondary",
        "spec": "CRYSTALS-Dilithium, pre-FIPS 204", "tool": None, "levels_supported": "all three",
        "definitions": {"sign_definition": "average, per LightHD (method not stated)", "expand_a": None, "key_unpack": None,
                        "mu_hash": None, "message_input": None, "output_pack": None, "io": None, "cache": None,
                        "measurement": None},
        "results": [
            r("level 2", "ML-DSA-44", kg_cyc=4800, kg_us=25.1, sg_cyc=28800, sg_us=150.1, vf_cyc=5200, vf_us=27.2, freq=191,
              area=area(52888, 31213, 38, 11, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7"}, table_ref="LightHD Table III row [23]"),
            r("level 3", "ML-DSA-65", kg_cyc=7900, kg_us=41.4, sg_cyc=48600, sg_us=254.5, vf_cyc=8500, vf_us=44.5, freq=191,
              area=area(52888, 31213, 38, 11, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7"}, table_ref="LightHD Table III row [23]"),
            r("level 5", "ML-DSA-87", kg_cyc=11800, kg_us=61.8, sg_cyc=54700, sg_us=286.4, vf_cyc=12500, vf_us=65.4, freq=191,
              area=area(52888, 31213, 38, 11, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7"}, table_ref="LightHD Table III row [23]"),
        ],
        "notes": ["Primary paper not obtained; cycle counts rounded to 0.1k; operation definitions unknown."],
    },
    # ------------------------------------------------------------------------------------------
    {
        "id": "li_tcas2_2024",
        "title": "A high speed post-quantum crypto-processor for crystals-Dilithium",
        "authors": "X. Li, J. Lu, D. Liu, A. Li, S. Yang, T. Huang",
        "venue": "IEEE TCAS-II, vol. 71, no. 1, pp. 435-439", "year": 2024,
        "doi_or_url": None, "fetched_from": "SECONDARY: LightHD Table III row [22]",
        "fetched_sha256": "20a4c9d49bc0eb3fb45cce5233c3f7a3f8c18c80d09994062bd04df309323307", "source_type": "secondary",
        "spec": "CRYSTALS-Dilithium, pre-FIPS 204", "tool": None, "levels_supported": "all three",
        "definitions": {"sign_definition": "average, per LightHD (method not stated)", "expand_a": None, "key_unpack": None,
                        "mu_hash": None, "message_input": None, "output_pack": None, "io": None, "cache": None,
                        "measurement": None},
        "results": [
            r("level 2", "ML-DSA-44", kg_cyc=4400, kg_us=33.9, sg_cyc=30100, sg_us=231.5, sg_best_cyc=9800, sg_best_us=75.4,
              vf_cyc=5000, vf_us=38.5, freq=130, area=area(32320, 9734, 24, 14, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7"}, table_ref="LightHD Table III row [22]"),
            r("level 3", "ML-DSA-65", kg_cyc=7300, kg_us=56.1, sg_cyc=49500, sg_us=380.7, sg_best_cyc=14800, sg_best_us=113.8,
              vf_cyc=8000, vf_us=61.6, freq=130, area=area(32320, 9734, 24, 14, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7"}, table_ref="LightHD Table III row [22]"),
            r("level 5", "ML-DSA-87", kg_cyc=10900, kg_us=83.8, sg_cyc=55200, sg_us=424.6, sg_best_cyc=20200, sg_best_us=155.4,
              vf_cyc=12700, vf_us=97.6, freq=130, area=area(32320, 9734, 24, 14, "unspecified", "as quoted by LightHD Table III"),
              extra={"device_family": "Artix-7"}, table_ref="LightHD Table III row [22]"),
        ],
        "notes": ["Primary paper not obtained; cycle counts rounded to 0.1k; operation definitions unknown."],
    },
]

EXCLUDED = [
    {"work": "Ricci et al., 'Implementing CRYSTALS-Dilithium Signature Scheme on FPGAs' (ARES 2021)",
     "reason": "round-2 Dilithium parameter sets (do not map to ML-DSA-44/65/87); seen only as quoted in Beckwith Table V"},
    {"work": "Soni et al. HLS (SBNK19), Banerjee et al. Sapphire (BUC19b)", "reason": "round-2 parameters / SW-HW co-design"},
    {"work": "WEPWAWET-CORE (arXiv 2611.30396, 2026)",
     "reason": "program-driven datapath, ~439k cycles per Sign attempt: a different design class; not tabulated"},
    {"work": "Aikata et al. KaLi (unified Kyber+Dilithium)", "reason": "not fetched in this run"},
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(REPO / "docs/validation/results/compare/prior_work.json"))
    a = ap.parse_args()
    res = {"schema": "mcsa.compare.prior_work/1", "collected": "2026-12-25",
           "parameter_mapping": MAP,
           "policy": ("numbers exactly as reported; null = not found in the fetched text; secondary = taken from "
                      "another paper's comparison table"),
           "entries": ENTRIES, "excluded": EXCLUDED, "manifest": manifest()}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
    n = sum(len(e["results"]) for e in ENTRIES)
    print(f"[compare] wrote {a.out} ({len(ENTRIES)} works, {n} result rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
