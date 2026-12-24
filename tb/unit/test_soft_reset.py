#!/usr/bin/env python3
"""Cocotb + Verilator unit verification for Ranks 1.3 & 1.4 (S2_02_P1_RESET_HARDENING).

Tests:
  1. Mid-Sign soft_reset recovery across active datapath engines (K0, K1, NTT, PWM, AUX)
     on rtl/core/mcsa_core.sv, followed by bit-exact ACVP ML-DSA-65 Sign & Verify.
  2. Mid-Verify soft_reset recovery across active datapath engines (K0, PWM, NTT, AUX)
     on rtl/core/mcsa_core.sv, followed by bit-exact ACVP ML-DSA-65 Verify & Sign.
  3. End-to-end CTRL[1] soft_reset over 3 Mbps UART-AXI on rtl/top/mcsa_nexys_top.sv,
     verifying clean burst_gen + mcsa_core + CSR/HPM recovery mid-Sign & mid-Verify.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple

import cocotb
from cocotb.triggers import RisingEdge, Timer

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from golden import fips204_ref as ref  # noqa: E402
from tb.integration.test_full_acvp_wycheproof import (  # noqa: E402
    ACVP_DIR,
    BANK_META,
    CLK_PERIOD_PS,
    LVL_65,
    META_RND_POLY,
    OP_KEYGEN,
    OP_SIGN,
    OP_VERIFY,
    CoreDriver,
    _VERILATOR_4038_MAIN,
    _rtl_sources,
    hw_sign,
    hw_verify,
)
from tb.unit.test_uart_csr_burst import (  # noqa: E402
    ADDR_CTRL,
    ADDR_HPM_TOTAL_HI,
    ADDR_HPM_TOTAL_LO,
    ADDR_JOB_CFG,
    ADDR_STATUS,
    RESP_ACK,
    uart_read_csr,
    uart_read_hpm64,
    uart_write_csr,
)


def _load_acvp_sign_65() -> Tuple[ref.MLDSAParams, Dict[str, str], bool]:
    data = json.loads((ACVP_DIR / "ML-DSA-sigGen-FIPS204.json").read_text(encoding="utf-8"))
    for g in data["testGroups"]:
        if g["parameterSet"] == "ML-DSA-65" and g.get("signatureInterface", "external") == "external" and g.get("preHash", "pure") == "pure" and not g.get("externalMu", False):
            return ref.get_params("ML-DSA-65"), g["tests"][0], bool(g.get("deterministic", False))
    raise RuntimeError("Missing ML-DSA-65 external pure sigGen vector")


def _load_acvp_verify_65() -> Tuple[ref.MLDSAParams, Dict[str, str]]:
    data = json.loads((ACVP_DIR / "ML-DSA-sigVer-FIPS204.json").read_text(encoding="utf-8"))
    for g in data["testGroups"]:
        if g["parameterSet"] == "ML-DSA-65" and g.get("signatureInterface", "external") == "external" and g.get("preHash", "pure") == "pure" and not g.get("externalMu", False):
            for tc in g["tests"]:
                if tc["testPassed"]:
                    return ref.get_params("ML-DSA-65"), tc
    raise RuntimeError("Missing ML-DSA-65 passing external pure sigVer vector")


async def _assert_clean_idle_after_soft_reset(dut, idle_watch_cycles: int = 300) -> None:
    """Assert synchronous 1-cycle recovery and zero stale done/busy/mem_rvalid pulses."""
    await RisingEdge(dut.clk_sys)
    dut.soft_reset.value = 0
    await Timer(1, units="ps")

    assert int(dut.job_ready.value) == 1, "job_ready must return to 1 immediately after soft_reset"
    assert int(dut.job_done.value) == 0, "job_done must be 0 after soft_reset"
    assert int(dut.ntt_busy.value) == 0, "ntt_busy must clear on soft_reset"
    assert int(dut.pwm_busy.value) == 0, "pwm_busy must clear on soft_reset"
    assert int(dut.k0_busy.value) == 0, "k0_busy must clear on soft_reset"
    assert int(dut.k1_busy.value) == 0, "k1_busy must clear on soft_reset"
    assert int(dut.aux_busy.value) == 0, "aux_busy must clear on soft_reset"
    assert int(dut.packer_busy.value) == 0, "packer_busy must clear on soft_reset"
    assert int(dut.host_mem_rvalid.value) == 0, "host_mem_rvalid must clear on soft_reset"

    for cyc in range(idle_watch_cycles):
        await RisingEdge(dut.clk_sys)
        await Timer(1, units="ps")
        assert int(dut.job_ready.value) == 1, f"job_ready dropped at idle cycle {cyc}"
        assert int(dut.job_done.value) == 0, f"Spurious stale job_done at idle cycle {cyc}"
        assert int(dut.ntt_busy.value) == 0, f"Stale ntt_busy at idle cycle {cyc}"
        assert int(dut.pwm_busy.value) == 0, f"Stale pwm_busy at idle cycle {cyc}"
        assert int(dut.k0_busy.value) == 0, f"Stale k0_busy at idle cycle {cyc}"
        assert int(dut.k1_busy.value) == 0, f"Stale k1_busy at idle cycle {cyc}"
        assert int(dut.aux_busy.value) == 0, f"Stale aux_busy at idle cycle {cyc}"
        assert int(dut.packer_busy.value) == 0, f"Stale packer_busy at idle cycle {cyc}"
        assert int(dut.host_mem_rvalid.value) == 0, f"Stale host_mem_rvalid at idle cycle {cyc}"


async def _launch_sign_inputs(drv: CoreDriver, p: ref.MLDSAParams, tc: Dict[str, str], det: bool) -> None:
    sk = bytes.fromhex(tc["sk"])
    msg = bytes.fromhex(tc["message"])
    ctx = bytes.fromhex(tc.get("context", ""))
    rnd = bytes(32) if det else bytes.fromhex(tc["rnd"])
    ok = await drv.unpack_sk(sk, p, strict=1)
    assert ok
    if not det:
        await drv.host_write_bytes(BANK_META, META_RND_POLY, rnd)
    await drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))


async def _launch_verify_inputs(drv: CoreDriver, p: ref.MLDSAParams, tc: Dict[str, str]) -> None:
    pk = bytes.fromhex(tc["pk"])
    sig = bytes.fromhex(tc["signature"])
    msg = bytes.fromhex(tc["message"])
    ctx = bytes.fromhex(tc.get("context", ""))
    ok = await drv.unpack_pk_and_sig_for_verify(pk, sig, p, compute_tr=True)
    assert ok
    await drv.stream_mu_gen(ctx + msg, ext_mu_mode=0, ctx_len=len(ctx))


async def _wait_for_engine_active(dut, engine_sig_name: str, max_cycles: int = 20000) -> None:
    sig = getattr(dut, engine_sig_name)
    for _ in range(max_cycles):
        await Timer(1, units="ps")
        if int(sig.value) == 1:
            return
        await RisingEdge(dut.clk_sys)
    raise TimeoutError(f"Timed out waiting for {engine_sig_name} == 1")


@cocotb.test()
async def cocotb_soft_reset_mid_sign(dut):
    """Abort ML-DSA-65 Sign mid-flight across K0/K1/NTT/PWM/AUX, then verify bit-exact recovery."""
    drv = CoreDriver(dut)
    await drv.reset()

    p_sign, tc_sign, det = _load_acvp_sign_65()
    p_ver, tc_ver = _load_acvp_verify_65()

    for target_engine in ("k0_busy", "k1_busy", "ntt_busy", "pwm_busy", "aux_busy"):
        await _launch_sign_inputs(drv, p_sign, tc_sign, det)

        dut.job_valid.value = 1
        dut.job_op.value = OP_SIGN
        dut.job_lvl.value = LVL_65
        dut.job_hedged.value = 0 if det else 1
        dut.job_ext_mu.value = 1
        await RisingEdge(dut.clk_sys)
        dut.job_valid.value = 0

        await _wait_for_engine_active(dut, target_engine)
        # Advance 5 cycles into engine execution so pipelines & BRAM reads are active
        for _ in range(5):
            await RisingEdge(dut.clk_sys)

        dut.soft_reset.value = 1
        await _assert_clean_idle_after_soft_reset(dut)

    # Full bit-exact ACVP ML-DSA-65 Sign after mid-Sign soft_reset sequence
    res = await hw_sign(
        drv,
        p_sign,
        bytes.fromhex(tc_sign["sk"]),
        bytes(32) if det else bytes.fromhex(tc_sign["rnd"]),
        deterministic=det,
        iface="external",
        prehash="pure",
        ext_mu=False,
        msg=bytes.fromhex(tc_sign["message"]),
        ctx=bytes.fromhex(tc_sign.get("context", "")),
    )
    assert res is not None
    sig_hw, _, _ = res
    assert sig_hw == bytes.fromhex(tc_sign["signature"]), "Post-soft_reset Sign mismatch!"

    # Followed by bit-exact ACVP ML-DSA-65 Verify
    v_ok, _ = await hw_verify(
        drv,
        p_ver,
        bytes.fromhex(tc_ver["pk"]),
        bytes.fromhex(tc_ver["signature"]),
        iface="external",
        prehash="pure",
        ext_mu=False,
        msg=bytes.fromhex(tc_ver["message"]),
        ctx=bytes.fromhex(tc_ver.get("context", "")),
    )
    assert v_ok, "Post-soft_reset Verify failed!"


@cocotb.test()
async def cocotb_soft_reset_mid_verify(dut):
    """Abort ML-DSA-65 Verify mid-flight across K0/NTT/PWM/AUX, then verify bit-exact recovery."""
    drv = CoreDriver(dut)
    await drv.reset()

    p_ver, tc_ver = _load_acvp_verify_65()
    p_sign, tc_sign, det = _load_acvp_sign_65()

    for target_engine in ("k0_busy", "ntt_busy", "pwm_busy", "aux_busy"):
        await _launch_verify_inputs(drv, p_ver, tc_ver)

        dut.job_valid.value = 1
        dut.job_op.value = OP_VERIFY
        dut.job_lvl.value = LVL_65
        dut.job_hedged.value = 0
        dut.job_ext_mu.value = 1
        await RisingEdge(dut.clk_sys)
        dut.job_valid.value = 0

        await _wait_for_engine_active(dut, target_engine)
        for _ in range(5):
            await RisingEdge(dut.clk_sys)

        dut.soft_reset.value = 1
        await _assert_clean_idle_after_soft_reset(dut)

    # Full bit-exact ACVP ML-DSA-65 Verify (valid and tampered) after mid-Verify soft_reset
    v_ok, _ = await hw_verify(
        drv,
        p_ver,
        bytes.fromhex(tc_ver["pk"]),
        bytes.fromhex(tc_ver["signature"]),
        iface="external",
        prehash="pure",
        ext_mu=False,
        msg=bytes.fromhex(tc_ver["message"]),
        ctx=bytes.fromhex(tc_ver.get("context", "")),
    )
    assert v_ok, "Post-soft_reset valid Verify failed!"

    bad_sig = bytearray(bytes.fromhex(tc_ver["signature"]))
    bad_sig[0] ^= 0x01
    v_bad, _ = await hw_verify(
        drv,
        p_ver,
        bytes.fromhex(tc_ver["pk"]),
        bytes(bad_sig),
        iface="external",
        prehash="pure",
        ext_mu=False,
        msg=bytes.fromhex(tc_ver["message"]),
        ctx=bytes.fromhex(tc_ver.get("context", "")),
    )
    assert not v_bad, "Tampered signature must fail Verify after soft_reset!"

    # Followed by bit-exact ACVP ML-DSA-65 Sign
    res = await hw_sign(
        drv,
        p_sign,
        bytes.fromhex(tc_sign["sk"]),
        bytes(32) if det else bytes.fromhex(tc_sign["rnd"]),
        deterministic=det,
        iface="external",
        prehash="pure",
        ext_mu=False,
        msg=bytes.fromhex(tc_sign["message"]),
        ctx=bytes.fromhex(tc_sign.get("context", "")),
    )
    assert res is not None
    sig_hw, _, _ = res
    assert sig_hw == bytes.fromhex(tc_sign["signature"]), "Post-soft_reset Sign mismatch!"


@cocotb.test()
async def cocotb_nexys_top_ctrl1_soft_reset(dut):
    """Verify CTRL[1] soft_reset via 3 Mbps UART-AXI on full mcsa_nexys_top."""
    dut.rst_n.value = 0
    dut.uart_rx.value = 1
    for _ in range(8):
        await RisingEdge(dut.clk_100m)
    dut.rst_n.value = 1
    for _ in range(8):
        await RisingEdge(dut.clk_100m)

    # Alias clk_sys for test_uart_csr_burst helpers (clk_sys == clk_100m in !SYNTHESIS)
    for op in (OP_SIGN, OP_VERIFY):
        # Configure ML-DSA-65 op with ext_mu=1
        cfg_val = (1 << 5) | (LVL_65 << 2) | op
        assert await uart_write_csr(dut, ADDR_JOB_CFG, cfg_val) == RESP_ACK

        # Start job (CTRL[0] = 1)
        assert await uart_write_csr(dut, ADDR_CTRL, 0x01) == RESP_ACK
        await Timer(1, units="ps")
        assert int(dut.u_core.job_ready.value) == 0, f"Core must be busy after starting op={op}"

        # Fire CTRL[1] soft_reset over UART while job is mid-execution
        assert await uart_write_csr(dut, ADDR_CTRL, 0x02) == RESP_ACK

        ack, status = await uart_read_csr(dut, ADDR_STATUS)
        assert ack == RESP_ACK
        assert (status & 0x1) == 0, f"STATUS.busy must be 0 after CTRL[1], got {status:#x}"
        assert (status & 0x2) == 0, f"STATUS.done must be 0 after CTRL[1], got {status:#x}"
        assert int(dut.u_core.job_ready.value) == 1, "u_core.job_ready must be 1 after CTRL[1]"
        assert int(dut.u_core.ntt_busy.value) == 0
        assert int(dut.u_core.pwm_busy.value) == 0
        assert int(dut.u_core.k0_busy.value) == 0
        assert int(dut.u_core.k1_busy.value) == 0
        assert int(dut.u_core.aux_busy.value) == 0
        assert await uart_read_hpm64(dut, ADDR_HPM_TOTAL_LO, ADDR_HPM_TOTAL_HI) == 0

    # Run a clean ML-DSA-65 KeyGen via CTRL[0] to prove full post-soft_reset recovery on mcsa_nexys_top
    assert await uart_write_csr(dut, ADDR_JOB_CFG, (1 << 5) | (LVL_65 << 2) | OP_KEYGEN) == RESP_ACK
    assert await uart_write_csr(dut, ADDR_CTRL, 0x01) == RESP_ACK

    for _ in range(40):
        ack, status = await uart_read_csr(dut, ADDR_STATUS)
        assert ack == RESP_ACK
        if (status & 0x2) != 0 and (status & 0x1) == 0:
            break
    else:
        raise TimeoutError("Timed out waiting for KeyGen completion after CTRL[1] soft_reset")

    assert await uart_read_hpm64(dut, ADDR_HPM_TOTAL_LO, ADDR_HPM_TOTAL_HI) > 0


def _run_cocotb_verilator(
    build_name: str,
    top_module: str,
    sources: List[Path],
    test_names: List[str],
    include_dirs: List[Path],
) -> None:
    import cocotb.config

    sim_build = REPO_ROOT / "sim_build" / build_name
    sim_build.mkdir(parents=True, exist_ok=True)
    dump_wave = os.environ.get("DUMP_WAVE", "0") == "1"

    main_cpp = sim_build / "verilator_main.cpp"
    main_cpp_src = _VERILATOR_4038_MAIN
    if top_module == "mcsa_nexys_top":
        main_cpp_src = main_cpp_src.replace("top->clk_sys = 0;", "top->clk_100m = 0;").replace(
            "top->clk_sys = !top->clk_sys;", "top->clk_100m = !top->clk_100m;"
        )
    main_cpp.write_text(main_cpp_src, encoding="utf-8")

    libs_dir = cocotb.config.libs_dir
    exe_path = sim_build / build_name

    cmd = [
        "verilator",
        "-cc",
        "--exe",
        "-O3",
        "-Mdir", str(sim_build),
        "-DCOCOTB_SIM=1",
        "--top-module", top_module,
        "--vpi",
        "--public-flat-rw",
        "--prefix", "Vtop",
        "-o", build_name,
        "-LDFLAGS", f"-Wl,-rpath,{libs_dir} -L{libs_dir} -lcocotbvpi_verilator",
        "-Wall", "-Wno-DECLFILENAME", "--sv",
        *[f"-I{inc}" for inc in include_dirs],
        *(["--trace"] if dump_wave else []),
        str(main_cpp),
        *[str(s) for s in sources],
    ]
    subprocess.run(cmd, check=True, cwd=sim_build)
    for stale in sim_build.glob("*.a"):  # verilated.mk appends to Vtop__ALL.a (ar -cr)
        stale.unlink()
    subprocess.run(
        ["make", "-j4", "-C", str(sim_build), "-f", "Vtop.mk", f"VM_TRACE={int(dump_wave)}"],
        check=True,
    )

    env = os.environ.copy()
    env["MODULE"] = "tb.unit.test_soft_reset"
    env["TESTCASE"] = ",".join(test_names)
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
    env["COCOTB_RESULTS_FILE"] = str(sim_build / "results.xml")
    run_cmd = [str(exe_path)]
    if dump_wave:
        run_cmd += ["--trace", "--trace-file", str(sim_build / f"{build_name}.vcd")]
    subprocess.run(run_cmd, check=True, env=env, cwd=REPO_ROOT)

    results_xml = (sim_build / "results.xml").read_text(encoding="utf-8")
    xml_root = ET.fromstring(results_xml)
    failures = xml_root.findall(".//failure") + xml_root.findall(".//error")
    assert not failures, results_xml


def test_soft_reset_core() -> None:
    """Mid-Sign & mid-Verify soft_reset recovery with full ACVP bit-exactness on mcsa_core."""
    _run_cocotb_verilator(
        build_name="s2_02_soft_reset_core",
        top_module="mcsa_core",
        sources=_rtl_sources(),
        test_names=["cocotb_soft_reset_mid_sign", "cocotb_soft_reset_mid_verify"],
        include_dirs=[REPO_ROOT / "rtl" / "pkg", REPO_ROOT / "rtl" / "core"],
    )


def test_soft_reset_nexys_top() -> None:
    """End-to-end CTRL[1] soft_reset over UART-AXI on mcsa_nexys_top."""
    top_sources = _rtl_sources() + [
        REPO_ROOT / "rtl" / "top" / "uart_axi_bridge.sv",
        REPO_ROOT / "rtl" / "top" / "mcsa_csr_hpm.sv",
        REPO_ROOT / "rtl" / "top" / "burst_gen.sv",
        REPO_ROOT / "rtl" / "top" / "mcsa_host_mmio.sv",
        REPO_ROOT / "rtl" / "top" / "mcsa_nexys_top.sv",
    ]
    _run_cocotb_verilator(
        build_name="s2_02_soft_reset_top",
        top_module="mcsa_nexys_top",
        sources=top_sources,
        test_names=["cocotb_nexys_top_ctrl1_soft_reset"],
        include_dirs=[REPO_ROOT / "rtl" / "pkg", REPO_ROOT / "rtl" / "core", REPO_ROOT / "rtl" / "top"],
    )
