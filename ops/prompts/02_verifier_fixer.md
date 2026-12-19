You are in **AUTONOMOUS FAILURE RECOVERY MODE** (Attempt {{ATTEMPT}}/3) for task `{{TASK_ID}}`.

## Objective
Fix the failing verification gate `{{GATE_CMD}}` without relaxing any FIPS 204, ACVP, Wycheproof, latency, or resource assertion.

## Failing Gate Output (Tail)
```text
{{GATE_LOG_TAIL}}
```

## Context Files to Read First
1. `docs/mcsa_sprint_1_ssot_nexys_a7_100t_poc.md` (relevant sections only)
2. `docs/mcsa_lite_v2_0_ranked_nexys_a7_100t_action_plan.md` (MANDATORY for all `S2_*` Sprint 2 tasks; check the exact Rank(s) and exit criteria for `{{TASK_ID}}`)
3. `ops/PROGRESS.md` (last 40 lines)
4. The failing RTL, testbench, or script files referenced in the gate output above.

## Recovery Rules
- Diagnose the root cause from the failing gate output and fix it cleanly.
- For `S2_*` Sprint 2 tasks, refactoring of the Sprint 1 RTL/host/testbench files named in the assigned Rank(s) is authorized, provided `make gate_t12_acvp_full` remains 100% bit-exact.
- Never weaken assertions, skip test vectors, or hardcode expected outputs.
- Re-run `{{GATE_CMD}}` locally to confirm it passes before finishing.
- Return ONLY the JSON object conforming to `ops/prompts/04_handoff_schema.json`. Set `status` to `READY_FOR_GATE` once `{{GATE_CMD}}` passes locally.
