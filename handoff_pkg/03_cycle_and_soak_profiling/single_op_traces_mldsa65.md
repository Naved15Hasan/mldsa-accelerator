# Single-Operation Cycle Traces & HPM Counter Dump (ML-DSA-65 @ 150 MHz)

Source vectors: NIST ACVP `ML-DSA-keyGen-FIPS204.json` (`tcId=26`, `tcId=27`) and `ML-DSA-sigGen-FIPS204.json` (`tcId=31`, `kappa=10`). Simulation on un-stubbed `rtl/core/mcsa_core.sv` via Verilator.

## KEYGEN (Cold-A, ACVP tcId=26)

- **Total Cycles (`state_q != ST_IDLE`):** `23407` (`156.05 us` @ 150 MHz), `cache_hit=0`, `kappa=0`
- **HPM Summary (in-job):** `ntt_busy=2343`, `pwm_busy=3648`, `k0_busy=9966`, `k1_busy=3135`, `keccak_active(k0|k1)=13101`, `aux_busy=4110`, `spec_hits=0`, `early_aborts=0` (`z=0, r0=0, ct0=0, makehint=0, hintchk=0`), `mem_stall_any=0` (`per-port P0..P7=[0, 0, 0, 0, 0, 0, 0, 0]`), `eng_backpressure=0`, `seq_overhead_no_eng=204`
- **Inter-job Host Prep/Pack (pre-job `mu_gen` / `packer_8mode` / `host_aux`):** `k0=0`, `k1=0`, `aux=0`, `packer=0`

| State | Start Cyc | End Cyc | Cycles | Active Engine(s) |
|---|---:|---:|---:|---|
| `ST_KG_SEED_EXPAND` | `0` | `75` | `76` | K1 |
| `ST_KV_READ_RHO` | `76` | `85` | `10` | SEQ (idle) |
| `ST_KV_CHECK_RHO` | `86` | `87` | `2` | SEQ (idle) |
| `ST_KV_EXPAND_A` | `88` | `10113` | `10026` | K0 |
| `ST_KG_EXPAND_S` | `10114` | `12162` | `2049` | K1 |
| `ST_KG_NTT_S1` | `12163` | `13237` | `1075` | NTT |
| `ST_KG_MATMUL` | `13238` | `16945` | `3708` | PWM |
| `ST_KG_INTT_AS1` | `16946` | `18235` | `1290` | NTT |
| `ST_KG_ADD_S2` | `18236` | `20203` | `1968` | AUX |
| `ST_KG_P2R` | `20204` | `22369` | `2166` | AUX |
| `ST_KG_HASH_TR` | `22370` | `23405` | `1036` | K1 |
| `ST_DONE` | `23406` | `23406` | `1` | SEQ (done) |

## KEYGEN (Warm-A, ACVP tcId=26 repeat)

- **Total Cycles (`state_q != ST_IDLE`):** `13381` (`89.21 us` @ 150 MHz), `cache_hit=1`, `kappa=0`
- **HPM Summary (in-job):** `ntt_busy=2343`, `pwm_busy=3648`, `k0_busy=0`, `k1_busy=3135`, `keccak_active(k0|k1)=3135`, `aux_busy=4110`, `spec_hits=0`, `early_aborts=0` (`z=0, r0=0, ct0=0, makehint=0, hintchk=0`), `mem_stall_any=0` (`per-port P0..P7=[0, 0, 0, 0, 0, 0, 0, 0]`), `eng_backpressure=0`, `seq_overhead_no_eng=144`
- **Inter-job Host Prep/Pack (pre-job `mu_gen` / `packer_8mode` / `host_aux`):** `k0=0`, `k1=0`, `aux=0`, `packer=6049`

| State | Start Cyc | End Cyc | Cycles | Active Engine(s) |
|---|---:|---:|---:|---|
| `ST_KG_SEED_EXPAND` | `0` | `75` | `76` | K1 |
| `ST_KV_READ_RHO` | `76` | `85` | `10` | SEQ (idle) |
| `ST_KV_CHECK_RHO` | `86` | `87` | `2` | SEQ (idle) |
| `ST_KG_EXPAND_S` | `88` | `2136` | `2049` | K1 |
| `ST_KG_NTT_S1` | `2137` | `3211` | `1075` | NTT |
| `ST_KG_MATMUL` | `3212` | `6919` | `3708` | PWM |
| `ST_KG_INTT_AS1` | `6920` | `8209` | `1290` | NTT |
| `ST_KG_ADD_S2` | `8210` | `10177` | `1968` | AUX |
| `ST_KG_P2R` | `10178` | `12343` | `2166` | AUX |
| `ST_KG_HASH_TR` | `12344` | `13379` | `1036` | K1 |
| `ST_DONE` | `13380` | `13380` | `1` | SEQ (done) |

## VERIFY (Cold-A, ACVP tcId=27 key)

- **Total Cycles (`state_q != ST_IDLE`):** `21464` (`143.09 us` @ 150 MHz), `cache_hit=0`, `kappa=0`
- **HPM Summary (in-job):** `ntt_busy=3834`, `pwm_busy=4416`, `k0_busy=9966`, `k1_busy=876`, `keccak_active(k0|k1)=10842`, `aux_busy=2139`, `spec_hits=0`, `early_aborts=0` (`z=0, r0=0, ct0=0, makehint=0, hintchk=0`), `mem_stall_any=0` (`per-port P0..P7=[0, 0, 0, 0, 0, 0, 0, 0]`), `eng_backpressure=0`, `seq_overhead_no_eng=232`
- **Inter-job Host Prep/Pack (pre-job `mu_gen` / `packer_8mode` / `host_aux`):** `k0=75`, `k1=1034`, `aux=527`, `packer=5419`

| State | Start Cyc | End Cyc | Cycles | Active Engine(s) |
|---|---:|---:|---:|---|
| `ST_VF_NORM_Z` | `0` | `354` | `355` | AUX |
| `ST_KV_READ_RHO` | `355` | `364` | `10` | SEQ (idle) |
| `ST_KV_CHECK_RHO` | `365` | `366` | `2` | SEQ (idle) |
| `ST_KV_EXPAND_A` | `367` | `10392` | `10026` | K0 |
| `ST_VF_NTT_Z` | `10393` | `11467` | `1075` | NTT |
| `ST_VF_MATMUL` | `11468` | `15175` | `3708` | PWM |
| `ST_VF_SAMPLE_C` | `15176` | `15477` | `302` | K1 |
| `ST_VF_NTT_C` | `15478` | `15692` | `215` | NTT |
| `ST_VF_NTT_T1` | `15693` | `16982` | `1290` | NTT |
| `ST_VF_MSUB_CT1` | `16983` | `17762` | `780` | PWM |
| `ST_VF_INTT_W` | `17763` | `19052` | `1290` | NTT |
| `ST_VF_USEHINT` | `19053` | `20858` | `1806` | AUX |
| `ST_VF_CTILDE` | `20859` | `21436` | `578` | K1 |
| `ST_VF_CMP_CTILDE` | `21437` | `21462` | `26` | SEQ (idle) |
| `ST_DONE` | `21463` | `21463` | `1` | SEQ (done) |

## VERIFY (Warm-A, ACVP tcId=27 key repeat)

- **Total Cycles (`state_q != ST_IDLE`):** `11438` (`76.25 us` @ 150 MHz), `cache_hit=1`, `kappa=0`
- **HPM Summary (in-job):** `ntt_busy=3834`, `pwm_busy=4416`, `k0_busy=0`, `k1_busy=876`, `keccak_active(k0|k1)=876`, `aux_busy=2139`, `spec_hits=0`, `early_aborts=0` (`z=0, r0=0, ct0=0, makehint=0, hintchk=0`), `mem_stall_any=0` (`per-port P0..P7=[0, 0, 0, 0, 0, 0, 0, 0]`), `eng_backpressure=0`, `seq_overhead_no_eng=172`
- **Inter-job Host Prep/Pack (pre-job `mu_gen` / `packer_8mode` / `host_aux`):** `k0=75`, `k1=1034`, `aux=527`, `packer=3841`

| State | Start Cyc | End Cyc | Cycles | Active Engine(s) |
|---|---:|---:|---:|---|
| `ST_VF_NORM_Z` | `0` | `354` | `355` | AUX |
| `ST_KV_READ_RHO` | `355` | `364` | `10` | SEQ (idle) |
| `ST_KV_CHECK_RHO` | `365` | `366` | `2` | SEQ (idle) |
| `ST_VF_NTT_Z` | `367` | `1441` | `1075` | NTT |
| `ST_VF_MATMUL` | `1442` | `5149` | `3708` | PWM |
| `ST_VF_SAMPLE_C` | `5150` | `5451` | `302` | K1 |
| `ST_VF_NTT_C` | `5452` | `5666` | `215` | NTT |
| `ST_VF_NTT_T1` | `5667` | `6956` | `1290` | NTT |
| `ST_VF_MSUB_CT1` | `6957` | `7736` | `780` | PWM |
| `ST_VF_INTT_W` | `7737` | `9026` | `1290` | NTT |
| `ST_VF_USEHINT` | `9027` | `10832` | `1806` | AUX |
| `ST_VF_CTILDE` | `10833` | `11410` | `578` | K1 |
| `ST_VF_CMP_CTILDE` | `11411` | `11436` | `26` | SEQ (idle) |
| `ST_DONE` | `11437` | `11437` | `1` | SEQ (done) |

## SIGN (Warm-A, ACVP tcId=31, kappa=10)

- **Total Cycles (`state_q != ST_IDLE`):** `54177` (`361.18 us` @ 150 MHz), `cache_hit=1`, `kappa=10`
- **HPM Summary (in-job):** `ntt_busy=24226`, `pwm_busy=17558`, `k0_busy=0`, `k1_busy=7967`, `keccak_active(k0|k1)=7967`, `aux_busy=23374`, `spec_hits=2`, `early_aborts=2` (`z=1, r0=1, ct0=0, makehint=0, hintchk=0`), `mem_stall_any=453` (`per-port P0..P7=[0, 3, 157, 278, 0, 16, 2, 0]`), `eng_backpressure=0`, `seq_overhead_no_eng=376`
- **Inter-job Host Prep/Pack (pre-job `mu_gen` / `packer_8mode` / `host_aux`):** `k0=3237`, `k1=0`, `aux=0`, `packer=1315`

| Phase / Stage1 State | Kappa (S1) | Start Cyc | End Cyc | Cycles | Concurrent Stage0 / Prep State(s) | Active Engine(s) |
|---|---:|---:|---:|---:|---|---|
| `ST_SG_PREP` | `0` | `0` | `7494` | `7495` | PREP_CHK_RHO, PREP_READ_RHO, PREP_RHO_DONE, PREP_ZERO_RND | K1, NTT, PWM |
| `S1_HIGHBITS` | `0` | `7495` | `9276` | `1782` | S0_EXPAND_MASK, S0_NTT_Y | AUX, K1, NTT |
| `S1_CTILDE` | `0` | `9277` | `9854` | `578` | S0_NTT_Y | K1, NTT |
| `S1_SAMPLE_C` | `0` | `9855` | `10150` | `296` | S0_MATMUL, S0_NTT_Y | K1, NTT, PWM |
| `S1_NTT_C` | `0` | `10151` | `10365` | `215` | S0_MATMUL | NTT, PWM |
| `S1_MUL_CS1` | `0` | `10366` | `10481` | `116` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `0` | `10482` | `10696` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `0` | `10697` | `10917` | `221` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `0` | `10918` | `11245` | `328` | S0_MATMUL | AUX, PWM |
| `S1_NORM_Z` | `0` | `11246` | `11316` | `71` | S0_MATMUL | AUX, PWM |
| `S1_MUL_CS1` | `0` | `11317` | `11441` | `125` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `0` | `11442` | `11656` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `0` | `11657` | `11881` | `225` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `0` | `11882` | `12209` | `328` | S0_MATMUL | AUX, PWM |
| `S1_NORM_Z` | `0` | `12210` | `12280` | `71` | S0_MATMUL | AUX, PWM |
| `S1_FINISH_S0` | `5` | `12281` | `15349` | `3069` | S0_EXPAND_MASK, S0_NTT_Y | K1, NTT, PWM |
| `S1_HIGHBITS` | `5` | `15350` | `17131` | `1782` | S0_MATMUL, S0_NTT_Y | AUX, NTT, PWM |
| `S1_CTILDE` | `5` | `17132` | `17709` | `578` | S0_MATMUL | K1, PWM |
| `S1_SAMPLE_C` | `5` | `17710` | `18010` | `301` | S0_MATMUL | K1, PWM |
| `S1_NTT_C` | `5` | `18011` | `18225` | `215` | S0_MATMUL | NTT, PWM |
| `S1_MUL_CS1` | `5` | `18226` | `18362` | `137` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `5` | `18363` | `18577` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `5` | `18578` | `18808` | `231` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `5` | `18809` | `19136` | `328` | S0_MATMUL | AUX, PWM |
| `S1_NORM_Z` | `5` | `19137` | `19207` | `71` | S0_MATMUL | AUX, PWM |
| `S1_MUL_CS1` | `5` | `19208` | `19364` | `157` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `5` | `19365` | `19579` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `5` | `19580` | `19800` | `221` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `5` | `19801` | `20128` | `328` | S0_INTT_W, S0_MATMUL | AUX, NTT, PWM |
| `S1_NORM_Z` | `5` | `20129` | `20199` | `71` | S0_INTT_W | AUX, NTT |
| `S1_MUL_CS1` | `5` | `20200` | `20297` | `98` | S0_INTT_W | NTT, PWM |
| `S1_INTT_CS1` | `5` | `20298` | `20639` | `342` | S0_INTT_W | NTT |
| `S1_INTT_Y` | `5` | `20640` | `20854` | `215` | S0_INTT_W | NTT |
| `S1_ADD_Z` | `5` | `20855` | `21182` | `328` | S0_INTT_W | AUX, NTT |
| `S1_NORM_Z` | `5` | `21183` | `21253` | `71` | S0_INTT_W | AUX, NTT |
| `S1_MUL_CS1` | `5` | `21254` | `21351` | `98` | S0_INTT_W | NTT, PWM |
| `S1_INTT_CS1` | `5` | `21352` | `21714` | `363` | S0_INTT_W | NTT |
| `S1_INTT_Y` | `5` | `21715` | `21929` | `215` | S0_INTT_W | NTT |
| `S1_ADD_Z` | `5` | `21930` | `22257` | `328` | S0_INTT_W, S0_READY | AUX, NTT |
| `S1_NORM_Z` | `5` | `22258` | `22328` | `71` | S0_READY | AUX |
| `S1_MUL_CS1` | `5` | `22329` | `22426` | `98` | S0_READY | PWM |
| `S1_INTT_CS1` | `5` | `22427` | `22641` | `215` | S0_READY | NTT |
| `S1_INTT_Y` | `5` | `22642` | `22856` | `215` | S0_READY | NTT |
| `S1_ADD_Z` | `5` | `22857` | `23184` | `328` | S0_READY | AUX |
| `S1_NORM_Z` | `5` | `23185` | `23255` | `71` | S0_READY | AUX |
| `S1_NTT_S2` | `5` | `23256` | `23470` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `5` | `23471` | `23568` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `5` | `23569` | `23783` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `5` | `23784` | `24111` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `5` | `24112` | `24408` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `5` | `24409` | `24623` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `5` | `24624` | `24721` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `5` | `24722` | `24936` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `5` | `24937` | `25264` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `5` | `25265` | `25561` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `5` | `25562` | `25776` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `5` | `25777` | `25874` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `5` | `25875` | `26089` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `5` | `26090` | `26417` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `5` | `26418` | `26714` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `5` | `26715` | `26929` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `5` | `26930` | `27027` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `5` | `27028` | `27242` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `5` | `27243` | `27570` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `5` | `27571` | `27867` | `297` | S0_READY | AUX |
| `S1_HIGHBITS` | `10` | `27868` | `29649` | `1782` | S0_EXPAND_MASK, S0_NTT_Y | AUX, K1, NTT |
| `S1_CTILDE` | `10` | `29650` | `30227` | `578` | S0_NTT_Y | K1, NTT |
| `S1_SAMPLE_C` | `10` | `30228` | `30532` | `305` | S0_MATMUL, S0_NTT_Y | K1, NTT, PWM |
| `S1_NTT_C` | `10` | `30533` | `30747` | `215` | S0_MATMUL | NTT, PWM |
| `S1_MUL_CS1` | `10` | `30748` | `30854` | `107` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `10` | `30855` | `31069` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `10` | `31070` | `31290` | `221` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `10` | `31291` | `31618` | `328` | S0_MATMUL | AUX, PWM |
| `S1_NORM_Z` | `10` | `31619` | `31689` | `71` | S0_MATMUL | AUX, PWM |
| `S1_MUL_CS1` | `10` | `31690` | `31814` | `125` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `10` | `31815` | `32029` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `10` | `32030` | `32254` | `225` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `10` | `32255` | `32582` | `328` | S0_MATMUL | AUX, PWM |
| `S1_NORM_Z` | `10` | `32583` | `32653` | `71` | S0_MATMUL | AUX, PWM |
| `S1_MUL_CS1` | `10` | `32654` | `32810` | `157` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `10` | `32811` | `33025` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `10` | `33026` | `33256` | `231` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `10` | `33257` | `33584` | `328` | S0_MATMUL | AUX, PWM |
| `S1_NORM_Z` | `10` | `33585` | `33655` | `71` | S0_MATMUL | AUX, PWM |
| `S1_MUL_CS1` | `10` | `33656` | `33812` | `157` | S0_MATMUL | PWM |
| `S1_INTT_CS1` | `10` | `33813` | `34027` | `215` | S0_MATMUL | NTT, PWM |
| `S1_INTT_Y` | `10` | `34028` | `34248` | `221` | S0_MATMUL | NTT, PWM |
| `S1_ADD_Z` | `10` | `34249` | `34576` | `328` | S0_INTT_W, S0_MATMUL | AUX, NTT, PWM |
| `S1_NORM_Z` | `10` | `34577` | `34647` | `71` | S0_INTT_W | AUX, NTT |
| `S1_MUL_CS1` | `10` | `34648` | `34745` | `98` | S0_INTT_W | NTT, PWM |
| `S1_INTT_CS1` | `10` | `34746` | `35087` | `342` | S0_INTT_W | NTT |
| `S1_INTT_Y` | `10` | `35088` | `35302` | `215` | S0_INTT_W | NTT |
| `S1_ADD_Z` | `10` | `35303` | `35630` | `328` | S0_INTT_W | AUX, NTT |
| `S1_NORM_Z` | `10` | `35631` | `35701` | `71` | S0_INTT_W | AUX, NTT |
| `S1_NTT_S2` | `10` | `35702` | `35947` | `246` | S0_INTT_W | NTT |
| `S1_MUL_CS2` | `10` | `35948` | `36045` | `98` | S0_INTT_W | NTT, PWM |
| `S1_INTT_CS2` | `10` | `36046` | `36377` | `332` | S0_INTT_W | NTT |
| `S1_SUB_WCS2` | `10` | `36378` | `36705` | `328` | S0_INTT_W, S0_READY | AUX, NTT |
| `S1_LOWBITS_CHK` | `10` | `36706` | `37002` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `10` | `37003` | `37217` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `10` | `37218` | `37315` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `10` | `37316` | `37530` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `10` | `37531` | `37858` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `10` | `37859` | `38155` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `10` | `38156` | `38370` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `10` | `38371` | `38468` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `10` | `38469` | `38683` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `10` | `38684` | `39011` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `10` | `39012` | `39308` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `10` | `39309` | `39523` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `10` | `39524` | `39621` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `10` | `39622` | `39836` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `10` | `39837` | `40164` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `10` | `40165` | `40461` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `10` | `40462` | `40676` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `10` | `40677` | `40774` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `10` | `40775` | `40989` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `10` | `40990` | `41317` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `10` | `41318` | `41614` | `297` | S0_READY | AUX |
| `S1_NTT_S2` | `10` | `41615` | `41829` | `215` | S0_READY | NTT |
| `S1_MUL_CS2` | `10` | `41830` | `41927` | `98` | S0_READY | PWM |
| `S1_INTT_CS2` | `10` | `41928` | `42142` | `215` | S0_READY | NTT |
| `S1_SUB_WCS2` | `10` | `42143` | `42470` | `328` | S0_READY | AUX |
| `S1_LOWBITS_CHK` | `10` | `42471` | `42767` | `297` | S0_READY | AUX |
| `S1_NTT_T0` | `10` | `42768` | `42982` | `215` | S0_READY | NTT |
| `S1_MUL_CT0` | `10` | `42983` | `43080` | `98` | S0_READY | PWM |
| `S1_INTT_CT0` | `10` | `43081` | `43295` | `215` | S0_READY | NTT |
| `S1_NORM_CT0` | `10` | `43296` | `43366` | `71` | S0_READY | AUX |
| `S1_ADD_WCT0` | `10` | `43367` | `43694` | `328` | S0_READY | AUX |
| `S1_NEG_CT0` | `10` | `43695` | `43863` | `169` | S0_READY | AUX |
| `S1_MAKEHINT` | `10` | `43864` | `44228` | `365` | S0_READY | AUX |
| `S1_NTT_T0` | `10` | `44229` | `44443` | `215` | S0_READY | NTT |
| `S1_MUL_CT0` | `10` | `44444` | `44541` | `98` | S0_READY | PWM |
| `S1_INTT_CT0` | `10` | `44542` | `44756` | `215` | S0_READY | NTT |
| `S1_NORM_CT0` | `10` | `44757` | `44827` | `71` | S0_READY | AUX |
| `S1_ADD_WCT0` | `10` | `44828` | `45155` | `328` | S0_READY | AUX |
| `S1_NEG_CT0` | `10` | `45156` | `45324` | `169` | S0_READY | AUX |
| `S1_MAKEHINT` | `10` | `45325` | `45689` | `365` | S0_READY | AUX |
| `S1_NTT_T0` | `10` | `45690` | `45904` | `215` | S0_READY | NTT |
| `S1_MUL_CT0` | `10` | `45905` | `46002` | `98` | S0_READY | PWM |
| `S1_INTT_CT0` | `10` | `46003` | `46217` | `215` | S0_READY | NTT |
| `S1_NORM_CT0` | `10` | `46218` | `46288` | `71` | S0_READY | AUX |
| `S1_ADD_WCT0` | `10` | `46289` | `46616` | `328` | S0_READY | AUX |
| `S1_NEG_CT0` | `10` | `46617` | `46785` | `169` | S0_READY | AUX |
| `S1_MAKEHINT` | `10` | `46786` | `47150` | `365` | S0_READY | AUX |
| `S1_NTT_T0` | `10` | `47151` | `47365` | `215` | S0_READY | NTT |
| `S1_MUL_CT0` | `10` | `47366` | `47463` | `98` | S0_READY | PWM |
| `S1_INTT_CT0` | `10` | `47464` | `47678` | `215` | S0_READY | NTT |
| `S1_NORM_CT0` | `10` | `47679` | `47749` | `71` | S0_READY | AUX |
| `S1_ADD_WCT0` | `10` | `47750` | `48077` | `328` | S0_READY | AUX |
| `S1_NEG_CT0` | `10` | `48078` | `48246` | `169` | S0_READY | AUX |
| `S1_MAKEHINT` | `10` | `48247` | `48611` | `365` | S0_READY | AUX |
| `S1_NTT_T0` | `10` | `48612` | `48826` | `215` | S0_READY | NTT |
| `S1_MUL_CT0` | `10` | `48827` | `48924` | `98` | S0_READY | PWM |
| `S1_INTT_CT0` | `10` | `48925` | `49139` | `215` | S0_READY | NTT |
| `S1_NORM_CT0` | `10` | `49140` | `49210` | `71` | S0_READY | AUX |
| `S1_ADD_WCT0` | `10` | `49211` | `49538` | `328` | S0_READY | AUX |
| `S1_NEG_CT0` | `10` | `49539` | `49707` | `169` | S0_READY | AUX |
| `S1_MAKEHINT` | `10` | `49708` | `50072` | `365` | S0_READY | AUX |
| `S1_NTT_T0` | `10` | `50073` | `50287` | `215` | S0_READY | NTT |
| `S1_MUL_CT0` | `10` | `50288` | `50385` | `98` | S0_READY | PWM |
| `S1_INTT_CT0` | `10` | `50386` | `50600` | `215` | S0_READY | NTT |
| `S1_NORM_CT0` | `10` | `50601` | `50671` | `71` | S0_READY | AUX |
| `S1_ADD_WCT0` | `10` | `50672` | `50999` | `328` | S0_READY | AUX |
| `S1_NEG_CT0` | `10` | `51000` | `51168` | `169` | S0_READY | AUX |
| `S1_MAKEHINT` | `10` | `51169` | `51533` | `365` | S0_READY | AUX |
| `S1_HINT_CHK` | `10` | `51534` | `53099` | `1566` | S0_READY | AUX |
| `ST_SG_RESTORE_S1` | `10` | `53100` | `54174` | `1075` | S0_IDLE, S0_READY | NTT |
| `ST_SG_DRAIN` | `10` | `54175` | `54175` | `1` | S0_IDLE | SEQ |
| `ST_DONE` | `10` | `54176` | `54176` | `1` | S0_IDLE | SEQ |

