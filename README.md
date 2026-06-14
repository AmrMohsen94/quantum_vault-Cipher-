# QuantumVault + QuantumShield
### Unified Lattice-Based Post-Quantum Security for Cloud, Drone, and Embedded Systems

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![Rust](https://img.shields.io/badge/Rust-Embedded%20Library-orange?logo=rust)](src/rust/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Security: Post-Quantum](https://img.shields.io/badge/Security-Post--Quantum%20MLWE-purple)](docs/security.md)
[![NIST PQC](https://img.shields.io/badge/NIST%20PQC-FIPS%20203%2F204%2F205-green)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[![PhD Research](https://img.shields.io/badge/PhD%20Research-4%20Year%20Programme-darkred)](docs/proposal/)
[![Funding](https://img.shields.io/badge/Funding-EU%20Horizon%20%2F%20NATO%20STF-blue)](docs/funding.md)

> **QuantumVault & QuantumShield:**
> *Unified Lattice-Based Post-Quantum Security for Cloud, Drone, and Embedded Systems*
>
> PhD Research Programme — Department of Computer Science & Information Security Engineering
> Duration: 4 Years | Target: CRYPTO, CCS, IEEE S&P, USENIX Security

---

## Overview

Quantum computers running Shor's algorithm will break RSA, ECC, and Diffie-Hellman within
the projected decade. NIST's 2024 standards (FIPS 203/204/205) address individual
primitives — but leave the higher-order constructs securing real systems classical and
vulnerable.

This research produces two interoperable frameworks:

| Framework | Scope | Root Assumption |
|-----------|-------|----------------|
| **QuantumVault** | Post-quantum cloud security stack (4 layers) | MLWE_{k=3, n=256, q=3329} |
| **QuantumShield** | Universal embedded PQ library (6 hardware profiles) | MLWE (all profiles) |

**Every operation in both frameworks reduces to a single hardness assumption: Module-LWE.**
No RSA, no ECC, no DDH — anywhere.

---

## The Four PQ Layers

```
+----------------------------------------------------------+
|  L1 -- HIBE   Hierarchical Identity-Based Encryption     |
|  Lattice trapdoor delegation tree: KGC -> Squadron ->    |
|  Drone. Offline key delegation -- no network contact     |
|  with KGC during field operations.                       |
|  MLWE reduction: GPV trapdoor.  Replaces: RSA-IBE, X.509 |
+----------------------------------------------------------+
|  L2 -- ThSig  Threshold Lattice Signatures               |
|  t-of-n Dilithium-compatible signing. No single          |
|  compromised node can forge swarm authorisation.         |
|  MLWE reduction: EUF-CMA.  Replaces: ECDSA, FROST       |
+----------------------------------------------------------+
|  L3 -- FHE    Fully Homomorphic Encryption               |
|  Compute on encrypted telemetry / patient records.       |
|  NTT-domain SIMD batching for FL gradient aggregation.   |
|  RLWE reduction (mod-switch to MLWE via BV12).           |
+----------------------------------------------------------+
|  L4 -- ORAM   Oblivious RAM + LWE-PIR                    |
|  Hide access patterns from quantum-capable adversary.    |
|  Operates on FHE ciphertext blocks. Ciphertext           |
|  re-randomisation on eviction (novel primitive).         |
|  LWE-PIR reduction.  Replaces: AES-ORAM, DDH-PIR        |
+----------------------------------------------------------+
         |
         v
  Single unified security proof (C5):
  e_MLWE >= e / (L + 7),  L = HIBE hierarchy depth
```

---

## QuantumShield: 3-Line Integration

```python
from quantumshield import QuantumShield, Profile

shield = QuantumShield(profile=Profile.DRONE)
shield.provision_hierarchy(['Wing-1', 'Drone-7'])    # offline, pre-flight
report = shield.secure_command(cmd, sender='HQ/Wing-1/Drone-7')
```

Six hardware profiles — one library, zero re-engineering:

| Profile | Hardware | n | k | PQ Security | RAM | Use Case |
|---------|----------|---|---|-------------|-----|----------|
| `SENSOR` | Ultra-low 64KB MCU | 128 | 1 | 48-bit | 64 KB | IoT sensors, actuators |
| `NANO_DRONE` | Cortex-M4, 256KB | 128 | 2 | 64-bit | 256 KB | Micro-UAV, nano-satellite |
| `DRONE` | Cortex-M7, 1MB | 256 | 2 | 100-bit | 1 MB | Tactical UAV, quadcopter |
| `VEHICLE` | Automotive MCU, 4MB | 256 | 3 | **128-bit** | 4 MB | Autonomous vehicle, AGV |
| `SATELLITE` | Rad-hard CPU, 8MB | 512 | 3 | 140-bit | 8 MB | LEO/GEO satellite |
| `SERVER` | Ground station | 512 | 4 | 168-bit | Unlimited | C2 server, cloud node |

All profiles: NTT-friendly, SHAKE-256 only, verified via Albrecht-Player-Scott lattice estimator (2024).

---

## Root Hardness Assumption

**All seven research contributions reduce to a single problem:**

```
Module-LWE (MLWE_{k=3, n=256, q=3329})

Given:  A in R_q^{k x k},  b = A*s + e in R_q^k
Decide: (A, b)  vs  (A, uniform)

Ring:    R_q = Z_q[x] / (x^256 + 1)
Error:   CBD_3  (centered binomial, sum of 3 bit-pairs)
         -- constant-time, hardware-friendly
Security: 128-bit post-quantum  (Kyber-768 / FIPS 203 equivalent)
NTT:     q = 3329 = 1 (mod 512) -- O(n log n) polynomial arithmetic
Hash:    SHAKE-256 only -- PQ-safe throughout
```

---

## Unified Security Theorem (Contribution C5)

**Theorem** (Unified QuantumVault Security).
Let A be any PPT adversary breaking QuantumVault-IND-CPA with advantage e. Then there
exists a PPT algorithm B solving MLWE_{k=3, n=256, q=3329} with advantage:

```
e_MLWE  >=  e / (L + 7)

where L = maximum HIBE hierarchy depth
      7 = 1 (ThSig) + 5 (modulus-switching, kappa=5) + 1 (ORAM-PIR)
```

Proved via a **6-game hybrid argument**:

| Game | Change | Advantage gap | Reduction target |
|------|--------|--------------|-----------------|
| H0 | Real system | e | — |
| H1 | HIBE simulated (L queries) | L * e_MLWE | MLWE via GPV trapdoor |
| H2 | ThSig simulated | 1 * e_MLWE | MLWE -> EUF-CMA |
| H3 | FHE + modulus-switch (kappa=5 steps) | 5 * e_MLWE | RLWE->MLWE (BV12) |
| H4 | ORAM access-pattern hidden | 1 * e_MLWE | LWE-PIR privacy |
| H5 | Ideal (zero leakage) | 0 | Perfect simulation |

For L=4, kappa=5: total overhead factor = 11.
Required MLWE for e=2^{-64}: e_MLWE >= 2^{-68} — within MLWE-128-bit guarantees.

---

## Seven Research Contributions

| ID | Contribution | Type | Target Venue |
|----|-------------|------|-------------|
| **C1** | FHE-native HIBE: ciphertexts evaluable under CKKS without format conversion | Theory + Impl | CRYPTO / EuroCrypt 2026 |
| **C2** | Threshold Dilithium with identifiable abort + O(n log n) comm + FIPS 204 output compat | Protocol + Impl | IEEE S&P 2026 |
| **C3** | NTT-FHE gradient aggregation for federated learning (2-4x throughput) | Applied Crypto | ACM CCS 2026 |
| **C4** | FHE-aware hierarchical ORAM with LWE-PIR + ciphertext re-randomisation | Theory + Proto | USENIX Security 2027 |
| **C5** | Unified MLWE reduction across all 4 layers (6-game hybrid) | Formal proof | CRYPTO / J. Cryptology |
| **C6** | QuantumShield: universal embedded PQ library, MIT licence | Software + Eval | NDSS / CCS 2027 |
| **C7** | Drone swarm PQ security: live 5-UAV testbed evaluation | Applied + Eval | IEEE INFOCOM / USENIX |

---

## Repository Structure

```
quantumvault-quantumshield/
|
+-- README.md
+-- LICENSE                         # MIT
+-- requirements.txt                # Python reference implementation deps
|
+-- quantumvault/                   # Cloud security stack
|   +-- __init__.py
|   +-- hibe.py                     # L1: Hierarchical IBE (MLWE, GPV trapdoor)
|   +-- threshold_sig.py            # L2: Threshold Dilithium (identifiable abort)
|   +-- fhe.py                      # L3: FHE / CKKS NTT batching
|   +-- oram.py                     # L4: FHE-aware ORAM + LWE-PIR
|   +-- unified_keygen.py           # Cross-layer key coordination
|   └-- params.py                   # MLWE parameter sets (n, k, q, CBD)
|
+-- quantumshield/                  # Universal embedded PQ library
|   +-- __init__.py
|   +-- profiles.py                 # 6 hardware profiles (SENSOR to SERVER)
|   +-- shield.py                   # QuantumShield main API (3-line integration)
|   +-- ntt.py                      # O(n log n) NTT over Z_q
|   +-- cbd.py                      # Centered binomial sampling (SHAKE-256)
|   └-- lwe_prf.py                  # BPR12 LWE-PRF for ORAM position map
|
+-- src/
|   +-- rust/                       # Production embedded library
|   |   +-- src/
|   |   |   +-- lib.rs
|   |   |   +-- ntt.rs              # AVX-512 + ARM Neon SIMD NTT
|   |   |   +-- mlwe.rs             # MLWE KeyGen / Enc / Dec
|   |   |   +-- hibe.rs             # HIBE delegation
|   |   |   +-- threshold.rs        # Threshold signing
|   |   |   +-- fhe.rs              # CKKS arithmetic
|   |   |   └-- oram.rs             # ORAM + PIR
|   |   +-- Cargo.toml
|   |   └-- targets/
|   |       +-- cortex_m7.json      # ARM Cortex-M7 target spec
|   |       └-- riscv32.json        # RISC-V embedded target
|   └-- lean4/                      # Formal verification (C1, C2, C5)
|       +-- MLWEHardness.lean
|       +-- HIBECorrectness.lean
|       └-- UnifiedReduction.lean
|
+-- proofs/
|   +-- c1_hibe_ind_cpa.md          # IND-ID-CPA proof under MLWE
|   +-- c2_threshold_euf_cma.md     # EUF-CMA proof with identifiable abort
|   +-- c3_fhe_circuit_privacy.md   # Circuit privacy + NTT batching proof
|   +-- c4_oram_access_indist.md    # Access-pattern indistinguishability
|   +-- c5_unified_6game.md         # 6-game hybrid H0-H5 (full proof)
|   +-- pir_lwe_security.md         # LWE-PIR 3-game hybrid
|   └-- lwe_prf_pseudorandomness.md # BPR12 PRF 3-game hybrid
|
+-- test/
|   +-- test_hibe.py                # KeyGen, delegation, encrypt/decrypt
|   +-- test_threshold.py           # t-of-n signing, identifiable abort
|   +-- test_fhe.py                 # CKKS NTT batching correctness
|   +-- test_oram.py                # ORAM access-pattern + re-randomisation
|   +-- test_shield_profiles.py     # All 6 QuantumShield profiles
|   └-- test_cross_layer.py         # HIBE key -> FHE session authentication
|
+-- benchmarks/
|   +-- bench_hibe.py               # Keygen / delegation / enc latency
|   +-- bench_threshold.py          # Per-node contribution + aggregation time
|   +-- bench_fhe.py                # FL gradient aggregation throughput
|   +-- bench_oram.py               # ORAM overhead vs N
|   +-- bench_shield_profiles.py    # All profiles: latency + RAM + flash
|   └-- targets/
|       +-- cortex_m7_results.csv
|       +-- cortex_m4_results.csv
|       └-- cloud_aws_results.csv
|
+-- experiments/
|   +-- mimic3_federated/           # QuantumVault on MIMIC-III ICU data
|   |   +-- run_federated.py        # Multi-hospital FHE analytics
|   |   └-- README.md               # IRB + PhysioNet credential notes
|   └-- drone_swarm/                # 5-UAV testbed evaluation
|       +-- mission_sim.py          # Simulated swarm mission (pre-testbed)
|       +-- pixhawk_integration/    # Pixhawk 6X flight controller integration
|       └-- README.md               # Hardware setup for live testbed
|
+-- docs/
|   +-- security.md                 # Full formal security boundary
|   +-- threat_model.md             # HNDL + quantum adversary model
|   +-- parameter_selection.md      # APS lattice estimator outputs (2024)
|   +-- compliance.md               # FIPS 203/204/205 alignment
|   +-- proposal/                   # Full PhD research proposal
|   └-- notation.md                 # Symbol glossary (Appendix A)
|
└-- examples/
    +-- military_uav_swarm.py       # CENTCOM -> Theater -> Squadron -> Drone
    +-- healthcare_federated.py     # Hospital Trust -> Department -> Clinician
    +-- satellite_network.py        # Ground Control -> Satellite -> Payload
    └-- industrial_iot.py           # Factory -> Zone -> Cell -> Sensor
```

---

## Installation

```bash
git clone https://github.com/your-org/quantumvault-quantumshield.git
cd quantumvault-quantumshield

python -m venv venv
source venv/bin/activate        # Linux / macOS
# venv\Scripts\activate         # Windows

pip install -r requirements.txt
```

**Requirements** (`requirements.txt`):
```
numpy>=1.24.0
scipy>=1.11.0        # lattice estimator cross-checks
pytest>=7.4.0
# Rust library: build with `cargo build --release --target thumbv7em-none-eabihf`
```

---

## Quick Start

### QuantumVault — Cloud Stack

```python
from quantumvault import QuantumVault

# Initialise cloud stack (all 4 layers, VEHICLE profile = 128-bit PQ)
qv = QuantumVault(n=256, k=3, q=3329)

# L1: HIBE key delegation (offline, depth-3 hierarchy)
root_sk, pk = qv.hibe.keygen()
dept_sk = qv.hibe.delegate(root_sk, identity='Hospital/Cardiology')
clinician_sk = qv.hibe.delegate(dept_sk, identity='Hospital/Cardiology/Dr-Smith')

# L2: Threshold signing (3-of-5 clinicians authorise model update)
shares = [qv.threshold.sign_share(clinician_sk, message, i) for i in range(5)]
signature = qv.threshold.aggregate(shares[:3])   # any 3 of 5 sufficient

# L3: FHE gradient aggregation (10 hospitals, 100 parameters each)
ct_gradients = [qv.fhe.encrypt(gradient) for gradient in local_gradients]
ct_aggregate = qv.fhe.ntt_aggregate(ct_gradients)  # NTT-domain SIMD batching

# L4: ORAM log write (access pattern hidden)
qv.oram.access('write', address=42, data=ct_aggregate)
```

### QuantumShield — Embedded API

```python
from quantumshield import QuantumShield, Profile

# Drone profile: Cortex-M7, 100-bit PQ security, <1MB RAM
shield = QuantumShield(profile=Profile.DRONE)

# Pre-flight key provisioning (offline, no KGC network contact needed)
shield.provision_hierarchy(['Wing-1', 'Drone-7'])

# Secure command processing
report = shield.secure_command(
    cmd=b'GOTO:48.123,16.456,ALT:500',
    sender='HQ/Wing-1/Drone-7'
)
print(f"Authenticated command: {report.verified}, latency: {report.ms}ms")
```

### Cross-Layer Example: Military UAV Swarm

```python
from quantumshield import QuantumShield, Profile

# CENTCOM -> Theater -> Squadron -> Individual Drone hierarchy
profiles = {
    'CENTCOM':   Profile.SERVER,      # 168-bit PQ
    'Squadron':  Profile.VEHICLE,     # 128-bit PQ
    'Drone':     Profile.DRONE,       # 100-bit PQ
    'Nano-UAV':  Profile.NANO_DRONE,  # 64-bit PQ (ephemeral)
}

# 5-drone swarm: threshold authorisation for target engagement
swarm = [QuantumShield(Profile.DRONE) for _ in range(5)]
shares = [drone.threshold_sign(mission_order, drone_id=i) for i, drone in enumerate(swarm)]
# Any 3-of-5 drones can authorise; single capture cannot forge
authorised = QuantumShield.aggregate_threshold(shares[:3])
```

---

## Formal Security Analysis

### LWE-PRF Pseudorandomness (3-Game Hybrid)

The ORAM position map uses the Banerjee-Peikert-Rosen (BPR12) LWE-PRF:

```
F_k(x) = round_M( (A_x * k)[0] / q )

G0 -> G1: Replace SHAKE-256-derived A_x with truly uniform  (ROM, zero advantage)
G1 -> G2: Replace (A_x, A_x*k) with (A_x, uniform)          (advantage <= q_F * e_LWE)
G2 -> G3: Rounding bias <= (M-1)/(2q) = 32/6658 ~ 0.005 per query

Total: e' <= q_F * (e_LWE + M/(2q))  -- negligible for polynomial q_F
```

### PIR Security (Single-Server Computational)

```
Breaking LWE-PIR  =>  solving LWE_{256, 3329, chi_{3.2}}

|Pr[A(Query(i0))=1] - Pr[A(Query(i1))=1]|  <=  e

Communication: O(sqrt(N)) per query; O(log^2 N) ORAM overhead
```

### QuantumShield Profile Security (APS Estimator 2024)

| Profile | MLWE Params | Classical lambda | Quantum lambda | NIST Equiv |
|---------|-------------|-----------------|----------------|-----------|
| SENSOR | n=128, k=1, q=3329 | ~96-bit | ~48-bit | Lightweight |
| NANO_DRONE | n=128, k=2, q=3329 | ~130-bit | ~64-bit | Below Kyber-512 |
| DRONE | n=256, k=2, q=3329 | ~200-bit | ~100-bit | Kyber-512 |
| VEHICLE | n=256, k=3, q=3329 | ~260-bit | ~128-bit | **Kyber-768** |
| SATELLITE | n=512, k=3, q=12289 | ~280-bit | ~140-bit | Above Kyber-768 |
| SERVER | n=512, k=4, q=12289 | ~340-bit | ~168-bit | Kyber-1024+ |

---

## Performance Targets

| Operation | Profile | Target Latency | Hardware |
|-----------|---------|---------------|----------|
| HIBE KeyGen (depth-3) | DRONE | < 200ms | Cortex-M7 |
| Threshold Sign (3-of-5) | DRONE | < 500ms end-to-end | Swarm network |
| Per-node signing contribution | DRONE | < 100ms | Cortex-M7 |
| FHE gradient aggregation (10 hospitals x 100 params) | SERVER | < 5 seconds | Cloud |
| ORAM access (N = 2^20 blocks) | SERVER | < 10x vs plaintext ORAM | Cloud |
| NANO_DRONE peak RAM | NANO_DRONE | < 200 KB | Cortex-M4 |
| SENSOR flash footprint | SENSOR | < 48 KB | 64KB MCU |
| End-to-end QuantumVault overhead | SERVER | < 4x vs non-PQ baseline | Cloud |

---

## Research Roadmap

```
Year 1 (Months 1-12): Theory & Formal Design
  ├── C1: FHE-native HIBE formal proof (EuroCrypt 2026 submission)
  ├── C2: Threshold Dilithium identifiable-abort proof
  ├── C3: NTT-FHE gradient aggregation scheme
  ├── C4: FHE-aware ORAM access-pattern proof
  ├── C5: Unified reduction H0-H3 games
  └── QuantumShield parameter space verified (APS estimator)

Year 2 (Months 13-24): Implementation & Benchmarking
  ├── Python reference: QuantumVault + all QuantumShield profiles (~3,000 LOC)
  ├── Rust production: NTT AVX-512 + ARM Neon SIMD, Cortex-M7 verified
  ├── Benchmark suite: latency / throughput / RAM / flash per profile
  ├── C2 -> IEEE S&P 2026
  └── C3 -> ACM CCS 2026

Year 3 (Months 25-36): System Integration & Evaluation
  ├── QuantumVault cloud prototype: AWS + MIMIC-III (46,000 ICU records)
  ├── QuantumShield drone testbed: 5x Pixhawk 6X UAVs, 5G ground link
  ├── Adversarial evaluation: replay / spoofing / traffic analysis
  ├── C5 complete -> CRYPTO 2027
  └── C4 -> USENIX Security 2027; C6 open-source release

Year 4 (Months 37-48): Thesis & Dissemination
  ├── PhD thesis writing and examination
  ├── C7 drone field paper -> IEEE INFOCOM 2028
  ├── QuantumShield v1.0 MIT licence public release
  ├── Formal verification (Lean 4): C1, C2, C5
  └── NIST PQC working group + NATO CCDCOE engagement
```

---

## Target Applications

### Military / Tactical
- **UAV swarm command & control**: HIBE delegation (offline, pre-flight) + threshold signing
  (t-of-n prevents single-capture forgery) + FHE telemetry fusion + ORAM flight log privacy
- **Naval systems**: Fleet HQ → Ship → Subsystem → Actuator hierarchy
- **Satellite networks**: Ground Control → Satellite → Payload (offline delegation, no real-time KGC)

### Healthcare / Federated Analytics
- **Multi-hospital federated learning**: FHE gradient aggregation; no patient data leaves
  the hospital; quantum-safe even against nation-state eavesdroppers
- **MIMIC-III prototype**: 46,000 ICU records, IRB-approved, PhysioNet-credentialed
- **Identity hierarchy**: Hospital Trust → Department → Clinician → Device

### Sovereign AI / Cloud Infrastructure
- Ministry-level identity management via HIBE
- Inter-agency threshold authorisation for classified dataset analytics
- FHE cross-ministry computation; ORAM audit-log privacy

### Industrial IoT
- Factory → Zone → Cell → Sensor node hierarchy (SENSOR profile, 48KB flash)
- Autonomous ground vehicles (VEHICLE profile, 128-bit PQ)

---

## Why Existing Approaches Fall Short

| Gap | Prior Work | This Research |
|-----|-----------|---------------|
| HIBE-FHE integration | All prior HIBE ciphertexts incompatible with CKKS — expensive re-encoding required | C1: new R_q^{k+1} ciphertext format natively evaluable under CKKS |
| Threshold PQ signatures | Damgard et al. (2021): no identifiable abort; Boneh et al. (2023): O(n^2) comm | C2: identifiable abort + O(n log n) + FIPS 204 output compatibility — first all-three |
| FHE for federated learning | Kim et al. (2020): CKKS aggregation; no NTT-domain batching for FL | C3: NTT SIMD slot packing for FL gradients — 2-4x throughput |
| PQ ORAM | Path ORAM (2013): plaintext only; Ishai et al. (2021): LWE-PIR but no FHE cells | C4: FHE ciphertext blocks + re-randomisation on eviction — first composition |
| Embedded PQ integration | PQM4 (2019): primitives in isolation; no unified library | C6: HIBE+ThSig+FHE+ORAM in one library, auto hardware-profile selection |

---

## Open Problems

1. **Tight unified reduction**: eliminate the kappa=5 modulus-switching factor by finding
   a prime q* satisfying NTT-compatibility, MLWE-128-bit security, and FHE noise budget
   simultaneously. Candidates: q* = 2^30 + 3 (1073741827), q* = 2^31 - 483 (2013265921).

2. **Sub-100ms threshold signing on Cortex-M7**: current per-node contribution target is
   <100ms; AVX-512 NTT in Rust library is the key optimisation path.

3. **ORAM bandwidth at N=2^30**: current proof covers N=2^20; scaling LWE-PIR communication
   O(sqrt(N)) to larger databases requires compressed query techniques.

4. **Formal machine-checked proofs**: Lean 4 verification of C1 (HIBE IND-ID-CPA),
   C2 (ThSig EUF-CMA with identifiable abort), and C5 (6-game unified reduction).

5. **Three-layer OR-security extension**: composing QuantumShield with QCLEP-L's
   AES-OR-MLWE construction for ultra-long-retention scenarios (satellite archives, >25yr).

---

## Notation Reference

| Symbol | Definition |
|--------|-----------|
| R_q | Polynomial ring Z_q[x]/(x^n + 1) |
| MLWE_{k,n,q,chi} | Module-LWE: distinguish (A, As+e) from uniform |
| CBD_eta | Centered binomial distribution (sum of eta bit-pairs) |
| NTT | Number Theoretic Transform -- O(n log n) polynomial multiply |
| KGC | Key Generation Centre -- root of HIBE delegation tree |
| F_k(x) | LWE-PRF (BPR12): F_k(x) = round_M((A_x * k)[0] / q) |
| FHE.Enc(pk, m) | FHE encryption: (c0,c1) s.t. c0+c1*sk ~ m*scale (mod q_fhe) |
| ORAM.Access(op,a,d) | Oblivious RAM: op in {read,write}, address a, data d |
| PIR.Query(i,N) | LWE-PIR query for index i in database of size N |
| ThSig.Sign(sk_i, msg) | Party i contribution to t-of-n threshold signature |
| HIBE.Delegate(sk_id, id') | Offline delegation: parent key -> child key for id' |
| e_MLWE | Adversary's advantage against MLWE -- root security parameter |

---

## Expected Outputs

| Output | Timeline |
|--------|----------|
| 7 peer-reviewed publications (CRYPTO, CCS, IEEE S&P, USENIX, INFOCOM) | Years 1-4 |
| 1 journal paper (J. Cryptology or IEEE Trans. IT) | Year 4 |
| QuantumVault open-source library (Python + Rust), MIT licence | Year 2 |
| QuantumShield embedded library (ARM Cortex-M7 + RISC-V), MIT licence | Year 3 |
| Formal proofs in Lean 4 / Coq for C1, C2, C5 | Year 3-4 |
| MIMIC-III federated analytics prototype (IRB-approved) | Year 3 |
| 5-UAV swarm testbed evaluation (first real-world PQ drone security) | Year 3 |
| Policy brief: NATO CCDCOE + EU NIS2 compliance guidance | Year 4 |

---

## Funding

Targeting: **EU Horizon Europe** / National Research Council / **NATO Science for Technology**

Security clearance recommended — dual military/civilian application scope.

---


---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

<p align="center">
  <sub>QuantumVault + QuantumShield · Unified Post-Quantum Security · PhD Research Programme</sub><br/>
  <sub>Department of Computer Science & Information Security Engineering</sub>
</p>
