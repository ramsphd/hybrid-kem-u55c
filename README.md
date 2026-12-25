# Fail-closed hybrid post-quantum key exchange on the Alveo U55C

RTL, testbenches, fault-injection results and host code for the paper
*"Fail-closed hybrid post-quantum key exchange at line rate on a datacenter FPGA"*.
(https://zenodo.org/badge/DOI/10.5281/zenodo.25629217.svg)](https://doi.org/10.5281/zenodo.25629217)
The design is a server engine for the TLS 1.3 hybrid group **X25519MLKEM768**: per handshake it runs one
ML-KEM-768 encapsulation (FIPS 203) and two X25519 scalar multiplications, checks every stage with low-cost
algebraic checks (weighted checksums, mod-7 residues, parity, selective duplication, ladder invariants), and
releases a result only if every check passed. Otherwise it returns zeros and a reason code.

**Measured on an Alveo U55C (ETH Zurich HACC), 4 engine pairs at 259.6 MHz:**

| | |
|---|---|
| Throughput, kernel only | 358,594 handshakes/s (98.0% of the design ceiling) |
| Throughput, including PCIe | 323,835 handshakes/s |
| Single-job latency (median of 5) | 246 µs, including kernel launch |
| Board power under load | 50.3 W (≈7,100 handshakes/J) |
| Correctness | 51,200 handshakes all correct; 1,600 malformed inputs all flagged |
| Fault campaigns (RTL) | 45,034 injected faults, 0 wrong results released |

## Layout

```
kernel/              the full Vitis kernel (4 pairs) — see kernel/README.md
  rtl/               hybrid_kem.v (pair controller, release gate, card top) + the two engines
  hls/               mm2s / s2mm data movers (HBM <-> AXI4-Stream)
  host.cpp           XRT host: runs jobs, checks every returned word, prints handshakes/s
  build.sh, link.cfg, package_kernel.tcl
  sim_tb.cpp         Verilator system testbench (random stalls, back-pressure, optional fault injection)
  data/              test jobs and expected results (mix: 80 jobs incl. 16 malformed; card: 512 jobs)
  system_fault_campaign.csv
blocks/
  x25519-engine/     checked 16-thread Montgomery-ladder engine (150 DSP48E2), testbench, fault campaign
  mlkem768-checked/  ML-KEM-768 encapsulation with algebraic checks, testbench, transient + permanent fault results
  mlkem768-unchecked/ the unchecked baseline used for the duplication comparison
model/               Python reference model (with a fault hook), test vectors, model-level fault results
results/             hardware measurements from the HACC runs
```

## Quick start

**1. Reference model** (Python 3, no dependencies):

```
cd model && python3 check_vectors.py     # expect: 60/60 vectors match
```

**2. Block simulation** (Verilator 5.x), for example the X25519 engine:

```
cd blocks/x25519-engine
verilator --cc --exe --build -O3 -Wno-fatal --top-module x25519_engine x25519_engine.v tb.cpp
./obj_dir/Vx25519_engine
```

Each block's README gives its own command and the Vivado out-of-context build (`build_u55c.tcl`).

**3. System simulation** (all three engines, the release gate and the stream interface):

```
cd kernel
verilator --cc --exe --build -O3 -Wno-fatal --top-module hybrid_kem_top \
  rtl/hybrid_kem.v rtl/x25519_engine.v rtl/mlkem768_encaps_chk.v sim_tb.cpp -o sim
./obj_dir/sim data/jobs_mix.bin data/expected_mix.bin          # no faults
./obj_dir/sim data/jobs_mix.bin data/expected_mix.bin 300      # one fault every ~300 cycles
```

For fault injection, build with `-DFAULT_INJECT` (see the ports `f_tgt`, `f_site`, `f_bit` in `hybrid_kem.v`).

**4. Hardware build and run** — Vitis/Vivado 2024.2, platform `xilinx_u55c_gen3x16_xdma_3_202210_1`.
See `kernel/README.md`. The full link takes about 6 hours; Vitis closed timing at 259.6 MHz with default settings.
The HACC cluster can be booked at no cost by researchers.

## Interface summary

- Job: 161 × 64-bit words (header, server X25519 secret, client X25519 share, client ML-KEM key, ML-KEM randomness).
- Result: 149 words (header `{status, id}`, ciphertext, server share, ML-KEM secret, X25519 secret).
- Status bits: 0 released; 1 ML-KEM check; 2 malformed key; 3 X25519 check; 4 all-zero X25519 secret.
  Every data word is zero unless bit 0 is set.

## Scope and caveats

This is research code. It is **not constant-time hardened against side channels** and has not been
evaluated against physical fault injection or multi-fault attacks; the reference model is not constant time
and is for verification only. Do not use it to protect real traffic.

## Citation

If you use this work, please cite the paper (details in `CITATION.cff`, updated on publication) and the
archived release on Zenodo.

## Licence

Apache License 2.0 — see `LICENSE`.
