# Hardware measurements (Alveo U55C, ETH Zurich HACC)

Build: Vitis 2024.2, platform xilinx_u55c_gen3x16_xdma_3_202210_1, 4 engine pairs, `--kernel_frequency 300`.
Vitis auto-scaled the kernel clock to **259.6 MHz** (10 failing paths, worst slack −0.518 ns, inside an X25519
multiplier adder tree in SLR1). Link time 6 h 4 min; xclbin 62.7 MB.

Utilisation (whole device incl. shell): 355,288 LUT (shell 107,889), 315,541 REG (shell 136,116), 419 BRAM,
1,424 DSP (shell 4; kernel 1,420).

A rebuild with SSI_SpreadLogic_high placement, aggressive physical optimisation and routing ended at
WNS −0.614 ns (≈253 MHz) and was not used.

## Runs on hacc-u55c-11

| Run | Jobs | Result | Kernel handshakes/s | With PCIe |
|---|---|---|---|---|
| mix ×1 | 80 | 64 correct, 16 flagged, 0 wrong | — | — |
| card ×20 | 10,240 | all correct | 356,210 | 317,368 |
| card ×100 | 51,200 | all correct | 358,594 | 323,835 |
| mix ×100 | 8,000 | 6,400 correct, 1,600 flagged, 0 wrong | 354,864 | — |

Design ceiling: 365,800 handshakes/s (98.0% reached).

Single-job latency, 5 runs (µs): 223.3, 245.8, 256.2, 284.4, 240.9 — median 246 µs (includes kernel launch over PCIe).

Board power: 45.0 W idle, 50.3 W maximum under load → about 7,100 handshakes/J (≈140 µJ per handshake).
Power was read while the host alternated between preparing and running jobs.

## Fault campaigns (RTL simulation)

| Campaign | Faults | Wrong results released |
|---|---|---|
| ML-KEM-768 checked block, transient | 16,000 | 0 |
| X25519 engine, transient | 16,384 | 0 |
| System (2 pairs, 1,104 jobs) | 7,150 | 0 |
| ML-KEM permanent, checks | 2,000 (all detected) | 0 |
| ML-KEM permanent, duplication baseline | 1,200 (none detected) | 1,200 |

Raw data: `blocks/*/rtl_fault_campaign.csv`, `blocks/mlkem768-checked/permanent_fault_test.csv`,
`kernel/system_fault_campaign.csv`, `model/model_fault_campaign.csv`.
