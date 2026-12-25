# ML-KEM-768 encapsulation with low-cost error detection

- `mlkem768_encaps_chk.v`: the hardware (Verilog-2001, one file).
- `build_u55c.tcl`: place and route for the Alveo U55C.
- `tb.cpp`, `jobs.hex`: simulation testbench and 300 test jobs (ek, m, ciphertext, secret).
- `rtl_fault_campaign.csv`: 16,000 single transient faults injected into the circuit, one per job.
- `permanent_fault_test.csv`: permanent faults (active for a whole job), this block against running the unchecked block twice.

## Timing and area on a HACC build server (no booking)

    source /tools/Xilinx/Vivado/2024.2/settings64.sh
    nohup vivado -mode batch -source build_u55c.tcl -tclargs 3.333 > build.log 2>&1 &
    grep -E "^ERROR|^RESULT" build.log
    for k in "CLB LUTs" "CLB Registers" "Block RAM Tile" "DSPs"; do grep -m1 "| $k " out_3.333/utilization.txt; done
    grep -E "^\|   [^ ]" out_3.333/hier.txt

Checksum weight tables are in block RAM.

## Interface

As the unchecked block, plus `err`, valid in the same cycle as `done`.
The ciphertext words come out before the checks finish: the receiver must hold them until `done`,
and discard them and the secret if `err` or `bad_ek` is high. A job takes about 2,440 cycles.

## Checks

- Keccak: a second state register with its own round logic (module `keccak_dup`), compared every cycle; duplicated message,
  seed, secret and counters.
- Input buffer and squeeze buffer: parity. Noise and matrix samplers: duplicated and compared.
- Public key and y-hat memories: one parity bit per coefficient, checked at every read.
- Forward NTT: weighted checksum of the noise (at the sampler) against the y-hat words.
- Multiply units: mod-7 residue check of every product and reduction, on cycles that carry data.
- Accumulation and inverse NTT: weighted checksum of the products against the inverse-NTT output.
- Noise and message addition: checksum of the output against inverse-NTT output plus noise plus message.
- Compression: each output checked to lie in the interval of its input. Packing: duplicated and compared.

## Not covered

Control state machines other than the duplicated counters; power and electromagnetic side channels;
several faults at once.
