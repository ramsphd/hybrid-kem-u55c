# ML-KEM-768 encapsulation block

- `mlkem768_encaps.v`: the hardware (Verilog-2001, one file).
- `build_u55c.tcl`: place and route for the Alveo U55C.
- `tb.cpp`, `jobs.hex`: simulation testbench and 300 test jobs (ek, m, ciphertext, secret).
- `mlkem_fault_campaign.csv`: fault-injection counts. Each fault was put in one run, followed by a clean second run.

## Timing and area on a HACC build server (no booking)

    source /tools/Xilinx/Vivado/2024.2/settings64.sh
    nohup vivado -mode batch -source build_u55c.tcl -tclargs 3.333 > build.log 2>&1 &
    grep -E "^ERROR|RESULT" build.log

## Simulate (Verilator)

    verilator --cc --exe --build -O3 -Wno-fatal --top-module mlkem768_encaps mlkem768_encaps.v tb.cpp
    ./obj_dir/Vmlkem768_encaps jobs.hex

## Interface

Send 148 little-endian 64-bit words of the public key, then 4 words of the random message.
136 ciphertext words come out on `ct_data`; there is no back-pressure, so the receiver must have room.
`done` marks the last word, with the shared secret on `ss`. If `bad_ek` is high, the key failed the
FIPS 203 modulus check and the result must be discarded. The run-twice comparison is done outside this block.

## Not covered

Power and electromagnetic side channels, and persistent defects.
