# Checked X25519 engine

- `x25519_engine.v`: the hardware (Verilog-2001, one file).
- `build_u55c.tcl`: place and route for the Alveo U55C.
- `tb.cpp`, `vectors.txt`: simulation testbench and 2,048 test jobs.
- `rtl_fault_campaign.csv`: fault-injection counts.

## Get real timing and area on a HACC build server (no booking)

    vivado -version
    vivado -mode batch -source build_u55c.tcl -tclargs 3.333 | tee build.log
    grep RESULT build.log

Send back the RESULT line and `out_3.333/utilization.txt`.
If WNS is negative, the clock target was missed; repeat with 4.000 (250 MHz).

## Simulate (Verilator)

    verilator --cc --exe --build -O3 -Wno-fatal --top-module x25519_engine x25519_engine.v tb.cpp
    ./obj_dir/Vx25519_engine vectors.txt

## Interface

One job is accepted when `in_valid` and `in_ready` are both high. `in_u` and `in_k` are little-endian
integers; the scalar is clamped inside. `in_ready` serves 16 job slots in turn, so hold `in_valid` until accepted.
Results carry the job's tag. If `out_fault` is high, `out_data` is zero and must be discarded.
An all-zero result without `out_fault` means a low-order input: TLS requires the caller to abort.

## Not covered

Power and electromagnetic side channels: scalar bits select register addresses. Persistent defects were not tested.
