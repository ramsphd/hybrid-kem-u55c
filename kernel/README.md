# Checked hybrid X25519MLKEM768 key exchange — Alveo U55C kernel

rtl/hybrid_kem.v        pair controller (2 checked X25519 engines + 1 checked ML-KEM-768) and card top (P pairs, AXI4-Stream)
rtl/x25519_engine.v, rtl/mlkem768_encaps_chk.v   frozen blocks
hls/mm2s.cpp, hls/s2mm.cpp   data movers between HBM and the kernel streams
package_kernel.tcl      packages the RTL as a free-running Vitis kernel (hybrid_kem.xo)
link.cfg                connects mm2s -> hybrid_kem_top -> s2mm, HBM[0]/HBM[1]
host.cpp                XRT host: runs jobs, checks every result, prints handshakes/s
build.sh [pairs]        full build to hybrid.xclbin (several hours)
data/jobs_*.bin, data/expected_*.bin   test jobs and reference results (mix = 80 incl. 16 bad, card = 512)
sim_tb.cpp, system_fault_campaign.csv  Verilator testbench and system fault results

Job (161 x 64-bit words, little-endian): header (job id), server X25519 secret (4), client X25519 share (4), client ML-KEM key (148), ML-KEM randomness (4)
Result (149 words): header {status, job id}, ciphertext (136), server X25519 share (4), ML-KEM secret (4), X25519 secret (4)
status bit 0 = released; 1 ML-KEM check, 2 malformed key, 3 X25519 check, 4 all-zero X25519 secret. Data words are zero unless released.

## On hacc-build-01
  source /tools/Xilinx/Vivado/2024.2/settings64.sh
  source /tools/Xilinx/Vitis/2024.2/settings64.sh      # if v++ is not found, check: ls /tools/Xilinx
  source /opt/xilinx/xrt/setup.sh
  ls /opt/xilinx/platforms                             # check the U55C platform name; set PLATFORM if it differs
  cd ~/hybrid-kernel && nohup ./build.sh 4 > build.log 2>&1 &
  tail -f build.log

## On the booked U55C node
  g++ -O2 -std=c++17 host.cpp -o host -I$XILINX_XRT/include -L$XILINX_XRT/lib -lxrt_coreutil -pthread
  ./host hybrid.xclbin data/jobs_mix.bin data/expected_mix.bin
  ./host hybrid.xclbin data/jobs_card.bin data/expected_card.bin 20
