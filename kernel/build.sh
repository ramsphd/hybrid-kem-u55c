#!/bin/bash
# Builds the card file. Takes several hours. usage: ./build.sh [pairs]
set -e
P=${1:-4}
: "${PLATFORM:=xilinx_u55c_gen3x16_xdma_3_202210_1}"
cd "$(dirname "$0")"
vivado -mode batch -source package_kernel.tcl -tclargs $P -log pkg.log -journal pkg.jou
v++ -c -t hw --platform $PLATFORM -k mm2s -o mm2s.xo hls/mm2s.cpp
v++ -c -t hw --platform $PLATFORM -k s2mm -o s2mm.xo hls/s2mm.cpp
v++ -l -t hw --platform $PLATFORM --config link.cfg --kernel_frequency 300 -o hybrid.xclbin mm2s.xo s2mm.xo hybrid_kem.xo
echo "BUILT hybrid.xclbin with $P pairs"
