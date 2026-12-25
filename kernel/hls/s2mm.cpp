// Writes an AXI4-Stream of 64-bit words to card memory.
#include <ap_int.h>
#include <hls_stream.h>
#include <ap_axi_sdata.h>
typedef qdma_axis<64, 0, 0, 0> pkt;
extern "C" void s2mm(ap_uint<64>* out, hls::stream<pkt>& in, int nwords) {
#pragma HLS INTERFACE m_axi port = out offset = slave bundle = gmem max_write_burst_length = 64
#pragma HLS INTERFACE axis port = in
#pragma HLS INTERFACE s_axilite port = out
#pragma HLS INTERFACE s_axilite port = nwords
#pragma HLS INTERFACE s_axilite port = return
  for (int i = 0; i < nwords; i++) {
#pragma HLS PIPELINE II = 1
    pkt v = in.read(); out[i] = v.data;
  }
}
