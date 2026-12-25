// Reads 64-bit words from card memory into an AXI4-Stream.
#include <ap_int.h>
#include <hls_stream.h>
#include <ap_axi_sdata.h>
typedef qdma_axis<64, 0, 0, 0> pkt;
extern "C" void mm2s(const ap_uint<64>* in, hls::stream<pkt>& out, int nwords) {
#pragma HLS INTERFACE m_axi port = in offset = slave bundle = gmem max_read_burst_length = 64
#pragma HLS INTERFACE axis port = out
#pragma HLS INTERFACE s_axilite port = in
#pragma HLS INTERFACE s_axilite port = nwords
#pragma HLS INTERFACE s_axilite port = return
  for (int i = 0; i < nwords; i++) {
#pragma HLS PIPELINE II = 1
    pkt v; v.data = in[i]; v.keep_all(); v.last = (i == nwords - 1); out.write(v);
  }
}
