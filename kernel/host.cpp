// Runs hybrid key-exchange jobs on the card and checks every result.
// usage: ./host hybrid.xclbin jobs.bin expected.bin [copies]
#include <xrt/xrt_device.h>
#include <xrt/xrt_kernel.h>
#include <xrt/xrt_bo.h>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
typedef uint64_t u64; using clk = std::chrono::steady_clock;
static std::vector<u64> rd(const char* f) { FILE* p = fopen(f, "rb"); std::vector<u64> v; u64 x; while (fread(&x, 8, 1, p) == 1) v.push_back(x); fclose(p); return v; }
static double us(clk::time_point a, clk::time_point b) { return std::chrono::duration<double, std::micro>(b - a).count(); }
int main(int argc, char** argv) {
  if (argc < 4) { printf("usage: %s hybrid.xclbin jobs.bin expected.bin [copies]\n", argv[0]); return 1; }
  auto J = rd(argv[2]), E = rd(argv[3]); size_t N = J.size() / 161; size_t C = argc > 4 ? atol(argv[4]) : 1; size_t T = N * C;
  xrt::device dev(0); auto uuid = dev.load_xclbin(argv[1]);
  xrt::kernel kin(dev, uuid, "mm2s"), kout(dev, uuid, "s2mm");
  xrt::bo bin(dev, T * 161 * 8, kin.group_id(0)), bout(dev, T * 149 * 8, kout.group_id(0));
  u64* pin = bin.map<u64*>(); u64* pout = bout.map<u64*>();
  for (size_t t = 0; t < T; t++) { memcpy(pin + t * 161, &J[(t % N) * 161], 161 * 8); pin[t * 161] = t; }
  memset(pout, 0, T * 149 * 8);
  auto t0 = clk::now(); bin.sync(XCL_BO_SYNC_BO_TO_DEVICE); bout.sync(XCL_BO_SYNC_BO_TO_DEVICE); auto t1 = clk::now();
  xrt::run rout(kout); rout.set_arg(0, bout); rout.set_arg(2, (int)(T * 149)); rout.start();
  xrt::run rin(kin); rin.set_arg(0, bin); rin.set_arg(2, (int)(T * 161));
  auto t2 = clk::now(); rin.start(); rin.wait(); rout.wait(); auto t3 = clk::now();
  bout.sync(XCL_BO_SYNC_BO_FROM_DEVICE); auto t4 = clk::now();
  std::vector<int> seen(T, 0); size_t ok = 0, flagged = 0, wrong = 0, bad = 0, wrong_flag = 0;
  for (size_t r = 0; r < T; r++) {
    const u64* o = pout + r * 149; size_t id = o[0] & 0xffffffffu; int st = (o[0] >> 32) & 0xff;
    if (id >= T || seen[id]) { bad++; continue; } seen[id] = 1;
    const u64* e = &E[(id % N) * 149]; int est = (e[0] >> 32) & 0xff; bool same = true;
    for (int i = 1; i < 149; i++) if (o[i] != ((st & 1) ? e[i] : 0)) same = false;
    if (st & 1) { if (!(est & 1) || !same) wrong++; else ok++; }
    else { flagged++; if (est & 1) wrong_flag++; }
  }
  double k = us(t2, t3);
  printf("jobs %zu  released correct %zu  flagged %zu (of which expected good %zu)  WRONG released %zu  bad ids %zu\n", T, ok, flagged, wrong_flag, wrong, bad);
  printf("kernel time %.1f us  -> %.0f handshakes/s on the card\n", k, T / k * 1e6);
  printf("with PCIe copies (in %.1f us, out %.1f us) -> %.0f handshakes/s\n", us(t0, t1), us(t3, t4), T / us(t0, t4) * 1e6);
  return wrong ? 2 : 0;
}
