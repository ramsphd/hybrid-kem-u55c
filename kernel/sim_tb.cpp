// Verilator testbench for hybrid_kem_top. usage: sim jobs.bin expected.bin [fault_period]
#include "Vhybrid_kem_top.h"
#include "verilated.h"
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <vector>
using namespace std; typedef uint64_t u64;
static vector<u64> rd(const char*f){FILE*p=fopen(f,"rb");vector<u64> v;u64 x;while(fread(&x,8,1,p)==1)v.push_back(x);fclose(p);return v;}
int main(int c,char**a){
  auto J=rd(a[1]),E=rd(a[2]); size_t N=J.size()/161; long fp=c>3?atol(a[3]):0;
  auto*d=new Vhybrid_kem_top; unsigned s=1; auto R=[&]{s=s*1103515245u+12345u;return (s>>8);};
  size_t ip=0; vector<u64> cur; vector<int> seen(N,0); long ok=0,flag=0,wrong=0,dup=0,expect_bad_ok=0,first_out=-1,last_out=0,first_in=-1; long cyc=0,faults=0;
  int W[4][17]={{0},{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0},{0},{0}};
  int WX[15]={0,255,255,256,6750,512,263,255,7,7,8,12,255,38,1}; int WM[17]={0,96,1600,48,96,4,96,96,64,64,1344,96,88,84,84,256,96}; (void)W;
  d->ap_rst_n=0; d->ap_clk=0;
  while(cyc<20000000){
    d->ap_clk=0; d->ap_rst_n=cyc>8;
    d->s_axis_tvalid = ip<J.size() && (R()%4!=0); d->s_axis_tdata = ip<J.size()?J[ip]:0; d->s_axis_tkeep=0xff; d->s_axis_tlast=(ip%161)==160;
    d->m_axis_tready = (R()%5!=0);
#ifdef FAULT_INJECT
    d->f_tgt=0; d->f_site=0; d->f_bit=0;
    if(fp && cyc>1000 && R()%fp==0){ int t=1+R()%3; d->f_tgt=t; if(t==3){int si=1+R()%16; d->f_site=si; d->f_bit=R()%WM[si];} else {int si=1+R()%14; d->f_site=si; d->f_bit=R()%WX[si];} faults++; }
#endif
    d->eval();
    bool acc=d->s_axis_tvalid&&d->s_axis_tready, out=d->m_axis_tvalid&&d->m_axis_tready; u64 od=d->m_axis_tdata; bool last=d->m_axis_tlast;
    d->ap_clk=1; d->eval();
    if(acc){ if(first_in<0)first_in=cyc; ip++; }
    if(out){ cur.push_back(od);
      if(last){ if(first_out<0)first_out=cyc; last_out=cyc;
        if(cur.size()!=149){printf("bad length %zu\n",cur.size());}
        size_t jid=cur[0]&0xffffffff; int st=(cur[0]>>32)&0xff; const u64*e=&E[jid*149]; int est=(e[0]>>32)&0xff;
        if(jid>=N){printf("bad job id %zu\n",jid);} else {
          if(seen[jid])dup++; seen[jid]=1;
          bool data_ok=true; for(int i=1;i<149;i++) if(cur[i]!=((st&1)?e[i]:0)) data_ok=false;
          if(st&1){ if(!(est&1)){expect_bad_ok++; printf("J %zu released although expected status %02x\n",jid,est);} else if(!data_ok){wrong++; if(wrong<=3){printf("J %zu WRONG released, bad words:",jid); for(int i=1;i<149;i++) if(cur[i]!=e[i]) printf(" %d",i); printf("\n");}} else ok++; }
          else { flag++; if(!data_ok) printf("J %zu flagged but data not zeroed\n",jid); if(!fp && st!=est && !((est&4)&&(st&4))) printf("J %zu status %02x expected %02x\n",jid,st,est); }
        }
        cur.clear(); }
      }
    cyc++;
    size_t done=0; for(auto x:seen)done+=x; if(done==N) break;
  }
  size_t got=0; for(auto x:seen)got+=x;
  printf("SUMMARY jobs %zu returned %zu released_ok %ld flagged %ld wrong_released %ld released_but_expected_bad %ld duplicates %ld faults %ld cycles %ld first_result %ld steady_cycles_per_job %.1f\n",
    N,got,ok,flag,wrong,expect_bad_ok,dup,faults,cyc,first_out-first_in,(double)(last_out-first_out)/max<long>(1,(long)got-1));
}
