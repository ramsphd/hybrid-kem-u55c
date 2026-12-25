// Verilator testbench. usage: sim vectors.txt [faults.txt [gap]]; gap>0: random idle input, gap<0: isolated rounds of 16 jobs, fault cycles relative to round
#include "Vx25519_engine.h"
#include "verilated.h"
#include <cstdio>
#include <vector>
#include <string>
#include <cstring>
#include <map>
using namespace std;
struct V{ uint32_t k[8],u[8],o[8]; };
static void hx(const char*s,uint32_t*w){ for(int i=0;i<8;i++){w[i]=0;for(int j=0;j<4;j++){unsigned b;sscanf(s+2*(4*i+j),"%2x",&b);w[i]|=b<<(8*j);}} }
int main(int c,char**a){
  vector<V> v; char A[80],B[80],O[80]; FILE*f=fopen(a[1],"r");
  while(fscanf(f,"%79s %79s %79s",A,B,O)==3){V x;hx(A,x.k);hx(B,x.u);hx(O,x.o);v.push_back(x);} fclose(f);
  map<long,pair<int,int>> flt; map<long,int> fid;
  if(c>2){f=fopen(a[2],"r");long cy;int s,b;while(fscanf(f,"%ld %d %d",&cy,&s,&b)==3)flt[cy]={s,b};fclose(f);}
  int gap=c>3?atoi(a[3]):0;
  auto*d=new Vx25519_engine; d->rst=1;d->clk=0;d->in_valid=0;
  long cyc=0, base=0, rel=-1; long rnd=-1; size_t in=0,done=0; long bad=0,fl=0,wrong=0; vector<long> t0(v.size()); long latmin=1e9,latmax=0,first=0,last=0;
  unsigned seed=7;
  while(done<v.size() && cyc<(long)v.size()*3200+200000){
    d->clk=0; d->rst=cyc<4; seed=seed*1103515245+12345;
    if(gap<0 && cyc>=4 && in==done && in%16==0 && (cyc-4)%16==0 && in<v.size()){ base=cyc; rnd++; }
    if(gap<0) rel = rnd<0?-1:rnd*100000+(cyc-base); else rel=cyc;
    d->in_valid = cyc>=4 && in<v.size() && (gap<0 ? (rnd>=0 && cyc-base<16) : (!gap || (seed>>16)%gap==0));
    if(in<v.size()){ for(int i=0;i<8;i++){d->in_k[i]=v[in].k[i]&(i==7?0x7fffffffu:~0u);d->in_u[i]=v[in].u[i]&(i==7?0x7fffffffu:~0u);} d->in_tag=in&0xffff; }
#ifdef FI
    auto it=flt.find(rel); d->f_site=it==flt.end()?0:it->second.first; d->f_bit=it==flt.end()?0:it->second.second;
#endif
    d->eval(); bool acc=d->in_valid&&d->in_ready;
    d->clk=1; d->eval();
    if(acc){t0[in]=cyc;in++;}
    if(d->out_valid){ int t=d->out_tag; bool eq=true; for(int i=0;i<8;i++) if(d->out_data[i]!=v[t].o[i]) eq=false;
      long L=cyc-t0[t]; if(L<latmin)latmin=L; if(L>latmax)latmax=L; if(!done)first=cyc; last=cyc; done++;
      if(d->out_fault){fl++; bool z=true; for(int i=0;i<8;i++) if(d->out_data[i])z=false; printf("J %d %s\n",t,z?"FLAG":"LEAK");}
      else if(!eq){wrong++;printf("J %d WRONG\n",t);} }
    cyc++;
  }
  printf("SUMMARY jobs %zu done %zu flagged %ld silent_wrong %ld latency %ld..%ld cycles %ld\n",v.size(),done,fl,wrong,latmin,latmax,cyc);
}
