// usage: sim jobs.hex [faults.txt [stall]]   jobs.hex: one line per job: ek||m||ct||ss in hex
// faults.txt lines: job cycle_after_first_input site bit
#include "Vmlkem768_encaps_chk.h"
#include "verilated.h"
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <map>
#include <string>
#include <fstream>
using namespace std; typedef uint64_t u64;
int main(int c,char**a){
  ifstream f(a[1]); string s; vector<vector<u64>> J;
  while(getline(f,s)){ vector<u64> w; for(size_t i=0;i+16<=s.size();i+=16){u64 x=0;for(int b=7;b>=0;b--)x=x<<8|strtoul(s.substr(i+2*b,2).c_str(),0,16);w.push_back(x);} J.push_back(w);}
  map<pair<long,long>,pair<int,int>> F; if(c>2){ifstream g(a[2]);long j,cy;int si,b;while(g>>j>>cy>>si>>b)F[{j,cy}]={si,b};}
  int stall=c>3?atoi(a[3]):0; auto*d=new Vmlkem768_encaps_chk; long T=0; unsigned seed=1; long lo=1e9,hi=0,sum=0,good=0,wrong=0,hang=0,nerr=0;
  auto rst=[&]{d->rst=1;d->in_valid=0;for(int i=0;i<4;i++){d->clk=0;d->eval();d->clk=1;d->eval();}d->rst=0;}; rst();
  for(size_t j=0;j<J.size();j++){ auto&w=J[j]; size_t in=0,o=0; long t=0,t0=-1; u64 hsh=0; bool ok=true,fin=false,bad=false,er=false;
    while(t<20000){ d->clk=0; seed=seed*1103515245+12345; d->in_valid=in<152&&(!stall||(seed>>16)%stall==0); if(in<152)d->in_data=w[in];
#ifdef FI
      auto it=F.find({(long)j,t}); if(it==F.end()) it=F.find({(long)j,-1L}); d->f_site=it==F.end()?0:it->second.first; d->f_bit=it==F.end()?0:it->second.second;
#endif
      d->eval(); bool acc=d->in_valid&&d->in_ready; d->clk=1; d->eval(); if(acc){if(t0<0)t0=t;in++;}
      if(d->ct_valid){ hsh=hsh*1000003ULL^(u64)d->ct_data; if(o>=136||d->ct_data!=w[152+o])ok=false; o++; }
      t++; if(d->done){ for(int i=0;i<4;i++){u64 x=d->ss[2*i]|((u64)d->ss[2*i+1]<<32); hsh=hsh*1000003ULL^x; if(x!=w[288+i])ok=false;} bad=d->bad_ek; er=d->err; fin=true; break; }
    }
    if(getenv("HASH")&&fin)printf("HASH %zu %016llx %d\n",j,(unsigned long long)hsh,(int)ok);
    if(!fin){hang++;printf("J %zu HANG\n",j);rst();}
    else{ if(o!=136)ok=false; if(ok)good++;else wrong++; if(er)nerr++; if(!ok||bad||er)printf("J %zu %s%s%s\n",j,ok?"OK":"WRONG",bad?" BAD_EK":"",er?" ERR":""); long L=t-t0; lo=min(lo,L);hi=max(hi,L);sum+=L; }
  }
  printf("SUMMARY jobs %zu good %ld wrong %ld hang %ld err %ld cycles min %ld max %ld mean %.1f\n",J.size(),good,wrong,hang,nerr,lo,hi,(double)sum/max(1L,good+wrong));
}
