#include "deep_structure.h"
#include <algorithm>
#include <cstring>
#include <cmath>

namespace deep_structure {
namespace {
int magnitude(int16_t x){return x<0?-int(x):int(x);}
int quant(int16_t x){return std::max(1,(magnitude(x)+8)/16);}
bool near(int16_t a,int16_t b){
  if((a<0)!=(b<0))return false;
  const int x=quant(a),y=quant(b),d=std::abs(x-y);
  return d<=1 || d*100<=std::max(x,y)*20;
}
uint8_t groupOf(int16_t x){return uint8_t((x>0?2:0)+(magnitude(x)>=2000?1:0));}
}
const char* stateName(State s){switch(s){case State::LOADING:return "loading";case State::RUNNING:return "running";case State::COMPLETE:return "complete";case State::INCOMPLETE:return "incomplete";}return "unknown";}
void Engine::fail(const char* e){state=State::INCOMPLETE;error=e;motifs=0;}
bool Engine::add(const Packet& m,const int16_t* data){
  if(state!=State::LOADING)return false;
  if(!data||!m.count||m.count>MaxPacketPulses||m.press>=5||packets>=MaxPackets||m.count>MaxPulses-total){fail("INPUT_LIMIT");return false;}
  uint32_t duration=0;
  for(uint16_t n=0;n<m.count;++n){if(!data[n]){fail("INVALID_PULSE");return false;}duration+=uint32_t(magnitude(data[n]));}
  if(duration!=m.duration){fail("DURATION_MISMATCH");return false;}
  packet[packets]=m;packet[packets++].offset=total;
  std::memcpy(raw+total,data,m.count*sizeof(int16_t));total+=m.count;return true;
}
bool Engine::begin(){
  if(state!=State::LOADING)return false;
  uint8_t mask=0;uint32_t counts[5]{};
  for(uint16_t n=0;n<packets;++n){const auto& p=packet[n];mask|=uint8_t(1U<<p.press);counts[p.press]+=p.count;if(!p.baseValid||!p.complete||p.flags||p.decision!=0)strictPress[p.press]=false;}
  if(mask!=31){fail("FIVE_PRESSES_REQUIRED");return false;}
  for(uint8_t p=0;p<5;++p){if(counts[p]>8192){fail("PRESS_PULSE_LIMIT");return false;}shortestPressPacket=std::min(shortestPressPacket,uint16_t(counts[p]));}
  state=State::RUNNING;phase=0;return true;
}
bool Engine::strictSupported()const{
  if(state!=State::COMPLETE)return false;
  for(uint8_t p=0;p<5;++p)if(!strictPress[p]||!pressApproved[p])return false;
  for(uint8_t m=0;m<motifs;++m)if(motif[m].qualified)return true;
  return false;
}
const char* Engine::verdict()const{
  if(state!=State::COMPLETE)return "INSUFFICIENT_EVIDENCE";
  for(uint8_t m=0;m<motifs;++m)if(motif[m].qualified)return "STRUCTURAL_FAMILY_OBSERVED";
  if(motifs)return "COMMON_PARTIAL_MOTIF_OBSERVED";
  return "INSUFFICIENT_EVIDENCE";
}
void Engine::step(uint32_t budget){
  while(budget-- && state==State::RUNNING){
    if(++work>MaxWork){fail("WORK_LIMIT");break;}
    if(phase==0){ // Global seeds use ALL packets, never a favorable subset.
      if(pos<total){++histogram[groupOf(raw[pos])][quant(raw[pos])];++pos;}
      else {phase=1;group=0;bin=1;groupStart=0;groupOpen=false;}
    }else if(phase==1){
      if(group==4){phase=3;pos=0;pi=0;local=0;continue;}
      if(bin==2049){phase=2;i=uint16_t(groupStart+1);continue;}
      const uint16_t b=bin++,n=histogram[group][b];
      if(n<((group&1)?1:5))continue;
      if(!groupOpen || b-cluster[clusters-1].last>3 || (b-cluster[clusters-1].first)*16>192){
        if(clusters==MaxClusters){fail("CLUSTER_LIMIT");continue;}
        Cluster& c=cluster[clusters++];c.sign=group<2?-1:1;c.gap=(group&1)!=0;c.first=b;c.last=b;groupOpen=true;
      }
      Cluster& c=cluster[clusters-1];c.last=b;c.sum+=uint32_t(b)*16*n;c.seeds=uint16_t(c.seeds+n);
    }else if(phase==2){ // Deterministic low-to-high neighborhood merge.
      if(i>=clusters){++group;bin=1;groupStart=clusters;groupOpen=false;phase=1;continue;}
      Cluster& a=cluster[i-1];Cluster& b=cluster[i];
      const double ca=double(a.sum)/a.seeds,cb=double(b.sum)/b.seeds;
      if((cb-ca)*100<=cb*24 && (b.last-a.first)*16<=192){
        a.last=b.last;a.sum+=b.sum;a.seeds=uint16_t(a.seeds+b.seeds);
        for(uint8_t n=uint8_t(i);n+1<clusters;++n)cluster[n]=cluster[n+1];
        --clusters;
      }else ++i;
    }else if(phase==3){ // Assignment, ambiguity and polarity, original coordinates.
      if(pos==total){phase=4;seed=0;continue;}
      const Packet& p=packet[pi];const int16_t v=raw[pos];uint8_t found=Unassigned,hits=0;
      for(uint8_t c=0;c<clusters;++c){
        const Cluster& cl=cluster[c];const double center=double(cl.sum)/cl.seeds;
        if((v<0?-1:1)==cl.sign && (magnitude(v)>=2000)==cl.gap && std::abs(quant(v)*16-center)<=std::max(32.0,center*.20)){found=c;++hits;}
      }
      labels[pos]=hits==1?found:Unassigned;
      if(hits!=1)++bad;
      if(hits==1){Cluster& c=cluster[found];++c.support;c.observedSum+=uint32_t(magnitude(v));c.minimum=std::min(c.minimum,uint16_t(magnitude(v)));c.maximum=std::max(c.maximum,uint16_t(magnitude(v)));c.pressMask|=uint8_t(1U<<p.press);}
      if(local && (v<0)==(raw[pos-1]<0))++k;
      ++pos;++local;
      if(local==p.count){if(uint32_t(p.count-1-k)*100<uint32_t(p.count-1)*95)polarityEligible=false;if(uint32_t(bad)*1000>uint32_t(p.count)*250)assignmentEligible=false;++pi;local=0;k=0;bad=0;}
    }else if(phase==4){ // Every seed packet from physical press zero is searched.
      while(seed<packets && packet[seed].press!=0)++seed;
      if(seed==packets){phase=8;mi=0;target=0;i=0;j=0;continue;}
      const auto& p=packet[seed];
      for(uint16_t n=0;n<p.count;++n)support[n]=65535;
      pass=0;target=0;i=0;j=0;phase=5;
    }else if(phase==5){
      if(pass==5){phase=7;i=0;continue;}
      if(target==0){std::memset(bestRow,0,sizeof bestRow);}
      while(target<packets && packet[target].press!=pass)++target;
      if(target==packets){
        for(uint16_t n=0;n<packet[seed].count;++n)support[n]=std::min(support[n],bestRow[n]);
        ++pass;target=0;continue;
      }
      std::memset(rows,0,sizeof rows);i=0;j=0;phase=6;
    }else if(phase==6){ // One DP cell per operation; row parity avoids clearing rows.
      const auto& a=packet[seed];const auto& b=packet[target];
      const uint8_t x=labels[a.offset+i],y=labels[b.offset+j];
      const uint16_t value=x!=Unassigned&&x==y?uint16_t(rows[(i+1)&1][j]+1):0;
      rows[i&1][j+1]=value;bestRow[i]=std::max(bestRow[i],value);
      if(++j==b.count){j=0;rows[(i+1)&1][0]=0;if(++i==a.count){++target;phase=5;}}
    }else if(phase==7){
      const auto& p=packet[seed];
      if(i==p.count){++seed;phase=4;continue;}
      const uint16_t length=support[i],end=i+1;++i;
      if(length<MinMotif||length<best)continue;
      if(length>best){best=length;motifs=0;}
      const uint8_t* candidate=labels+p.offset+end-length;
      bool duplicate=false;for(uint8_t m=0;m<motifs;++m)if(std::memcmp(motif[m].labels,candidate,length)==0)duplicate=true;
      if(duplicate)continue;
      if(motifs==MaxMotifs){fail("CANDIDATE_LIMIT");continue;}
      Motif& m=motif[motifs++];m.length=length;m.count=0;m.distinct=0;m.triples=0;m.comparisons=0;m.deviations=0;m.qualified=false;std::memset(m.variable,0,sizeof m.variable);std::memcpy(m.labels,candidate,length);
    }else if(phase==8){ // All occurrences in all original packets; no concatenation.
      if(mi==motifs){phase=11;mi=0;occurrence=0;i=0;continue;}
      Motif& m=motif[mi];
      if(target==packets){left=0;right=1;k=0;phase=9;continue;}
      const auto& p=packet[target];
      if(i+m.length>p.count){++target;i=0;j=0;continue;}
      if(labels[p.offset+i+j]!=m.labels[j]){++i;j=0;continue;}
      if(++j==m.length){
        if(m.count==MaxOccurrences){fail("OCCURRENCE_LIMIT");continue;}
        Occurrence& o=m.occurrences[m.count++];o.packet=target;o.begin=i;o.end=i+m.length;
        ++i;j=0;
      }
    }else if(phase==9){ // Timing agreement across every pair of occurrences.
      Motif& m=motif[mi];
      if(left+1>=m.count){phase=10;i=0;j=0;classSeen=0;std::memset(tripleSeen,0,sizeof tripleSeen);continue;}
      if(right>=m.count){++left;right=left+1;k=0;continue;}
      const auto& a=m.occurrences[left];const auto& b=m.occurrences[right];
      const int16_t x=raw[packet[a.packet].offset+a.begin+k],y=raw[packet[b.packet].offset+b.begin+k];
      ++m.comparisons;if(!near(x,y)){++m.deviations;m.variable[k]=1;if(m.deviations>4096){fail("DEVIATION_LIMIT");continue;}}
      if(++k==m.length){k=0;++right;}
    }else if(phase==10){
      Motif& m=motif[mi];
      if(i<m.length){
        const uint32_t bit=1UL<<m.labels[i];if(!(classSeen&bit))++m.distinct;classSeen|=bit;
        if(i>=2){const uint16_t triple=uint16_t(m.labels[i-2]*1024+m.labels[i-1]*32+m.labels[i]);const uint8_t flag=uint8_t(1U<<(triple&7));if(!(tripleSeen[triple>>3]&flag))++m.triples;tripleSeen[triple>>3]|=flag;}
        ++i;continue;
      }
      uint8_t mask=0;for(uint16_t n=0;n<m.count;++n)mask|=uint8_t(1U<<packet[m.occurrences[n].packet].press);
      // Coverage denominator is the smallest complete observed press pulse total.
      // With one packet per press this is exactly the original 3B2.1 seed length.
      // No inferred gap between captures. Every packet
      // participates in ambiguity/polarity checks, including invalid/partial RAW.
      m.qualified=mask==31&&polarityEligible&&assignmentEligible&&m.distinct>=4&&m.triples>=6&&uint32_t(m.length)*1000>=uint32_t(shortestPressPacket)*500&&uint64_t(m.deviations)*1000<=uint64_t(m.comparisons)*50;
      ++mi;target=0;i=0;j=0;phase=8;
    }else if(phase==11){ // Mark one covered pulse per operation, no quadratic scan.
      if(mi==motifs){phase=12;pi=0;pos=0;local=0;sections=0;continue;}
      const auto& m=motif[mi];
      if(occurrence==m.count){++mi;occurrence=0;i=0;continue;}
      const auto& o=m.occurrences[occurrence];covered[packet[o.packet].offset+o.begin+i]=1;
      if(++i==m.length){i=0;++occurrence;}
    }else if(phase==12){ // Original gap-derived observed-section comparisons.
      if(pi==packets){state=State::COMPLETE;continue;}
      const auto& p=packet[pi];
      if(pos==p.count || magnitude(raw[p.offset+pos])>=2000){
        if(pos-local>=MinMotif){sectionBegin[sections]=local;sectionEnd[sections]=uint16_t(pos);++sections;}
        local=uint16_t(pos+1);
        if(pos==p.count){phase=13;left=0;right=1;k=0;continue;}
      }
      ++pos;
    }else if(phase==13){
      if(left+1>=sections){++pi;pos=0;local=0;sections=0;phase=12;continue;}
      if(right>=sections){++left;right=left+1;k=0;continue;}
      const uint16_t length=sectionEnd[left]-sectionBegin[left];
      if(length!=sectionEnd[right]-sectionBegin[right]){++right;k=0;continue;}
      const auto& p=packet[pi];
      const uint8_t x=labels[p.offset+sectionBegin[left]+k],y=labels[p.offset+sectionBegin[right]+k];
      if(x==Unassigned||x!=y){++right;k=0;continue;}
      if(++k==length){
        if(repeats==MaxOccurrences){fail("REPEAT_LIMIT");continue;}
        auto& r=repeated[repeats++];r.packet=pi;r.left=sectionBegin[left];r.right=sectionBegin[right];r.length=length;
        ++right;k=0;
      }
    }
  }
}
static_assert(sizeof(Engine)<=400*1024,"3B4 PSRAM workspace hard limit");
}
