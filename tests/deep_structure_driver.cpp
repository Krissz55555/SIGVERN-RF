#include "deep_structure.h"
#include <iostream>
#include <fstream>
#include <memory>
#include <cassert>
#include <vector>
#include <cstring>
int main(int argc,char** argv){
  assert(argc>=2);std::ifstream input(argv[1]);assert(input);
  std::unique_ptr<deep_structure::Engine> e(new deep_structure::Engine);
  unsigned count;input>>count;assert(count<=80);
  for(unsigned n=0;n<count;++n){unsigned press,index,length,duration,valid,complete,decision,flags;input>>press>>index>>length>>duration>>valid>>complete>>decision>>flags;assert(input&&length<=2048);
    std::vector<int16_t> data;for(unsigned k=0;k<length;++k){int v;input>>v;assert(input&&v>=-32768&&v<=32767);data.push_back(int16_t(v));}
    deep_structure::Packet p;p.press=uint8_t(press);p.index=uint8_t(index);p.count=uint16_t(length);p.duration=duration;p.baseValid=valid;p.complete=complete;p.decision=uint8_t(decision);p.flags=flags;
    if(!e->add(p,data.data()))break;
  }
  for(unsigned p=0;p<5;++p){int strict;input>>strict;e->strictPress[p]=strict;e->pressApproved[p]=true;}
  if(e->begin())while(e->state==deep_structure::State::RUNNING)e->step(argc>=3?unsigned(std::stoul(argv[2])):512);
  std::cout<<"{\"state\":\""<<deep_structure::stateName(e->state)<<"\",\"error\":\""<<e->error<<"\",\"verdict\":\""<<e->verdict()<<"\",\"strict\":"<<(e->strictSupported()?"true":"false")<<",\"packets\":"<<e->packets<<",\"pulses\":"<<e->total<<",\"work\":"<<e->work<<",\"memory\":"<<sizeof(*e)<<",\"clusters\":[";
  for(unsigned n=0;n<e->clusters;++n){const auto& c=e->cluster[n];if(n)std::cout<<",";std::cout<<"{\"id\":"<<n<<",\"sign\":"<<int(c.sign)<<",\"gap\":"<<(c.gap?"true":"false")<<",\"center\":"<<double(c.sum)/c.seeds<<",\"support\":"<<c.support<<"}";}
  std::cout<<"],\"motifs\":[";
  for(unsigned n=0;n<e->motifs;++n){const auto& m=e->motif[n];if(n)std::cout<<",";std::cout<<"{\"length\":"<<m.length<<",\"qualified\":"<<(m.qualified?"true":"false")<<",\"distinct\":"<<m.distinct<<",\"triples\":"<<m.triples<<",\"comparisons\":"<<m.comparisons<<",\"deviations\":"<<m.deviations<<",\"labels\":[";
    for(unsigned k=0;k<m.length;++k){if(k)std::cout<<",";std::cout<<unsigned(m.labels[k]);}std::cout<<"],\"occurrences\":[";
    for(unsigned k=0;k<m.count;++k){const auto& o=m.occurrences[k];const auto& p=e->packet[o.packet];if(k)std::cout<<",";std::cout<<"{\"press\":"<<unsigned(p.press)<<",\"packet\":"<<unsigned(p.index)<<",\"begin\":"<<o.begin<<",\"end\":"<<o.end<<"}";}std::cout<<"]}";
  }
  std::cout<<"]}\n";
}
