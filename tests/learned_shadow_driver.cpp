#include "learned_shadow_engine.h"
#include "fixtures.h"
#include <fstream>
#include <iostream>
#include <cstdlib>
using namespace learned_shadow;
int main(int argc,char** argv){
  if(argc!=2)return 2;
  std::ifstream input(argv[1]);unsigned model,packets;
  while(input>>model>>packets){
    if(model>=fixtureCount)return 3;
    Engine* engine=new Engine;engine->begin(*fixtures[model]);
    while(!engine->ready()&&!engine->complete())engine->step(1);
    for(unsigned p=0;p<packets;++p){unsigned count;input>>count;
      if(!engine->packet(count))return 4;
      for(unsigned i=0;i<count;){int16_t chunk[32];unsigned n=count-i<32?count-i:32;
        for(unsigned j=0;j<n;++j){int value;input>>value;if(value<-32768||value>32767)return 5;chunk[j]=int16_t(value);}
        if(!engine->append(chunk,n))return 6;
        i+=n;
      }
      if(!engine->finishPacket())return 7;
      while(!engine->ready()&&!engine->complete())engine->step(7);
      if(engine->complete()){for(unsigned q=p+1;q<packets;++q){unsigned n;int discard;input>>n;while(n--)input>>discard;}break;}
    }
    if(!engine->complete()){engine->finishPress();while(!engine->complete())engine->step(3);}
    const auto& r=engine->result();
    std::cout<<decisionName(r.decision)<<' '<<unsigned(r.matched)<<' '<<unsigned(r.failure)<<' '<<r.work<<' '<<r.comparisons;
    for(unsigned i=0;i<r.profiles;++i)std::cout<<' '<<decisionName(r.profile[i]);
    std::cout<<'\n';delete engine;
  }
}
