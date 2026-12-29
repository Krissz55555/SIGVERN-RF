#define INPUT 0x01
#define OUTPUT 0x03
#include "learned_shadow_engine.h"
#include "fixtures.h"
#include <cassert>
#include <cstdio>
using namespace learned_shadow;
void ready(Engine& e){for(unsigned n=0;!e.ready()&&!e.complete()&&n<100000;++n)e.step(1);}
void finish(Engine& e){ready(e);if(!e.complete()){assert(e.finishPress());for(unsigned n=0;!e.complete()&&n<MaxWork;++n)e.step(1);}assert(e.complete());}
int main(){
  Engine* e=new Engine;
  Library bad=*fixtures[0];bad.profileCount=9;e->begin(bad);assert(e->complete()&&e->result().failure==Failure::MODEL&&e->result().profiles==0);
  e->begin(*fixtures[0]);ready(*e);assert(!e->packet(2049)&&e->result().decision==Decision::INSUFFICIENT_EVIDENCE);
  e->begin(*fixtures[0]);ready(*e);assert(e->packet(40));int16_t data[40]={};assert(!e->append(data,33));assert(e->result().failure==Failure::INPUT_INVALID);
  e->begin(*fixtures[0]);ready(*e);assert(e->packet(40));assert(!e->finishPacket());
  e->begin(*fixtures[0]);ready(*e);assert(e->packet(3));int16_t zero[]={200,0,-200};assert(e->append(zero,3)&&e->finishPacket());finish(*e);assert(e->result().decision==Decision::INSUFFICIENT_EVIDENCE);
  Library empty={nullptr,nullptr,nullptr,nullptr,0,0,0,0};e->begin(empty);ready(*e);finish(*e);assert(e->result().decision==Decision::INSUFFICIENT_EVIDENCE);
  // More than 16 separated timing classes: fail closed rather than retain a favourable subset.
  e->begin(*fixtures[0]);ready(*e);assert(e->packet(20));int16_t varied[20];int x=100;
  for(unsigned i=0;i<20;++i){varied[i]=int16_t((i%2?-1:1)*x);x=x*13/10;}
  assert(e->append(varied,20)&&e->finishPacket());finish(*e);assert(e->result().failure==Failure::LIMIT);
  auto single=*fixtures[1];assert(single.profileCount==1);
  assert(single.templates[0].contrastCount==0&&single.templates[0].provenMask==0);
  std::printf("PASS model/input/resource limits, empty/single library, Arduino INPUT macro, workspace=%zu bytes; target timing NOT PROVEN\n",sizeof(Engine));delete e;
}
