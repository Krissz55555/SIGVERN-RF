#include "quick_learn.h"
#include <cassert>
#include <iostream>
#include <fstream>
using namespace quick_learn;
Capture fixed() {Capture c;c.radio=1;c.frequencyHz=433920000;c.valid=true;c.complete=true;
 for(int i=0;i<32;++i){c.raw.push_back(300);c.raw.push_back(-900);}return c;}
int main(int argc,char** argv) {
 if(argc>2) {
  std::ifstream f(argv[1]);Session s;assert(s.start(0));
  for(unsigned press=0;press<2;++press) {
   unsigned count;f>>count;assert(s.arm(press*100+1,true));
   for(unsigned j=0;j<count;++j) {
    Capture x;unsigned n,radio,flags,owner;int valid,complete;
    f>>n>>radio>>x.frequencyHz>>valid>>complete>>flags>>owner;
    x.radio=radio;x.valid=valid;x.complete=complete;x.qualityFlags=flags;x.owner=static_cast<Owner>(owner);
    for(unsigned i=0;i<n;++i){int v;f>>v;x.raw.push_back(static_cast<int16_t>(v));}
    x.finalizedMs=press*100+2+j;assert(s.observe(x,x.finalizedMs));
   }
   assert(s.finish(press*100+50));assert(s.approve(press*100+51));
  }
  assert(f);std::cout<<s.json()<<'\n';return 0;
 }
 if(argc>1) {
  std::ifstream f(argv[1]);Capture c[2];
  for(auto& x:c) {unsigned n,radio,flags,owner;int valid,complete;
   f>>n>>radio>>x.frequencyHz>>valid>>complete>>flags>>owner;
   x.radio=radio;x.valid=valid;x.complete=complete;x.qualityFlags=flags;x.owner=static_cast<Owner>(owner);
   for(unsigned i=0;i<n;++i){int v;f>>v;x.raw.push_back(static_cast<int16_t>(v));}
  }
  assert(f);auto r=assess(c[0],c[1]);
  int16_t a[512]={},b[512]={};auto pa=SigvernRawMatch::prepare(c[0].raw.data(),c[0].raw.size(),a,512);auto pb=SigvernRawMatch::prepare(c[1].raw.data(),c[1].raw.size(),b,512);
  auto original=SigvernRawMatch::comparePrepared(a,pa.pulseCount,b,pb.pulseCount);
  assert(r.matcher.matched==original.matched && r.matcher.similarity==original.similarity && r.matcher.comparedPulses==original.comparedPulses);
  Session s;assert(s.start(0));assert(s.arm(1,true));c[0].finalizedMs=2;assert(s.observe(c[0],2));assert(s.finish(3));assert(s.approve(4));assert(s.arm(5,true));c[1].finalizedMs=6;assert(s.observe(c[1],6));assert(s.finish(7));assert(s.approve(8));
  std::cout<<s.json()<<'\n';return 0;
 }
 auto a=fixed(),b=a;assert(assess(a,b).verdict==Verdict::RAW_CANDIDATE);
 b.radio=2;assert(assess(a,b).verdict==Verdict::INCONCLUSIVE);b=a;b.frequencyHz++;
 assert(assess(a,b).verdict==Verdict::INCONCLUSIVE);
 b=a;b.owner=Owner::KNOWN;assert(assess(a,b).verdict==Verdict::KNOWN_PROTOCOL);
 b.owner=Owner::AMBIGUOUS;assert(assess(a,b).verdict==Verdict::INCONCLUSIVE);
 b=a;b.valid=false;assert(assess(a,b).verdict==Verdict::CAPTURE_RETRY);
 b=a;b.complete=false;assert(assess(a,b).verdict==Verdict::CAPTURE_RETRY);
 b=a;b.qualityFlags=3;assert(assess(a,b).verdict==Verdict::CAPTURE_RETRY);
 b=a;b.raw[0]=0;assert(assess(a,b).verdict==Verdict::CAPTURE_RETRY);
 b=a;b.raw.resize(513,300);assert(assess(a,b).verdict==Verdict::CAPTURE_RETRY);
 b=a;b.raw.clear();assert(assess(a,b).verdict==Verdict::CAPTURE_RETRY);
 b=a;b.raw.assign(64,300);assert(assess(a,b).verdict==Verdict::CAPTURE_RETRY);
 // A matching score can mask localized duration/content changes.
 a.raw.clear();for(int i=0;i<80;++i)a.raw.push_back((i%2?-1:1)*(300+(i*137)%1000));
 b=a;b.raw[20]*=2;
 auto changed=assess(a,b);assert(changed.matcher.matched);assert(changed.changedPulses>0);
 assert(changed.verdict==Verdict::DEEP_RECOMMENDED);
 // A later repeat differs while the matcher still reduces the burst.
 auto repeated=fixed();repeated.raw[40]=600;
 auto hidden=assess(fixed(),repeated);
 assert(hidden.matcher.matched && hidden.verdict==Verdict::DEEP_RECOMMENDED);
 Session s;assert(!s.arm(0,true));assert(!s.start(0,0));assert(s.start(0));assert(!s.start(0));
 assert(!s.arm(1,false));assert(s.arm(1,true));a=fixed();a.finalizedMs=2;
 assert(s.observe(a,2));assert(s.observe(a,3));assert(s.press(0).packets.size()==2);
 assert(!s.arm(4,true));assert(s.finish(4));assert(!s.observe(a,5));
 assert(s.approve(6));assert(s.press(0).packets[0].raw==a.raw);
 assert(!s.arm(7,false));assert(s.arm(8,true));assert(!s.observe(a,9)); // stale prior press
 a.finalizedMs=10;assert(s.observe(a,10));assert(s.finish(11));assert(s.approve(12));
 assert(s.state()==State::COMPLETE);assert(s.result().verdict==Verdict::RAW_CANDIDATE);
 assert(!s.arm(13,true));assert(!s.approve(13));assert(!s.cancel(13));
 // A second packet cannot hide V2 ownership, source drift or rejection.
 for(int mode=0;mode<5;++mode) {
  Session multi;assert(multi.start(0));assert(multi.arm(1,true));
  Capture first=fixed();first.finalizedMs=2;assert(multi.observe(first,2));
  Capture extra=first;extra.finalizedMs=3;
  if(mode==0)extra.owner=Owner::KNOWN;
  if(mode==1)extra.owner=Owner::AMBIGUOUS;
  if(mode==2)extra.radio=2;
  if(mode==3)extra.valid=false;
  if(mode==4)extra.frequencyHz++;
  assert(multi.observe(extra,3));assert(multi.finish(4));assert(multi.approve(5));
  assert(!multi.arm(4,true));assert(multi.arm(6,true));
  first.finalizedMs=7;assert(multi.observe(first,7));assert(multi.finish(8));assert(multi.approve(9));
  const auto expected=mode==0?Verdict::KNOWN_PROTOCOL:mode==3?Verdict::CAPTURE_RETRY:Verdict::INCONCLUSIVE;
  assert(multi.result().verdict==expected);
 }
 Session timeout;assert(timeout.start(0,10));assert(timeout.arm(1,true));assert(timeout.tick(11));
 assert(timeout.state()==State::REVIEW1 && timeout.press(0).timedOut);assert(!timeout.observe(a,12));
 assert(timeout.approve(12));assert(timeout.arm(13,true));assert(timeout.tick(23));assert(timeout.approve(24));
 assert(timeout.result().verdict==Verdict::CAPTURE_RETRY);
 Session cancelled;assert(cancelled.start(1));assert(cancelled.arm(2,true));a.finalizedMs=3;
 assert(cancelled.observe(a,3));assert(cancelled.cancel(4));assert(cancelled.press(0).packets.size()==1);
 assert(!cancelled.start(5));assert(!cancelled.tick(2));
 Session overflow;assert(overflow.start(0));assert(overflow.arm(1,true));a.finalizedMs=2;
 for(int i=0;i<16;++i) { assert(overflow.observe(a,2)); }
 assert(!overflow.observe(a,2));
 assert(overflow.press(0).overflow&&overflow.press(0).droppedPackets==1);
 assert(overflow.finish(3));assert(overflow.approve(4));assert(overflow.arm(5,true));a.finalizedMs=6;
 assert(overflow.observe(a,6));assert(overflow.finish(7));assert(overflow.approve(8));
 assert(overflow.result().verdict==Verdict::CAPTURE_RETRY);
 // Invalid raw remains byte-for-byte available after review and cancellation.
 Session invalid;assert(invalid.start(0));assert(invalid.arm(1,true));a.valid=false;a.finalizedMs=2;a.rejection="bad\n\"raw";
 assert(invalid.observe(a,2));a.raw[0]=999;assert(invalid.press(0).packets[0].raw[0]!=999);
 assert(invalid.finish(3));assert(invalid.cancel(4));assert(!invalid.press(0).packets[0].valid);
 std::cout<<invalid.json()<<'\n';
}

