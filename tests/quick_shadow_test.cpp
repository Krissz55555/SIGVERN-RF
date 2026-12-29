#include "quick_shadow.h"
#include "quick_shadow_match.h"
#include "quick_shadow_platform.h"
#include <cassert>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <vector>
#include <random>
#include <mutex>
#include <thread>
#include <atomic>
using namespace quick_shadow;
namespace mock {
std::mutex mutex;std::thread::id owner;
std::atomic<uint32_t> now(100),us(0);std::atomic<unsigned> rejectLockCountdown(0);bool failAllocation=false,denyLock=false;size_t bytes=0;
}
namespace quick_shadow_platform {
bool begin(){mock::owner=std::this_thread::get_id();return true;}
bool owner(){return mock::owner==std::this_thread::get_id();}
bool lock(){if(mock::rejectLockCountdown.load()&&mock::rejectLockCountdown.fetch_sub(1)==1)return false;return !mock::denyLock&&mock::mutex.try_lock();}void unlock(){mock::mutex.unlock();}
void* allocate(size_t n){if(mock::failAllocation)return nullptr;mock::bytes+=n;return std::malloc(n);}
void release(void* p){mock::bytes=0;std::free(p);}
uint32_t nowMs(){return mock::now.load();}uint32_t nowUs(){return mock::us.fetch_add(1);}
}
Summary snap(){Summary s;Result r;do{r=summary(s);}while(r==Result::BUSY);assert(r==Result::OK);return s;}
Result cmd(Command c,bool attested=false){auto s=snap();return command(c,s.session,s.revision,attested);}
void create(){auto s=snap();assert(start(s.session,s.revision)==Result::OK);}
void send(const std::vector<int16_t>& raw,ProtocolEngineDecisionState d=ProtocolEngineDecisionState::UNKNOWN,bool valid=true,bool complete=true,uint8_t radio=1,float frequency=433.92f){
 uint32_t duration=0;for(auto p:raw)duration+=p<0?uint32_t(-int32_t(p)):uint32_t(p);
 RawCapture capture(raw.data(),raw.size(),duration,-20,frequency,radio,mock::now);
 observe(capture,d,valid,complete,valid?"accepted":"implausible_timing_classes",complete?"timeout_gap":"buffer_full");
}
void finishAnalysis(){
 for(unsigned n=0;snap().state==State::ANALYZING&&n<500000;++n)loop(false);
 auto s=snap();assert(s.state==State::COMPLETE);assert(s.maxStepOperations<=SliceOperations);
 assert(!s.txAuthorized&&!s.rxVerified&&!s.slotWriteAuthorized);
}
void matcherParity(){
 std::mt19937 gen(12345);
 for(unsigned test=0;test<240;++test){
  std::vector<int16_t> raw[2];Prepared p[2];PrepareJob jobs[2];int16_t original[2][512];SigvernRawMatch::PreparedPattern info[2];
  for(unsigned side=0;side<2;++side){
   unsigned count=test<16?test:test%4==0?1024:12+gen()%501;
   for(unsigned i=0;i<count;++i){int v=(test%3?200+(i%16)*31:200+gen()%3000);if(i%2)v=-v;if(test%11==0&&i%7==0)v=0;raw[side].push_back(int16_t(v));}
   jobs[side].begin(raw[side].data(),raw[side].size(),p[side]);
   unsigned steps=0;while(!jobs[side].step())assert(++steps<500000);
   info[side]=SigvernRawMatch::prepare(raw[side].data(),raw[side].size(),original[side],512);
   assert(p[side].count==info[side].pulseCount&&p[side].reduced==info[side].repeatReduced);
   assert(std::memcmp(p[side].pulse,original[side],p[side].count*2)==0);
  }
  CompareJob compare;compare.begin(p[0],p[1]);while(!compare.step()){}
  auto expected=SigvernRawMatch::comparePrepared(original[0],info[0].pulseCount,original[1],info[1].pulseCount);
  auto got=compare.result;
  assert(got.matched==expected.matched&&got.similarity==expected.similarity&&got.timingSimilarity==expected.timingSimilarity&&got.countSimilarity==expected.countSimilarity&&got.signAgreement==expected.signAgreement&&got.comparedPulses==expected.comparedPulses);
 }
}
int main(int argc,char** argv){
 assert(begin());
 if(argc>1){
  std::ifstream f(argv[1]);assert(f);create();std::vector<std::vector<int16_t>> originals[2];std::vector<Metadata> expected[2];
  for(unsigned press=0;press<2;++press){
   mock::now=100+press*100;assert(cmd(Command::ARM,true)==Result::OK);unsigned packets;f>>packets;
   for(unsigned j=0;j<packets;++j){
    unsigned n,owner,radio,flags;Metadata m;int valid,complete;
    f>>n>>owner>>radio>>m.frequencyMHz>>m.durationUs>>valid>>complete>>flags;
    std::string reject,finalize;f>>std::quoted(reject)>>std::quoted(finalize);m.count=n;m.radio=radio;m.decision=static_cast<ProtocolEngineDecisionState>(owner);m.valid=valid;m.complete=complete;m.qualityFlags=flags;
    std::vector<int16_t> raw;for(unsigned i=0;i<n;++i){int p;f>>p;raw.push_back(int16_t(p));}
    ++mock::now;RawCapture capture(raw.data(),n,m.durationUs,-20,m.frequencyMHz,m.radio,mock::now);
    observe(capture,m.decision,m.valid,m.complete,reject.c_str(),finalize.c_str());originals[press].push_back(raw);expected[press].push_back(m);
   }
   ++mock::now;assert(cmd(Command::FINISH)==Result::OK);assert(cmd(Command::APPROVE)==Result::OK);
  }
  assert(f);auto before=snap();loop(true);assert(snap().work==before.work);finishAnalysis();auto s=snap();
  for(unsigned press=0;press<2;++press)for(unsigned j=0;j<originals[press].size();++j){
   std::vector<int16_t> got;for(unsigned offset=0;offset<originals[press][j].size();){
    int16_t buf[64];unsigned copied;Metadata m;assert(readPacket(s.session,s.revision,press,j,m,offset,buf,64,copied)==Result::OK);assert(copied>0);got.insert(got.end(),buf,buf+copied);offset+=copied;
    assert(m.valid==expected[press][j].valid&&m.complete==expected[press][j].complete&&m.qualityFlags==expected[press][j].qualityFlags);
   }assert(got==originals[press][j]);
  }
  std::cout<<"{\"state\":"<<unsigned(s.state)<<",\"verdict\":"<<unsigned(s.verdict)<<",\"deep_allowed\":"<<(s.deepDiagnosticAllowed?"true":"false")<<",\"deep_recommended\":"<<(s.deepRecommended?"true":"false")<<",\"work\":"<<s.work<<",\"max_ops\":"<<s.maxStepOperations<<",\"workspace\":"<<workspaceBytes()<<",\"pairs\":[";
  for(unsigned i=0;i<s.pairs;++i){Pair p;assert(readPair(s.session,s.revision,i,p)==Result::OK);if(i)std::cout<<',';std::cout<<"{\"matched\":"<<(p.matcher.matched?"true":"false")<<",\"similarity\":"<<unsigned(p.matcher.similarity)<<",\"timing\":"<<unsigned(p.matcher.timingSimilarity)<<",\"count\":"<<unsigned(p.matcher.countSimilarity)<<",\"sign\":"<<unsigned(p.matcher.signAgreement)<<",\"compared\":"<<p.matcher.comparedPulses<<",\"prepared\":["<<p.prepared[0]<<','<<p.prepared[1]<<"],\"changed\":"<<p.changed<<'}';}
  std::cout<<"]}\n";assert(cmd(Command::DISCARD)==Result::OK);assert(mock::bytes==0);return 0;
 }
 matcherParity();auto initial=snap();mock::failAllocation=true;assert(start(initial.session,initial.revision)==Result::NO_MEMORY);mock::failAllocation=false;assert(mock::bytes==0);create();
 assert(command(Command::ARM,0,0,true)==Result::BAD_TOKEN);assert(cmd(Command::ARM)==Result::BAD_STATE);
 std::vector<int16_t> raw;for(unsigned i=0;i<64;++i)raw.push_back(i%2?-900:300);
 assert(cmd(Command::ARM,true)==Result::OK);send(raw);send(raw);assert(snap().press[0].packets==2);
 assert(cmd(Command::ARM,true)==Result::BAD_STATE);assert(cmd(Command::FINISH)==Result::OK);assert(cmd(Command::APPROVE)==Result::OK);
 ++mock::now;assert(cmd(Command::ARM,true)==Result::OK);send(raw);assert(cmd(Command::FINISH)==Result::OK);assert(cmd(Command::APPROVE)==Result::OK);finishAnalysis();assert(snap().verdict==Verdict::RAW_CANDIDATE);assert(cmd(Command::DISCARD)==Result::OK);
 for(unsigned mode=0;mode<9;++mode){
  create();for(unsigned press=0;press<2;++press){++mock::now;assert(cmd(Command::ARM,true)==Result::OK);
   send(raw);if(press==0){
    if(mode==0)send(raw,ProtocolEngineDecisionState::KNOWN);
    if(mode==1)send(raw,ProtocolEngineDecisionState::AMBIGUOUS);
    if(mode==2)send(raw,ProtocolEngineDecisionState::UNKNOWN,false);
    if(mode==3)send(raw,ProtocolEngineDecisionState::UNKNOWN,true,true,2);
    if(mode==4){mock::denyLock=true;send(raw);mock::denyLock=false;}
    if(mode==5)for(unsigned i=0;i<MaxPackets;++i)send(raw);
    if(mode==6)send(std::vector<int16_t>(2049,300));
    if(mode==7)send(raw,ProtocolEngineDecisionState::UNKNOWN,true,false);
    if(mode==8)send(raw,ProtocolEngineDecisionState::UNKNOWN,true,true,1,433.91f);
   }
   ++mock::now;assert(cmd(Command::FINISH)==Result::OK);assert(cmd(Command::APPROVE)==Result::OK);
  }finishAnalysis();auto s=snap();assert(s.verdict!=Verdict::RAW_CANDIDATE);
  if(mode==2||(mode>=4&&mode<=7))assert(s.verdict==Verdict::CAPTURE_RETRY&&s.deepDiagnosticAllowed);
  assert(cmd(Command::DISCARD)==Result::OK);
 }
 create();assert(cmd(Command::ARM,true)==Result::OK);send(raw);mock::now+=10000;loop(true);assert(snap().state==State::REVIEW1&&snap().press[0].timedOut);assert(cmd(Command::CANCEL)==Result::OK);assert(snap().press[0].packets==1);assert(cmd(Command::DISCARD)==Result::OK);
 // A first-window finalized timestamp cannot become a second press.
 create();++mock::now;assert(cmd(Command::ARM,true)==Result::OK);const uint32_t oldAt=mock::now;send(raw);++mock::now;assert(cmd(Command::FINISH)==Result::OK);assert(cmd(Command::APPROVE)==Result::OK);++mock::now;assert(cmd(Command::ARM,true)==Result::OK);
 RawCapture stale(raw.data(),raw.size(),38400,-20,433.92f,1,oldAt);observe(stale,ProtocolEngineDecisionState::UNKNOWN,true,true,"accepted","timeout_gap");assert(snap().press[1].packets==0&&snap().press[1].lost==1);assert(cmd(Command::CANCEL)==Result::OK);assert(cmd(Command::DISCARD)==Result::OK);
 // Analysis deadline also expires under persistent RF load, retaining RAW.
 create();for(unsigned press=0;press<2;++press){++mock::now;assert(cmd(Command::ARM,true)==Result::OK);send(raw);++mock::now;assert(cmd(Command::FINISH)==Result::OK);assert(cmd(Command::APPROVE)==Result::OK);}
 mock::now+=SessionLimitMs;loop(true);assert(snap().state==State::FAILED&&snap().failure==Failure::TIME_LIMIT&&snap().deepDiagnosticAllowed);assert(cmd(Command::DISCARD)==Result::OK);
 // Millis wrap is handled through unsigned elapsed time and signed boundaries.
 mock::now=UINT32_MAX-20;create();assert(cmd(Command::ARM,true)==Result::OK);send(raw);mock::now+=10001;loop(true);assert(snap().state==State::REVIEW1);assert(cmd(Command::CANCEL)==Result::OK);assert(cmd(Command::DISCARD)==Result::OK);
 // Bounded metadata truncation is visible and excludes RAW qualification.
 create();for(unsigned press=0;press<2;++press){++mock::now;assert(cmd(Command::ARM,true)==Result::OK);
 RawCapture c(raw.data(),raw.size(),38400,-20,433.92f,1,mock::now);std::string longReason(100,'x');observe(c,ProtocolEngineDecisionState::UNKNOWN,true,true,longReason.c_str(),"timeout_gap");
 ++mock::now;assert(cmd(Command::FINISH)==Result::OK);assert(cmd(Command::APPROVE)==Result::OK);}
 finishAnalysis();assert(snap().verdict==Verdict::CAPTURE_RETRY);assert(cmd(Command::DISCARD)==Result::OK);
 // Real threads exercise the same try-lock platform seam, no synthetic mutex.
 create();++mock::now;assert(cmd(Command::ARM,true)==Result::OK);
 std::thread producer([&](){Summary bad;assert(summary(bad)==Result::WRONG_OWNER);for(unsigned i=0;i<1000;++i)send(raw);});
 for(unsigned i=0;i<1000;++i){auto s=snap();assert(s.press[0].packets<=MaxPackets);}
 producer.join();assert(cmd(Command::CANCEL)==Result::OK);assert(cmd(Command::DISCARD)==Result::OK);
 assert(mock::bytes==0);std::puts("PASS target shadow state, owner, bounds, allocation, concurrency, diagnostic-only Deep, RF priority, 240 exact matcher parity fixtures");return 0;
}
