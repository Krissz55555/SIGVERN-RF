#include "learned_shadow_runtime.h"
#include "quick_shadow_control.h"
#include "quick_shadow_platform.h"
#include "fixtures.h"
#include "export_http_secret.h"
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <vector>
namespace mock {bool owner=true,locked=false,deny=false,allocationFail=false,emptyModel=false;uint32_t ms=100,us=0,tick=1;}
namespace quick_shadow_platform {
bool begin(){return true;}bool owner(){return mock::owner;}bool lock(){if(mock::locked||mock::deny)return false;mock::locked=true;return true;}
void unlock(){mock::locked=false;}void* allocate(size_t n){return mock::allocationFail?nullptr:std::malloc(n);}void release(void* p){std::free(p);}
uint32_t nowMs(){return mock::ms;}uint32_t nowUs(){mock::us+=mock::tick;return mock::us;}
}
learned_shadow::Library learnedShadowLibrary(){return mock::emptyModel?learned_shadow::Library{nullptr,nullptr,nullptr,nullptr,0,0,0,0}:*fixtures[0];}
quick_shadow::Summary snapshot(){quick_shadow::Summary s;assert(quick_shadow::summary(s)==quick_shadow::Result::OK);return s;}
learned_shadow_runtime::Summary learned(){learned_shadow_runtime::Summary s;assert(learned_shadow_runtime::summary(s)==quick_shadow::Result::OK);return s;}
void command(quick_shadow::Command c,bool separate=false){const auto s=snapshot();assert(quick_shadow::command(c,s.session,s.revision,separate)==quick_shadow::Result::OK);}
std::vector<int16_t> wave(unsigned kind){
  std::vector<int16_t> r{-4000};for(unsigned i=0;i<19;++i){const unsigned x=i<8?(7>>(i%3))&1:((i*7+i/3)%5<2?1:0)^kind;r.push_back(x?600:200);r.push_back(x?-200:-600);}r.push_back(200);return r;
}
void collect(){
  auto s=snapshot();assert(quick_shadow::start(s.session,s.revision)==quick_shadow::Result::OK);
  for(unsigned p=0;p<2;++p){++mock::ms;command(quick_shadow::Command::ARM,true);auto r=wave(p);uint32_t duration=0;for(auto x:r)duration+=x<0?-int32_t(x):x;
    RawCapture capture(r.data(),r.size(),duration,-30,433.92,1,mock::ms);
    quick_shadow::observe(capture,ProtocolEngineDecisionState::UNKNOWN,true,true,"accepted","timeout_gap");
    ++mock::ms;command(quick_shadow::Command::FINISH);command(quick_shadow::Command::APPROVE);
  }
  for(unsigned n=0;snapshot().state==quick_shadow::State::ANALYZING&&n<100000;++n)quick_shadow::loop(false);
  assert(snapshot().state==quick_shadow::State::COMPLETE);
}
int main(int argc,char**){
  mock::emptyModel=argc>1;
  assert(quick_shadow::begin());assert(learned_shadow_runtime::begin());assert(learned().state==learned_shadow_runtime::State::IDLE);
  learned_shadow_runtime::loop(false);assert(learned().state==learned_shadow_runtime::State::IDLE);
  collect();const auto source=snapshot();
  if(mock::emptyModel){
    assert(learned_shadow_runtime::start(source.session,source.revision)==quick_shadow::Result::OK);
    const auto empty=learned();assert(empty.state==learned_shadow_runtime::State::COMPLETE&&empty.copiedPulses==0&&empty.allocatedBytes==0);
    assert(empty.press[0].decision==learned_shadow::Decision::INSUFFICIENT_EVIDENCE&&empty.press[1].decision==learned_shadow::Decision::INSUFFICIENT_EVIDENCE);
    assert(snapshot().revision==source.revision);
    std::puts("PASS enabled empty provider: insufficient, no allocation, no RAW read, source unchanged");return 0;
  }
  assert(learned_shadow_runtime::start(source.session,source.revision+1)==quick_shadow::Result::BAD_TOKEN);
  mock::allocationFail=true;assert(learned_shadow_runtime::start(source.session,source.revision)==quick_shadow::Result::NO_MEMORY);mock::allocationFail=false;
  using namespace quick_shadow_control;static char response[ResponseCapacity];Request request;
  request.operation=Operation::LEARNED_START;request.boot=42;request.session=source.session;request.revision=source.revision;
  assert(execute(request,42,SIGVERN_EXPORT_HTTP_TOKEN,response,sizeof response)==403);
  request.accessToken=SIGVERN_EXPORT_HTTP_TOKEN;
  assert(execute(request,43,SIGVERN_EXPORT_HTTP_TOKEN,response,sizeof response)==409);
  assert(execute(request,42,SIGVERN_EXPORT_HTTP_TOKEN,response,sizeof response)==200);
  assert(learned_shadow_runtime::start(source.session,source.revision)==quick_shadow::Result::BAD_STATE);
  for(unsigned n=0;n<10;++n)learned_shadow_runtime::loop(true);
  assert(learned().copiedPulses==0&&learned().rfDeferred==10);
  mock::owner=false;assert(learned_shadow_runtime::cancel()==quick_shadow::Result::WRONG_OWNER);mock::owner=true;
  for(unsigned n=0;learned().state==learned_shadow_runtime::State::RUNNING&&n<100000;++n)learned_shadow_runtime::loop(false);
  auto result=learned();assert(result.state==learned_shadow_runtime::State::COMPLETE);
  assert(result.press[0].decision==learned_shadow::Decision::MATCH&&result.press[0].matched==0);
  assert(result.press[1].decision==learned_shadow::Decision::MATCH&&result.press[1].matched==1);
  assert(snapshot().session==source.session&&snapshot().revision==source.revision&&snapshot().state==source.state);
  request.operation=Operation::LEARNED_STATUS;assert(execute(request,42,SIGVERN_EXPORT_HTTP_TOKEN,response,sizeof response)==200);
  assert(std::strstr(response,"\"tx_authorized\":false")&&std::strstr(response,"\"slot_write_authorized\":false"));
  learned_shadow_runtime::webCallCompleted(1000);
  assert(learned().maxWebHandlerUs==1000&&learned().over750WebCalls==1);
  assert(execute(request,42,SIGVERN_EXPORT_HTTP_TOKEN,response,sizeof response)==200);
  assert(std::strstr(response,"\"timing_gate\":\"FAIL\""));
  command(quick_shadow::Command::DISCARD);assert(learned().state==learned_shadow_runtime::State::STALE);
  assert(learned_shadow_runtime::cancel()==quick_shadow::Result::OK);collect();auto next=snapshot();
  assert(learned_shadow_runtime::start(next.session,next.revision)==quick_shadow::Result::OK);
  mock::tick=800;learned_shadow_runtime::loop(false);mock::tick=1;
  assert(learned().state==learned_shadow_runtime::State::FAILED&&learned().over750Calls>0);
  assert(learned().press[0].decision==learned_shadow::Decision::INSUFFICIENT_EVIDENCE);
  std::puts("PASS owner/auth/tokens, no auto-start, RF deferral, 32-pulse reads, two diagnostic results, source unchanged, stale/cancel, allocation and injected full-call overrun; physical WCET NOT PROVEN");
}
