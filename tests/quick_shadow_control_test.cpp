#define main shadow_engine_regression_main
#include "quick_shadow_test.cpp"
#undef main
#include "quick_shadow_control.h"
#include "quick_shadow_web.h"
#include "deep_analyzer_platform.h"
#include "export_http_secret.h"
#include <WebServer.h>
namespace deep_analyzer_platform { uint64_t bootId(){return 123456789012345ULL;} }
using namespace quick_shadow_control;
namespace {
char output[ResponseCapacity];
std::ofstream responses;
Request request(Operation op) {
  auto s = snap(); Request r;
  r.operation=op;r.boot=deep_analyzer_platform::bootId();r.session=s.session;r.revision=s.revision;
  r.accessToken=SIGVERN_EXPORT_HTTP_TOKEN;return r;
}
int invoke(const Request& r) {
  int http=execute(r,deep_analyzer_platform::bootId(),SIGVERN_EXPORT_HTTP_TOKEN,output,sizeof(output));
  if(http==200)responses<<output<<'\n';
  return http;
}
void sameSession(const Summary& a) {
  auto b=snap();
  assert(a.session==b.session&&a.revision==b.revision&&a.state==b.state&&a.verdict==b.verdict&&a.allocatedBytes==b.allocatedBytes);
  for(unsigned i=0;i<2;++i)assert(a.press[i].packets==b.press[i].packets&&a.press[i].lost==b.press[i].lost&&a.press[i].approved==b.press[i].approved);
}
void invalidTokens() {
  for(auto op:{Operation::START,Operation::ARM,Operation::FINISH,Operation::APPROVE,Operation::CANCEL,Operation::DISCARD,Operation::PACKET,Operation::PAIR}) {
    auto a=snap();auto r=request(op);r.accessToken=nullptr;assert(invoke(r)==403);sameSession(a);
    r=request(op);r.accessToken="bad";assert(invoke(r)==403);sameSession(a);
    r=request(op);--r.boot;assert(invoke(r)==409);sameSession(a);
    r=request(op);++r.session;assert(invoke(r)==409);sameSession(a);
    r=request(op);++r.revision;assert(invoke(r)==409);sameSession(a);
  }
}
void ok(Operation op){assert(invoke(request(op))==200);}
void arm(){auto r=request(Operation::ARM);r.separatePressAttested=true;assert(invoke(r)==200);}
}
int main(int argc,char** argv) {
  assert(argc==2);responses.open(argv[1]);assert(responses);
  assert(shadow_engine_regression_main(1,nullptr)==0);
  uint64_t value;
  assert(decimal("18446744073709551615",value)&&value==UINT64_MAX);
  for(auto text:{"","-1","+1","1 ","18446744073709551616","000000000000000000000"})assert(!decimal(text,value));
  invalidTokens();ok(Operation::STATUS);
  std::string oversizedToken(100000,'a');auto oversized=request(Operation::STATUS);
  oversized.accessToken=oversizedToken.c_str();assert(invoke(oversized)==403);
  auto r=request(Operation::START);mock::failAllocation=true;assert(invoke(r)==503);mock::failAllocation=false;assert(mock::bytes==0);
  mock::denyLock=true;assert(invoke(r)==503);mock::denyLock=false;
  ok(Operation::START);invalidTokens();
  assert(invoke(request(Operation::ARM))==409);
  assert(invoke(request(Operation::APPROVE))==409);
  std::vector<int16_t> raw(2048);for(unsigned i=0;i<raw.size();++i)raw[i]=i%2?-900:300;
  for(unsigned press=0;press<2;++press) {
    ++mock::now;arm();invalidTokens();
    send(raw,ProtocolEngineDecisionState::UNKNOWN,false,false);
    send(raw); // Two packets inside one physical window remain one press.
    mock::now+=10001;
    // Stale commands after deadline cannot expire/mutate the session.
    invalidTokens();auto before=snap();
    assert(command(Command::CANCEL,before.session,before.revision+1)==Result::BAD_TOKEN);sameSession(before);
    ok(Operation::FINISH);assert(snap().press[press].timedOut);invalidTokens();
    for(unsigned packet=0;packet<2;++packet) {
      for(unsigned offset=0;offset<raw.size();offset+=64) {
        auto q=request(Operation::PACKET);q.press=press;q.packet=packet;q.offset=offset;
        assert(invoke(q)==200);assert(std::strstr(output,"\"copied\":64"));
      }
    }
    auto bad=request(Operation::PACKET);bad.offset=2049;bad.press=press;assert(invoke(bad)==409);
    bad=request(Operation::PACKET);bad.press=2;assert(invoke(bad)==409);
    ok(Operation::APPROVE);
    if(!press){assert(snap().state==State::READY2);assert(!snap().press[1].packets);}
  }
  finishAnalysis();assert(snap().verdict==Verdict::CAPTURE_RETRY&&snap().deepDiagnosticAllowed);
  invalidTokens();ok(Operation::PAIR);ok(Operation::STATUS);
  r=request(Operation::PAIR);r.pair=64;assert(invoke(r)==409);
  // Transport registration/methods/parser/auth exercise the real web adapter.
  WebServer server;quickShadowWebBegin(server);assert(server.routes.size()==9);
  server.invoke("/api/quick-shadow/status",HTTP_GET);assert(server.status==403);
  server.arguments["token"]=SIGVERN_EXPORT_HTTP_TOKEN;
  server.poll=[&](){server.invoke("/api/quick-shadow/status",HTTP_GET);};quickShadowWebPoll(server);assert(server.status==200);responses<<server.body<<'\n';
  server.invoke("/api/quick-shadow/start",HTTP_GET);assert(server.status==404);
  server.invoke("/api/quick-shadow/discard",HTTP_POST);assert(server.status==400);
  auto s=snap();server.arguments["boot_id"]=std::to_string(deep_analyzer_platform::bootId());
  server.arguments["session_id"]=std::to_string(s.session);server.arguments["revision"]=std::to_string(s.revision);
  server.invoke("/api/quick-shadow/discard",HTTP_POST);assert(server.status==200);assert(mock::bytes==0);
  server.invoke("/api/quick-shadow/start",HTTP_POST);assert(server.status==409);
  server.arguments["revision"]="4294967296";server.invoke("/api/quick-shadow/start",HTTP_POST);assert(server.status==400);
  ok(Operation::START);ok(Operation::CANCEL);assert(mock::bytes>0);ok(Operation::DISCARD);
  ok(Operation::START);arm();mock::now+=10001;ok(Operation::CANCEL);
  assert(snap().press[0].timedOut);ok(Operation::DISCARD);
  ok(Operation::START);auto pending=request(Operation::ARM);pending.separatePressAttested=true;
  mock::rejectLockCountdown=3;assert(invoke(pending)==202);assert(snap().state==State::ARM1);
  assert(std::strstr(output,"refresh_status"));ok(Operation::CANCEL);ok(Operation::DISCARD);
  auto foreign=request(Operation::START);
  std::thread wrong([&](){assert(invoke(foreign)==409);});wrong.join();
  assert(snap().maxCore0CallUs>0&&snap().maxObserveCallUs>0&&snap().core0Busy>0);
  assert(mock::bytes==0);responses.close();
  puts("PASS explicit Core0 adapter, all routes, access control, stale tokens, two manual windows, bounded RAW, SHA payloads, preservation, metrics");
}
