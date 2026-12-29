#define main original_press_main
#include "press_capture_test.cpp"
#undef main
#include "press_analysis.h"
namespace pa=press_analysis;
bool collectJson(const char* text,size_t n,void* c){static_cast<std::string*>(c)->append(text,n);return true;}
std::string report(){std::string out;assert(pa::json(collectJson,&out,true));return out;}
void five(){
  const auto raw=pattern(128);
  assert(cmd(pc::Command::START)==pc::Result::OK);
  for(unsigned i=0;i<5;++i){assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(raw,i>=2,i>=2);finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);}
}
void done(){for(unsigned i=0;i<100000&&(std::strcmp(pa::state(),"loading")==0||std::strcmp(pa::state(),"running")==0);++i)pa::loop(false);assert(std::strcmp(pa::state(),"complete")==0);}
int main(){
  assert(original_press_main()==0);
  five();const auto s=pc::summary();
  assert(!pa::start(s.session+1,s.revision));assert(!pa::start(s.session,s.revision+1));
  failAllocation=true;assert(!pa::start(s.session,s.revision));
  assert(pa::start(s.session,s.revision));assert(!pa::start(s.session,s.revision));
  const auto before=report();pa::loop(true);assert(before==report());
  done();const auto result=report();assert(result.find("\"supported_five_press\":false")!=std::string::npos);
  assert(result.find("\"input_packets\":5")!=std::string::npos);
  assert(pc::summary().session==s.session&&pc::summary().revision==s.revision);
  verify(0,0,pattern(128));
  WebServer server;pa::webBegin(server);
  server.arguments["boot_id"]=std::to_string(deep_analyzer_platform::bootId());server.arguments["session_id"]=std::to_string(s.session);server.arguments["revision"]=std::to_string(s.revision);server.arguments["details"]="1";
  server.invoke("/api/deep-analyzer/press/analysis/current",HTTP_GET);assert(server.status==200&&server.body==result);
  server.arguments["analysis_id"]="999";server.invoke("/api/deep-analyzer/press/analysis",HTTP_GET);assert(server.status==409);
  server.arguments["boot_id"]="0";server.invoke("/api/deep-analyzer/press/analysis/start",HTTP_POST);assert(server.status==409);
  server.arguments["boot_id"]=std::to_string(deep_analyzer_platform::bootId());
  server.invoke("/api/deep-analyzer/press/analysis/start",HTTP_POST);assert(server.status==409);
  failAllocation=true;server.invoke("/api/deep-analyzer/press/analysis/current",HTTP_GET);assert(server.status==503);
  pa::cancel();assert(std::strcmp(pa::state(),"cancelled")==0);
  assert(pa::start(s.session,s.revision));now+=120001;pa::loop(true);
  assert(std::strcmp(pa::state(),"incomplete")==0&&report().find("TIME_LIMIT")!=std::string::npos);
  pa::cancel();assert(pa::start(s.session,s.revision));
  assert(cmd(pc::Command::CANCEL)==pc::Result::OK);pa::loop(false);assert(std::strcmp(pa::state(),"stale")==0);
  server.invoke("/api/deep-analyzer/press/analysis/current",HTTP_GET);assert(server.status==409);
  deepAnalyzerClear();deep_evidence::status();assert(bytes==0);
  std::puts("PASS analysis integration: explicit start, all packets, immutable source, tokens, RF priority, allocation failure, timeout, cancellation, stale cleanup");
}
