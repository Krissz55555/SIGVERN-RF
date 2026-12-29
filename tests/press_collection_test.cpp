// Exercise production control/collector/HTTP, including existing regressions.
#define main press_regression_main
#include "press_capture_test.cpp"
#undef main
#include <string>
int main() {
 assert(press_regression_main()==0);
 const auto raw=pattern(67);
 pc::Press p;
 // Partial/rejected data is retained but never RF-qualified by approval.
 start();submit(raw,false,false);finish();
 assert(pc::readPress(0,p)&&!pc::qualified(p));
 WebServer server;pressCaptureWebBegin(server);
 auto packetRequest=[&](unsigned press,unsigned packet) {
   const auto s=pc::summary();
   server.arguments["session_id"]=std::to_string(s.session);
   server.arguments["revision"]=std::to_string(s.revision);
   server.arguments["boot_id"]=std::to_string(deep_analyzer_platform::bootId());
   server.arguments["press"]=std::to_string(press);server.arguments["packet"]=std::to_string(packet);
   server.invoke("/api/deep-analyzer/press/packet",HTTP_GET);
 };
 packetRequest(0,0);assert(server.status==200&&server.length==server.body.size());
 assert(server.body.find("\"raw\":[")!=std::string::npos);
 assert(server.body.find("SIGVERN-DIAGNOSTIC-RAW-PACKET-1")!=std::string::npos);
 server.arguments["boot_id"]="0";server.invoke("/api/deep-analyzer/press/packet",HTTP_GET);assert(server.status==409);
 packetRequest(0,0);server.arguments["revision"]="4294967295";
 server.invoke("/api/deep-analyzer/press/packet",HTTP_GET);assert(server.status==409);
 packetRequest(0,1);assert(server.status==409);
 packetRequest(10,0);assert(server.status==400);
 packetRequest(0,0);failAllocation=true;server.invoke("/api/deep-analyzer/press/packet",HTTP_GET);assert(server.status==503);
 // Retrying preserves original pulses and metadata, including partial buffers.
 assert(cmd(pc::Command::RETRY)==pc::Result::OK);assert(pc::summary().archived==1);
 assert(pc::readStoredPress(5,p)&&p.step==0&&!p.approved&&p.retainedIncomplete==1);
 pc::Packet metadata;int16_t pulses[2048];
 assert(pc::readStoredPacket(pc::summary().session,5,0,metadata,pulses,2048));
 assert(std::memcmp(pulses,raw.data(),raw.size()*2)==0&&!metadata.raw.complete);
 packetRequest(5,0);assert(server.status==200);
 assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(raw);finish();
 assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
 assert(pc::readPress(0,p)&&pc::qualified(p));assert(!pc::qualifiedSession());
 for(unsigned i=1;i<5;++i){assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(raw);finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);}
 assert(pc::qualifiedSession());
 server.arguments["lang"]="en";server.invoke("/api/deep-analyzer/press/status",HTTP_GET);
 assert(server.status==200&&server.body.find("\"archived_attempts\":1")!=std::string::npos);
 assert(server.body.find("\"qualified_evidence\":true")!=std::string::npos);
 assert(server.body.find("\"archived\":true")!=std::string::npos);
 assert(server.body.find("\"boot_id\":")!=std::string::npos);
 assert(pc::readStoredPacket(pc::summary().session,5,0,metadata,pulses,2048));cleanup();
 // AMBIGUOUS remains diagnostic despite explicit user approval.
 start();submit(raw,true,true,ProtocolEngineDecisionState::AMBIGUOUS);finish();
 assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);assert(pc::readPress(0,p)&&!pc::qualified(p));cleanup();
 // Failed empty attempts are archived too; capacity never overwrites history.
 start();finish();
 for(unsigned i=0;i<pc::MaxArchivedAttempts;++i) {
   assert(cmd(pc::Command::RETRY)==pc::Result::OK);
   assert(cmd(pc::Command::ARM)==pc::Result::OK);finish();
 }
 const auto token=pc::summary();
 assert(cmd(pc::Command::RETRY)==pc::Result::REJECTED);
 assert(pc::summary().revision==token.revision&&pc::summary().archived==5);
 for(unsigned i=5;i<10;++i)assert(pc::readStoredPress(i,p)&&!p.packets&&p.issues&pc::EMPTY);
 cleanup();
 // Maximum pools remain disjoint through all five retries and five approvals.
 const auto maximum=pattern(2048);
 start();
 for(unsigned retry=0;retry<5;++retry){
   for(unsigned j=0;j<4;++j)submit(maximum,true,true,ProtocolEngineDecisionState::UNKNOWN,1,433.92F,1500);
   finish();assert(cmd(pc::Command::RETRY)==pc::Result::OK);
   assert(cmd(pc::Command::ARM)==pc::Result::OK);
 }
 for(unsigned step=0;step<5;++step){
   if(step)assert(cmd(pc::Command::ARM)==pc::Result::OK);
   for(unsigned j=0;j<4;++j)submit(maximum,true,true,ProtocolEngineDecisionState::UNKNOWN,1,433.92F,1500);
   finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);
 }
 for(unsigned index=0;index<10;++index){
   assert(pc::readStoredPress(index,p)&&p.pulses==8192&&p.packets==4);
   assert(pc::readStoredPacket(pc::summary().session,index,3,metadata,pulses,2048));
   assert(std::memcmp(pulses,maximum.data(),maximum.size()*2)==0);
 }
 server.arguments["lang"]="en";server.invoke("/api/deep-analyzer/press/status",HTTP_GET);
 assert(server.status==200&&server.length==server.body.size()&&server.body.size()<131072);
 cleanup();
 printf("PASS integrated collection: diagnostic/qualified separation, exact archived RAW, retry cap, empty failures, packet HTTP tokens, boot identity and allocation failure\n");
 return 0;
}
