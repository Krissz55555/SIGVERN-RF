#define main press_regression_main
#include "press_capture_test.cpp"
#undef main
#include "deep_export_runtime.h"
#include "export_http_secret.h"
namespace {
deep_export_runtime::Command submitted;
bool queued=false,ready=false;
deep_export_runtime::Response reply;
}
namespace deep_export_runtime {
Mailbox& diagnostics(){static Mailbox box;return box;}
bool Mailbox::submit(const Command& c,unsigned& ticket){if(queued)return false;submitted=c;ticket=1;queued=true;return true;}
bool Mailbox::take(unsigned ticket,Response& r){assert(ticket==1);if(!ready)return false;r=reply;ready=false;queued=false;return true;}
}
int main(){
 assert(deepAnalyzerBegin());WebServer server;pressExportWebBegin(server);
 auto invoke=[&](const char* op){auto s=pc::summary();server.arguments["session_id"]=std::to_string(s.session);server.arguments["revision"]=std::to_string(s.revision);server.arguments["boot_id"]=std::to_string(deep_analyzer_platform::bootId());server.arguments["operation"]=op;server.invoke("/api/deep-analyzer/press/evidence",HTTP_POST);};
 invoke("STATUS");assert(server.status==403&&!queued);
 server.arguments["token"]=SIGVERN_EXPORT_HTTP_TOKEN;
 invoke("STATUS");assert(server.status==422&&!queued);
 const auto raw=pattern(67);start();
 for(unsigned i=0;i<5;++i){if(i)assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(raw);finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);}
 assert(pc::qualifiedSession());
 invoke("STATUS");assert(server.status==202&&queued&&submitted.operation==deep_export_runtime::Operation::STATUS);
 invoke("TAKE");assert(server.status==202&&queued);
 reply=deep_export_runtime::Response{};reply.id=submitted.id;reply.error=deep_evidence_export::Error::OK;ready=true;
 invoke("TAKE");assert(server.status==200&&!queued&&server.body.find("\"error\":0")!=std::string::npos);
 server.arguments["boot_id"]="0";server.invoke("/api/deep-analyzer/press/evidence",HTTP_POST);assert(server.status==409);
 server.arguments["generation"]="0";invoke("START");assert(server.status==409&&!queued);
 for(unsigned i=0;i<100&&deep_evidence::status().state!=deep_evidence::State::READY;++i)deep_evidence::loop();
 assert(deep_evidence::status().state==deep_evidence::State::READY);
 server.arguments["generation"]="2";invoke("START");assert(server.status==202&&submitted.operation==deep_export_runtime::Operation::START);
 reply.bytes=0;ready=true;invoke("TAKE");assert(server.status==200);
 server.arguments["offset"]="0";server.arguments["bytes"]="129";invoke("READ");assert(server.status==400&&!queued);
 server.arguments["bytes"]="128";invoke("READ");assert(server.status==202&&submitted.bytes==128);
 reply.bytes=128;for(unsigned i=0;i<128;++i)reply.data[i]=uint8_t(i);ready=true;
 invoke("TAKE");assert(server.status==200&&server.body.find("\"bytes\":128")!=std::string::npos);
 assert(server.body.find("0001020304")!=std::string::npos);
 invoke("CANCEL");assert(server.status==400&&!queued);cleanup();
 // The server, not just the browser, rejects a user-approved ambiguous collection.
 start();for(unsigned i=0;i<5;++i){if(i)assert(cmd(pc::Command::ARM)==pc::Result::OK);submit(raw,true,true,ProtocolEngineDecisionState::AMBIGUOUS);finish();assert(cmd(pc::Command::ACCEPT)==pc::Result::OK);}
 invoke("START");assert(server.status==422&&!queued);cleanup();
 puts("PASS protected WebUI export bridge: auth, qualification, boot/session tokens, mailbox pending/take, generation and range admission, no cancel/TX route");
}
