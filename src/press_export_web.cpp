#include <WebServer.h>
#include "press_capture_web.h"
#include "press_capture.h"
#include "deep_export_runtime.h"
#include "deep_analyzer_platform.h"
#include <cstdio>
#include <cstring>

// Reuses the existing cooperative export manager/mailbox on SystemTask.
// No new listener, synchronous encoder, buffer provider or RF operation.
#if SIGVERN_EXPORT_HTTP_ENABLE
#include "export_http_secret.h"
namespace {
unsigned ticket=0;
bool pending=false;
uint32_t nextRequest=0, requestSession=0, requestRevision=0;
bool decimal(const char* text,uint64_t& out) {
  if(!text||!*text)return false;
  out=0;unsigned count=0;
  for(;*text;++text) {
    if(++count>20||*text<'0'||*text>'9')return false;
    unsigned d=*text-'0';if(out>(UINT64_MAX-d)/10)return false;out=out*10+d;
  }return true;
}
bool authorized(WebServer& s) {
  const auto token=s.arg("token");
  if(token.length()!=64)return false;
  unsigned diff=0;for(unsigned i=0;i<64;++i)diff|=unsigned(token[i]^SIGVERN_EXPORT_HTTP_TOKEN[i]);
  return !diff;
}
void bridge(WebServer& s) {
  s.sendHeader("Cache-Control","no-store");
  if(!authorized(s)){s.send(403,"application/json","{\"error\":\"authorization_required\"}");return;}
  const auto action=s.arg("operation");
  const auto current=press_capture::summary();
  char boot[24];snprintf(boot,sizeof boot,"%llu",(unsigned long long)deep_analyzer_platform::bootId());
  if(s.arg("boot_id")!=boot){s.send(409,"application/json","{\"error\":\"boot_changed\"}");return;}
  uint64_t session=0,revision=0;
  if(!decimal(s.arg("session_id").c_str(),session)||!decimal(s.arg("revision").c_str(),revision)||
     session!=current.session||revision!=current.revision) {
    s.send(409,"application/json","{\"error\":\"session_changed\"}");return;
  }
  if(action=="TAKE") {
    if(!pending){s.send(409,"application/json","{\"error\":\"no_request\"}");return;}
    deep_export_runtime::Response r;
    if(!deep_export_runtime::diagnostics().take(ticket,r)) {
      s.send(202,"application/json","{\"pending\":true}");return;
    }
    pending=false;
    if(requestSession!=current.session||requestRevision!=current.revision||!press_capture::qualifiedSession()) {
      s.send(409,"application/json","{\"error\":\"session_changed\"}");return;
    }
    char hex[257];for(unsigned i=0;i<r.bytes;++i)snprintf(hex+2*i,3,"%02x",r.data[i]);hex[2*r.bytes]=0;
    char output[1024];
    snprintf(output,sizeof output,"{\"request\":%lu,\"error\":%u,\"state\":%u,\"snapshot_state\":%u,\"generation\":\"%llu\",\"boot\":\"%llu\",\"session\":%lu,\"evidence_revision\":\"%llu\",\"file_bytes\":%lu,\"bytes\":%u,\"hex\":\"%s\"}",
      (unsigned long)r.id,unsigned(r.error),unsigned(r.status.state),unsigned(r.snapshot.state),
      (unsigned long long)r.status.storageGeneration,(unsigned long long)r.snapshot.key.bootId,
      (unsigned long)r.snapshot.key.session,(unsigned long long)r.snapshot.key.revision,
      (unsigned long)r.status.fileBytes,r.bytes,hex);
    s.send(200,"application/json",output);return;
  }
  // Drain an abandoned reply before admitting another browser request. No START retry.
  if(pending) {
    deep_export_runtime::Response abandoned;
    if(!deep_export_runtime::diagnostics().take(ticket,abandoned)) {
      s.send(409,"application/json","{\"error\":\"request_pending\"}");return;
    }
    pending=false;
  }
  if(!press_capture::qualifiedSession()) {
    s.send(422,"application/json","{\"error\":\"diagnostic_only_use_raw_export\"}");return;
  }
  deep_export_runtime::Command c;
  if(nextRequest==UINT32_MAX){s.send(503,"application/json","{\"error\":\"request_limit\"}");return;}
  c.id=++nextRequest;
  if(action=="STATUS")c.operation=deep_export_runtime::Operation::STATUS;
  else if(action=="START"||action=="READ") {
    const auto snapshot=deep_evidence::status();
    uint64_t generation=0;
    if(!decimal(s.arg("generation").c_str(),generation)||!generation||snapshot.state!=deep_evidence::State::READY) {
      s.send(409,"application/json","{\"error\":\"snapshot_or_generation_unavailable\"}");return;
    }
    c.key=snapshot.key;c.generation=generation;
    c.operation=action=="START"?deep_export_runtime::Operation::START:deep_export_runtime::Operation::READ;
    if(action=="READ") {
      uint64_t offset=0,bytes=0;
      if(!decimal(s.arg("offset").c_str(),offset)||!decimal(s.arg("bytes").c_str(),bytes)||
         !bytes||bytes>128||offset>=deep_evidence_codec::MaxFileBytes||bytes>deep_evidence_codec::MaxFileBytes-offset) {
        s.send(400,"application/json","{\"error\":\"invalid_range\"}");return;
      }
      c.offset=size_t(offset);c.bytes=uint16_t(bytes);
    }
  } else {s.send(400,"application/json","{\"error\":\"invalid_operation\"}");return;}
  if(!deep_export_runtime::diagnostics().submit(c,ticket)) {
    s.send(503,"application/json","{\"error\":\"mailbox_busy\"}");return;
  }
  requestSession=current.session;requestRevision=current.revision;pending=true;
  s.send(202,"application/json","{\"queued\":true}");
}
}
#endif
void pressExportWebBegin(WebServer& server) {
  server.on("/api/deep-analyzer/press/evidence",HTTP_POST,[&server](){
#if SIGVERN_EXPORT_HTTP_ENABLE
    bridge(server);
#else
    server.send(503,"application/json","{\"error\":\"protected_export_not_enabled_in_build\"}");
#endif
  });
}
