#include <WebServer.h>
#include <esp_heap_caps.h>
#include <cstring>
#include "deep_discovery_web.h"
#include "deep_discovery.h"
namespace {
constexpr size_t MaxJsonBytes=65536;
struct Output {
  char* data=nullptr;size_t size=0,capacity=MaxJsonBytes;
};
bool append(const char* text,size_t length,void* context) {
  auto& out=*static_cast<Output*>(context);
  if(length>out.capacity-out.size) return false;
  if(out.data) std::memcpy(out.data+out.size,text,length);
  out.size+=length;return true;
}
void report(WebServer& server) {
  // Snapshot pointers are used only synchronously by the sole SystemTask owner.
  auto summary=deepDiscoverySummary();const auto* r=deepDiscoveryReport();
  if (!r) summary=deepDiscoverySummary();
  Output measured;
  if(!deepDiscoveryJson(summary,r,append,&measured)) {server.send(500,"application/json","{\"error\":\"report_too_large\"}");return;}
  char small[512];
  const bool dynamic=measured.size>sizeof small;
  char* buffer=dynamic ? static_cast<char*>(heap_caps_malloc(measured.size,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT)) : small;
  if(!buffer) {server.send(503,"application/json","{\"error\":\"report_memory_unavailable\"}");return;}
  Output output;output.data=buffer;output.capacity=measured.size;
  const bool ok=deepDiscoveryJson(summary,r,append,&output);
  if(!ok || (r && summary.sessionId!=deepAnalyzerGeneration())) {
    if(dynamic) heap_caps_free(buffer);
    server.send(409,"application/json","{\"error\":\"session_changed\"}");return;
  }
  server.sendHeader("Cache-Control","no-store");
  server.setContentLength(output.size);server.send(200,"application/json","");
  server.client().write(reinterpret_cast<const uint8_t*>(buffer),output.size);
  if(dynamic) heap_caps_free(buffer);
}
void analyze(WebServer& server) {
  // No input parser, URLs, paths, execution parameters or collection controls.
  // Same local WebServer/security model as the existing POST API.
  switch(deepDiscoveryRequest()) {
    case DeepDiscoveryRequest::ACCEPTED:server.send(202,"application/json","{\"state\":\"queued\"}");break;
    case DeepDiscoveryRequest::ALREADY_READY:server.send(200,"application/json","{\"state\":\"ready\"}");break;
    case DeepDiscoveryRequest::BUSY:server.send(409,"application/json","{\"error\":\"analysis_busy\"}");break;
    case DeepDiscoveryRequest::NOT_CLOSED:server.send(409,"application/json","{\"error\":\"collection_not_closed\"}");break;
    case DeepDiscoveryRequest::EMPTY:server.send(422,"application/json","{\"error\":\"no_samples\"}");break;
    case DeepDiscoveryRequest::UNAVAILABLE:server.send(503,"application/json","{\"error\":\"collector_unavailable\"}");break;
  }
}
}
void deepDiscoveryWebBegin(WebServer& server) {
  server.on("/api/deep-analyzer/analyze",HTTP_POST,[&server](){analyze(server);});
  server.on("/api/deep-analyzer/report",HTTP_GET,[&server](){report(server);});
}
