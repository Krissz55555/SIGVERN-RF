#include "press_analysis.h"
#include "deep_structure.h"
#include "press_capture.h"
#include "deep_analyzer_platform.h"
#include <new>
#include <cstring>
#include <cstdio>
#include <cstdarg>
#include <algorithm>
#include <WebServer.h>
uint32_t deepDiscoveryMicros();

namespace press_analysis {
namespace {
deep_structure::Engine* engine=nullptr;
uint32_t session=0,revision=0,analysisId=0,started=0,maxSlice=0;
uint8_t loadPress=0;uint16_t loadPacket=0;
const char* lifecycle="not_run";
// Scratch is part of PSRAM allocation, never the SystemTask stack.
struct Workspace { deep_structure::Engine engine; press_capture::Press press; int16_t raw[2048]; };
Workspace* workspace=nullptr;
bool current(){const auto s=press_capture::summary();return s.session==session&&s.revision==revision&&s.state==press_capture::State::COMPLETE;}
void release(){if(workspace){workspace->~Workspace();deep_analyzer_platform::release(workspace);}workspace=nullptr;engine=nullptr;}
void stale(){release();lifecycle="stale";}
const char* boolean(bool b){return b?"true":"false";}
struct Writer {
  Sink sink;void* context;bool ok=true;
  Writer(Sink s,void* c):sink(s),context(c){}
  void put(const char* format,...){char b[768];va_list a;va_start(a,format);int n=vsnprintf(b,sizeof b,format,a);va_end(a);if(n<0||size_t(n)>=sizeof b||!ok){ok=false;return;}ok=sink(b,size_t(n),context);}
  void string(const char* s){put("\"");for(;*s;++s){const unsigned char c=static_cast<unsigned char>(*s);if(c=='"'||c=='\\')put("\\%c",c);else if(c<32)put("\\u%04x",unsigned(c));else put("%c",c);}put("\"");}
};
}
const char* state(){if(engine&&!current())stale();return engine?deep_structure::stateName(engine->state):lifecycle;}
bool start(uint32_t s,uint32_t r){
  const auto now=press_capture::summary();
  if(now.session!=s||now.revision!=r||now.state!=press_capture::State::COMPLETE||now.approved!=5)return false;
  if(engine)return false; // no implicit rerun or overwriting retained result
  void* memory=deep_analyzer_platform::allocate(sizeof(Workspace));
  if(!memory){lifecycle="no_memory";return false;}
  workspace=new(memory) Workspace;engine=&workspace->engine;
  session=s;revision=r;++analysisId;loadPress=0;loadPacket=0;maxSlice=0;
  started=deep_analyzer_platform::nowMs();lifecycle="loading";return true;
}
void cancel(){release();lifecycle="cancelled";}
void loop(bool rfBusy){
  if(!engine)return;
  if(!current()){stale();return;}
  if(engine->state==deep_structure::State::COMPLETE||engine->state==deep_structure::State::INCOMPLETE)return;
  if(uint32_t(deep_analyzer_platform::nowMs()-started)>120000){engine->fail("TIME_LIMIT");return;}
  if(rfBusy)return;
  const uint32_t began=deepDiscoveryMicros();
  if(engine->state==deep_structure::State::LOADING){
    if(loadPress==5){engine->begin();}
    else {
      auto& p=workspace->press;
      if(!press_capture::readPress(loadPress,p)||!p.approved){engine->fail("SOURCE_UNAVAILABLE");return;}
      engine->pressApproved[loadPress]=p.approved;engine->strictPress[loadPress]=press_capture::qualified(p);
      if(loadPacket>=p.packets){++loadPress;loadPacket=0;}
      else {
        press_capture::Packet m;
        if(!press_capture::readStoredPacket(session,loadPress,loadPacket,m,workspace->raw,2048)){engine->fail("SOURCE_UNAVAILABLE");return;}
        deep_structure::Packet packet;packet.press=loadPress;packet.index=uint8_t(loadPacket);packet.count=m.raw.pulseCount;packet.duration=m.raw.durationUs;
        packet.radio=m.raw.radioId;packet.decision=uint8_t(m.raw.decision);packet.baseValid=m.raw.baseValid;packet.complete=m.raw.complete;packet.flags=m.raw.qualityFlags;
        packet.frequency=m.raw.frequencyMHz;packet.rssi=m.raw.rssiDbm;
        std::memcpy(packet.rejection,m.raw.rejectionReason,sizeof packet.rejection);packet.rejection[sizeof packet.rejection-1]=0;
        std::memcpy(packet.finalize,m.raw.finalizeReason,sizeof packet.finalize);packet.finalize[sizeof packet.finalize-1]=0;
        engine->add(packet,workspace->raw);++loadPacket;
      }
    }
  }else {
    // Each chunk is bounded; elapsed check between chunks, max 2048 iterations.
    for(uint8_t n=0;n<64 && engine->state==deep_structure::State::RUNNING;++n){
      engine->step(32);if(uint32_t(deepDiscoveryMicros()-began)>=750)break;
    }
  }
  maxSlice=std::max(maxSlice,uint32_t(deepDiscoveryMicros()-began));
}
bool json(Sink sink,void* context,bool details){
  if(!sink)return false;
  const char* status=state();Writer w(sink,context);
  w.put("{\"schema\":\"SIGVERN-STRUCTURE-3B4-1\",\"algorithm\":\"3B-2.1-multipacket.1\",\"boot_id\":\"%llu\",\"session_id\":%lu,\"revision\":%lu,\"analysis_id\":%lu,\"state\":\"%s\",\"embedded_3b21\":true,",
    (unsigned long long)deep_analyzer_platform::bootId(),(unsigned long)session,(unsigned long)revision,(unsigned long)analysisId,status);
  w.put("\"limits\":{\"memory_bytes\":%lu,\"max_packets\":80,\"max_pulses\":40960,\"max_work\":24000000,\"timeout_ms\":120000,\"slice_target_us\":750,\"slice_operations\":2048},\"max_observed_slice_us\":%lu,",
    (unsigned long)sizeof(Workspace),(unsigned long)maxSlice);
  w.put("\"replay_authorized\":false,\"protocol_identity\":\"NOT_PROVEN\",\"transmitter_identity\":\"NOT_PROVEN\",\"archived_attempts_policy\":\"retained_in_raw_export_not_used_as_new_physical_presses\",");
  if(!engine){w.put("\"verdict\":\"INSUFFICIENT_EVIDENCE\",\"supported_five_press\":false}");return w.ok;}
  w.put("\"evidence_verdict\":\"%s\",\"coverage_reference_pulses\":%u,\"coverage_min_permille\":500,",engine->strictSupported()?"SUPPORTED_FIVE_PRESS":"INSUFFICIENT_EVIDENCE",engine->shortestPressPacket);
  w.put("\"work_units\":%lu,\"input_packets\":%u,\"input_pulses\":%lu,\"error\":\"%s\",\"verdict\":\"%s\",\"supported_five_press\":%s,\"clusters\":[",
    (unsigned long)engine->work,engine->packets,(unsigned long)engine->total,engine->error,engine->verdict(),boolean(engine->strictSupported()));
  const bool done=engine->state==deep_structure::State::COMPLETE;
  for(uint8_t n=0;done&&n<engine->clusters;++n){const auto& c=engine->cluster[n];
    w.put("%s{\"id\":%u,\"sign\":%d,\"kind\":\"%s\",\"seed_center_us\":%.8f,\"seed_bounds_us\":[%u,%u],\"support\":%lu,\"press_mask\":%u,\"observed_bounds_us\":[%u,%u]}",n?",":"",n,c.sign,c.gap?"GAP_HYPOTHESIS":"DATA_TIMING",double(c.sum)/c.seeds,c.first*16,c.last*16,(unsigned long)c.support,c.pressMask,c.support?c.minimum:0,c.maximum);
  }
  w.put("],\"presses\":[");for(uint8_t p=0;p<5;++p)w.put("%s{\"step\":%u,\"approved\":%s,\"strict_qualified\":%s}",p?",":"",p,boolean(engine->pressApproved[p]),boolean(engine->strictPress[p]));
  w.put("],\"motifs\":[");
  for(uint8_t n=0;done&&n<engine->motifs;++n){const auto& m=engine->motif[n];
    w.put("%s{\"length\":%u,\"qualified_structure\":%s,\"distinct_classes\":%u,\"distinct_triples\":%u,\"comparisons\":%lu,\"timing_deviations\":%lu,\"interpretation\":\"COMMON_PARTIAL_MOTIF_NOT_COMPLETE_FRAME\",\"labels\":[",n?",":"",m.length,boolean(m.qualified),m.distinct,m.triples,(unsigned long)m.comparisons,(unsigned long)m.deviations);
    for(uint16_t k=0;details&&k<m.length;++k)w.put("%s%u",k?",":"",m.labels[k]);
    w.put("],\"variable_timing_offsets\":[");bool first=true;
    for(uint16_t k=0;k<m.length;++k)if(m.variable[k]){w.put("%s%u",first?"":",",k);first=false;}
    w.put("],\"occurrences\":[");
    for(uint16_t k=0;k<m.count;++k){const auto& o=m.occurrences[k];const auto& p=engine->packet[o.packet];
      w.put("%s{\"press\":%u,\"packet\":%u,\"begin\":%u,\"end\":%u}",k?",":"",p.press,p.index,o.begin,o.end);
    }
    w.put("],\"internal_repetitions\":[");first=true;uint16_t repetitions=0;
    for(uint16_t a=0;a<m.count;++a)for(uint16_t b=a+1;b<m.count;++b){const auto& x=m.occurrences[a];const auto& y=m.occurrences[b];
      if(x.packet==y.packet && y.begin>=x.end){if(repetitions<80){const auto& p=engine->packet[x.packet];w.put("%s{\"press\":%u,\"packet\":%u,\"left\":%u,\"right\":%u,\"length\":%u}",first?"":",",p.press,p.index,x.begin,y.begin,m.length);first=false;}++repetitions;}
    }
    w.put("],\"internal_repetitions_total\":%u,\"internal_repetitions_truncated\":%s}",repetitions,boolean(repetitions>80));
  }
  w.put("],\"repeated_sections\":[");
  for(uint16_t n=0;done&&n<engine->repeats;++n){const auto& r=engine->repeated[n];const auto& p=engine->packet[r.packet];w.put("%s{\"press\":%u,\"packet\":%u,\"left\":%u,\"right\":%u,\"length\":%u,\"completeness\":\"NOT_PROVEN\"}",n?",":"",p.press,p.index,r.left,r.right,r.length);}
  w.put("],\"packets\":[");
  for(uint16_t n=0;details&&done&&n<engine->packets;++n){const auto& p=engine->packet[n];
    w.put("%s{\"press\":%u,\"packet\":%u,\"pulse_count\":%u,\"duration_us\":%lu,\"radio\":%u,\"frequency_mhz\":%.5f,\"rssi_dbm\":%.1f,\"decision\":%u,\"base_valid\":%s,\"complete\":%s,\"quality_flags\":%lu,\"rejection_reason\":",n?",":"",p.press,p.index,p.count,(unsigned long)p.duration,p.radio,double(p.frequency),double(p.rssi),p.decision,boolean(p.baseValid),boolean(p.complete),(unsigned long)p.flags);
    w.string(p.rejection);w.put(",\"finalize_reason\":");w.string(p.finalize);w.put(",\"regions\":[");
    uint16_t begin=0,ranges=0;
    while(begin<p.count){uint16_t end=begin+1;const uint8_t match=engine->covered[p.offset+begin];while(end<p.count&&engine->covered[p.offset+end]==match)++end;
      if(ranges<64)w.put("%s{\"begin\":%u,\"end\":%u,\"kind\":\"%s\"}",ranges?",":"",begin,end,match?"MATCHED_TIMING_MOTIF":"UNMATCHED_OR_MISSING_MOTIF");
      ++ranges;begin=end;
    }
    w.put("],\"regions_truncated\":%s}",boolean(ranges>64));
  }
  w.put("],\"limitations\":[\"Structural similarity is not identity or replay permission\",\"Partial RAW is analyzed as observed; missing pulses are never reconstructed\",\"Stable and variable refer to timing agreement, not decoded bit fields\",\"No measured on-air gap is inferred between separate captures\",\"Target WCET and RF-load acceptance require physical testing\"]}");return w.ok;
}
namespace {
bool number(const char* text,uint32_t& value){
  if(!text||!*text)return false;
  uint32_t n=0;unsigned digits=0;
  for(;*text;++text){if(++digits>10||*text<'0'||*text>'9')return false;const unsigned d=unsigned(*text-'0');if(n>(UINT32_MAX-d)/10)return false;n=n*10+d;}value=n;return true;
}
struct Buffer {char* bytes=nullptr;size_t size=0;};
bool append(const char* p,size_t n,void* context){auto& b=*static_cast<Buffer*>(context);if(n>131072-b.size)return false;if(b.bytes)std::memcpy(b.bytes+b.size,p,n);b.size+=n;return true;}
bool tokens(WebServer& server,bool existing){
  char expected[24];snprintf(expected,sizeof expected,"%llu",(unsigned long long)deep_analyzer_platform::bootId());
  uint32_t s=0,r=0,id=0;
  if(server.arg("boot_id")!=expected||!number(server.arg("session_id").c_str(),s)||!number(server.arg("revision").c_str(),r))return false;
  const auto now=press_capture::summary();
  if(now.session!=s||now.revision!=r||now.state!=press_capture::State::COMPLETE)return false;
  return !existing||(s==session&&r==revision&&number(server.arg("analysis_id").c_str(),id)&&id==analysisId);
}
void response(WebServer& server,bool details){
  Buffer measured;if(!json(append,&measured,details)){server.send(507,"application/json","{\"error\":\"report_limit\"}");return;}
  char* data=static_cast<char*>(deep_analyzer_platform::allocate(measured.size));
  if(!data){server.send(503,"application/json","{\"error\":\"no_memory\"}");return;}
  Buffer b;b.bytes=data;const bool ok=json(append,&b,details)&&b.size==measured.size;
  if(!ok){deep_analyzer_platform::release(data);server.send(409,"application/json","{\"error\":\"analysis_changed\"}");return;}
  server.sendHeader("Cache-Control","no-store");server.setContentLength(b.size);server.send(200,"application/json","");server.client().write(reinterpret_cast<const uint8_t*>(data),b.size);deep_analyzer_platform::release(data);
}
}
void webBegin(WebServer& server){
  server.on("/api/deep-analyzer/press/analysis/current",HTTP_GET,[&server](){
    if(!tokens(server,false)){server.send(409,"application/json","{\"error\":\"collection_changed_or_not_complete\"}");return;}
    if(!engine || !current()){server.send(200,"application/json","{\"state\":\"not_run\"}");return;}
    response(server,server.arg("details")=="1");
  });
  server.on("/api/deep-analyzer/press/analysis/start",HTTP_POST,[&server](){
    if(!tokens(server,false)){server.send(409,"application/json","{\"error\":\"collection_changed_or_not_complete\"}");return;}
    const auto s=press_capture::summary();
    if(!start(s.session,s.revision)){server.send(409,"application/json","{\"error\":\"analysis_busy_or_no_memory\"}");return;}response(server,false);
  });
  server.on("/api/deep-analyzer/press/analysis",HTTP_GET,[&server](){
    if(!tokens(server,true)){server.send(409,"application/json","{\"error\":\"analysis_or_collection_changed\"}");return;}response(server,server.arg("details")=="1");
  });
  server.on("/api/deep-analyzer/press/analysis/cancel",HTTP_POST,[&server](){
    if(!tokens(server,true)){server.send(409,"application/json","{\"error\":\"analysis_or_collection_changed\"}");return;}cancel();response(server,false);
  });
}
}
