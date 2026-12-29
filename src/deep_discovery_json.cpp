#include "deep_discovery.h"
#include <cstdarg>
#include <cstdio>
namespace {
class JsonWriter {
 public:
  DeepJsonSink sink; void* context; bool ok=true;
  JsonWriter(DeepJsonSink s,void* c):sink(s),context(c){}
  void write(const char* format,...) {
    if (!ok) return;
    char buffer[384];
    va_list args;va_start(args,format);
    const int size=vsnprintf(buffer,sizeof buffer,format,args);va_end(args);
    if (size<0 || size>=int(sizeof buffer) || !sink(buffer,size,context)) ok=false;
  }
};
}
bool deepDiscoveryJson(const DeepDiscoverySummary& s,const deep_pattern::Report* r,DeepJsonSink sink,void* context) {
  if (!sink) return false;
  JsonWriter w(sink,context);
  w.write("{\"schema_version\":1,\"algorithm\":\"passive-pattern-v1\",\"state\":\"%s\",\"session_id\":%lu,\"session_scope\":\"current_boot\",",deepDiscoveryStateName(s.state),(unsigned long)s.sessionId);
  w.write("\"input_samples\":%u,\"copied_samples\":%u,\"allocated_bytes\":%lu,\"elapsed_ms\":%lu,\"max_slice_us\":%lu,\"slices\":%lu,",s.inputCount,s.copiedCount,(unsigned long)s.allocatedBytes,(unsigned long)s.elapsedMs,(unsigned long)s.maxSliceUs,(unsigned long)s.slices);
  w.write("\"processed_samples\":%u,\"compared_pairs\":%u,\"work_units\":%lu,",s.processedCount,s.comparedPairs,(unsigned long)s.workUnits);
  w.write("\"score_meaning\":\"structural_similarity_not_protocol_confidence\",\"passive\":true,\"report\":");
  if (!r) { w.write("null}");return w.ok; }
  w.write("{\"processed_samples\":%u,\"work_units\":%lu,\"insufficient_samples\":%s,\"samples\":[",r->processedCount,(unsigned long)r->workUnits,r->inputCount<2?"true":"false");
  for (unsigned i=0;i<r->inputCount;++i) {
    const auto& m=r->metadata[i];const auto& f=r->features[i];
    w.write("%s{\"index\":%u,\"radio\":%u,\"frequency_mhz\":%.5f,\"rssi_dbm\":%.2f,\"captured_at_ms\":%lu,\"pulse_count\":%u,\"decision\":\"%s\",",i?",":"",i,m.radioId,double(m.frequencyMHz),double(m.rssiDbm),(unsigned long)m.capturedAtMs,m.pulseCount,m.decision==ProtocolEngineDecisionState::AMBIGUOUS?"AMBIGUOUS":"UNKNOWN");
    w.write("\"base_us\":%u,\"short_long_ratio\":%.3f,\"timing_modes\":[",f.baseUs,double(f.shortLongRatio1000)/1000);
    for(unsigned j=0;j<f.modeCount;++j) w.write("%s{\"us\":%u,\"count\":%u}",j?",":"",f.modesUs[j],f.modeCounts[j]);
    w.write("],\"repeat_period_pulses\":%u,\"repeat_count\":%u,\"repeat_agreement\":%u,\"timing_period_only\":%s,\"comparison_pulses\":%u}",f.repeatPeriod,f.repeatCount,f.repeatAgreement,f.timingPeriodOnly?"true":"false",f.effectiveCount);
  }
  w.write("],\"comparisons\":[");
  for(unsigned i=0;i<r->pairCount;++i) {
    const auto& p=r->pairs[i];
    w.write("%s{\"a\":%u,\"b\":%u,\"status\":\"%s\",\"score\":%u,\"coverage\":%u,\"polarity_agreement\":%u,\"timing_agreement\":%u,\"alignment_margin\":%u,\"shift\":%d,\"compared_pulses\":%u,\"group_compatible\":%s}",i?",":"",p.a,p.b,deep_pattern::pairStatusName(p.status),p.score,p.coverage,p.polarity,p.timingAgreement,p.margin,p.shift,p.compared,p.groupCompatible?"true":"false");
  }
  w.write("],\"candidate_groups\":[");
  for(unsigned i=0;i<r->groupCount;++i) {
    const auto& g=r->groups[i];
    w.write("%s{\"id\":%u,\"representative\":%u,\"members\":[",i?",":"",i,g.representative);
    bool first=true;for(unsigned j=0;j<r->inputCount;++j) if(g.members & (1U<<j)) {w.write("%s%u",first?"":",",j);first=false;}
    w.write("],\"insufficient_samples\":%s,\"minimum_pair_score\":",g.count<2?"true":"false");
    if(g.count<2) w.write("null");else w.write("%u",g.minScore);
    w.write(",\"section_status\":\"%s\",\"section_coordinates\":\"%s\",\"sections\":[",deep_pattern::sectionStatusName(g.sectionStatus),r->features[g.representative].effectiveCount==r->metadata[g.representative].pulseCount?"representative_raw_pulse_index":"representative_first_repeat_pulse_index");
    for(unsigned j=0;j<g.sectionCount;++j) {const auto& section=g.sections[j];w.write("%s{\"begin\":%u,\"end\":%u,\"kind\":\"%s\"}",j?",":"",section.begin,section.end,section.stable?"stable":"variable");}
    w.write("]}");
  }
  w.write("]}}");return w.ok;
}
