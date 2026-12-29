#include "deep_recognition.h"
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cstdarg>

namespace deep_recognition {
namespace {
uint32_t magnitude(int16_t x) { return x<0 ? uint32_t(-int32_t(x)) : uint32_t(x); }
bool sameInfo(const deep_evidence_codec::Info& a,const deep_evidence_codec::Info& b) {
  return a.key.bootId==b.key.bootId && a.key.session==b.key.session &&
    a.key.revision==b.key.revision && a.packets==b.packets && a.pulses==b.pulses &&
    std::memcmp(a.contentHash,b.contentHash,32)==0;
}
bool goodEnd(const char* p) {
  return std::memcmp(p,"edge_gap\0",9)==0 || std::memcmp(p,"timeout_gap\0",12)==0;
}
bool near(int16_t x,int16_t y) {
  if ((x<0)!=(y<0)) return false;
  uint32_t a=magnitude(x),b=magnitude(y),d=a>b?a-b:b-a;
  return d<=1 || d*100<= (a>b?a:b)*20;
}
}
void Engine::fail(Status s,uint32_t reason) {
  report_.status=s; report_.verdict=Verdict::INSUFFICIENT; report_.reasons|=reason;
}
bool Engine::stable() {
  deep_evidence_codec::Info i;
  if (!source_.getInfo(source_.context,i) || !sameInfo(i,report_.evidence)) {
    fail(Status::SOURCE_CHANGED,SOURCE_FAULT); return false;
  }
  return true;
}
Status Engine::begin(const deep_evidence_codec::Source& s,Workspace& w,Config c) {
  if (report_.status==Status::RUNNING) return report_.status;
  *this=Engine{}; w_=&w; config_=c; source_=s;
  report_.workLimit=c.workLimit; report_.synthetic=c.synthetic;
  report_.periodLimit=c.periodLimit;
  if (!s.getInfo || !s.readPress || !s.readPacket || c.workLimit>64000000 ||
      c.periodLimit>1024 || !s.getInfo(s.context,report_.evidence) ||
      report_.evidence.packets>80 || report_.evidence.pulses>40960) {
    fail(Status::INVALID_INPUT,BAD_METADATA); return report_.status;
  }
  // Workspace storage must be exclusively owned. Initialization is bounded;
  // no RAW copy is performed here, and begin allocates nothing.
  std::memset(w.scores,0,sizeof(w.scores));
  std::memset(w.mismatch,0,sizeof(w.mismatch));
  report_.status=Status::RUNNING; return report_.status;
}
void Engine::cancel() { if(report_.status==Status::RUNNING) fail(Status::CANCELLED,0); }
Status Engine::step(uint32_t q) {
  if(report_.status!=Status::RUNNING || !q) return report_.status;
  if(!stable()) return report_.status;
  // One Source packet copy maximum per step, in addition to quota-counted work.
  bool copied=false;
  while(q-- && report_.status==Status::RUNNING) {
    if(phase_==1 && copied) break;
    if(report_.workUnits==config_.workLimit) { fail(Status::BUDGET_EXHAUSTED,WORK_LIMIT); break; }
    ++report_.workUnits;
    unsigned category=phase_<=1?0:(phase_==2 || phase_==4)?1:phase_==3?2:phase_==5?3:phase_<=8?4:phase_<=11?5:6;
    ++report_.workByCategory[category];
    if(phase_==1) copied=true;
    unit();
  }
  if(report_.status==Status::COMPLETE) stable();
  return report_.status;
}
void Engine::unit() {
  if(phase_==0) { // one bounded press callback
    auto& p=w_->presses[press_];
    if(!source_.readPress(source_.context,press_,p)) { fail(Status::SOURCE_CHANGED,SOURCE_FAULT); return; }
    if(p.packets>16 || p.pulses>8192 || p.sourcePackets<p.packets || p.sourcePackets>16) { fail(Status::INVALID_INPUT,BAD_METADATA); return; }
    uint32_t reason=0;
    if(!p.approved || !p.collectorSession || !p.attempt ||
       uint32_t(p.closedAtMs-p.armedAtMs)>press_capture::CaptureWindowMs ||
       p.issues || p.busyDrops || p.storageLostPackets || p.skippedInvalid ||
       p.skippedIncomplete || p.retainedInvalid || p.retainedIncomplete || p.unsafeDetails || p.sourcePackets!=p.packets)
      reason|=PRESS_UNFIT;
    for(unsigned i=0;i<press_;++i) {
      const auto& old=w_->presses[i];
      if(old.collectorSession==p.collectorSession && old.attempt==p.attempt) {
        reason|=DUPLICATE_ORIGIN; report_.pressReasons[i]|=DUPLICATE_ORIGIN;
        report_.fitPressMask &= uint8_t(~(1U<<i));
      }
    }
    report_.pressReasons[press_]=reason;
    if(!reason) report_.fitPressMask|=uint8_t(1U<<press_);
    if(++press_==5) { press_=0; phase_=1; }
    return;
  }
  if(phase_==1) {
    if(packet_==w_->presses[press_].packets) {
      uint32_t n=0; for(unsigned i=0;i<packet_;++i) n+=w_->presses[press_].packet[i].raw.pulseCount;
      if(n!=w_->presses[press_].pulses) { fail(Status::INVALID_INPUT,BAD_METADATA); return; }
      packet_=0;
      if(++press_==5) {
        if(report_.packetCount!=report_.evidence.packets || pulseBase_!=report_.evidence.pulses) { fail(Status::INVALID_INPUT,BAD_METADATA); return; }
        report_.totalPulses=pulseBase_; a_=0;b_=1;phase_=6;
      }
      return;
    }
    if(report_.packetCount>=80) { fail(Status::INVALID_INPUT,BAD_METADATA); return; }
    auto& p=w_->packet;
    if(!source_.readPacket(source_.context,press_,packet_,p,w_->raw,2048)) { fail(Status::SOURCE_CHANGED,SOURCE_FAULT); return; }
    const auto& listed=w_->presses[press_].packet[packet_];
    uint32_t expected=packet_? uint32_t(w_->presses[press_].packet[packet_-1].offset)+w_->presses[press_].packet[packet_-1].raw.pulseCount:0;
    if(p.offset!=expected || p.offset!=listed.offset || p.raw.pulseCount!=listed.raw.pulseCount ||
       !p.raw.pulseCount || p.raw.pulseCount>2048 || uint32_t(p.offset)+p.raw.pulseCount>w_->presses[press_].pulses ||
       pulseBase_+p.raw.pulseCount>40960) { fail(Status::INVALID_INPUT,BAD_METADATA); return; }
    auto& r=report_.packets[report_.packetCount]; const auto& m=p.raw;
    r.press=press_;r.packet=packet_;r.pulses=m.pulseCount;r.period=m.pulseCount;
    r.decision=uint8_t(m.decision);r.baseValid=m.baseValid;r.complete=m.complete;r.qualityFlags=m.qualityFlags;
    r.radio=m.radioId;r.durationUs=m.durationUs;
    if(r.decision>2 || m.radioId<1 || m.radioId>2 || !std::isfinite(m.frequencyMHz) ||
       m.frequencyMHz<250 || m.frequencyMHz>1000 || !std::isfinite(m.rssiDbm) || m.rssiDbm< -160 || m.rssiDbm>20) r.reasons|=BAD_METADATA;
    else { r.frequencyKHz=uint32_t(double(m.frequencyMHz)*1000+0.5);r.rssiTenths=int16_t(std::floor(double(m.rssiDbm)*10+0.5)); }
    if(r.decision==1) r.reasons|=V2_OWNED;
    if(r.decision==2) r.reasons|=AMBIGUOUS_BRANCH;
    if(!m.baseValid) r.reasons|=INVALID_FRAME;
    if(!m.complete || !goodEnd(m.finalizeReason)) r.reasons|=PARTIAL_FRAME;
    if(m.qualityFlags) r.reasons|=QUALITY_FLAGS;
    if(report_.pressReasons[press_]) r.reasons|=PRESS_UNFIT;
    if(p.finalizedDeltaMs>uint32_t(w_->presses[press_].closedAtMs-w_->presses[press_].armedAtMs)) r.reasons|=BAD_METADATA;
    if(m.pulseCount<24) r.reasons|=TOO_SHORT;
    w_->offsets[report_.packetCount]=pulseBase_;
    cursor_=0;sum_=zeros_=alternating_=covered_=0;
    modeCursor_=0;phase_=2;return;
  }
  auto& r=report_.packets[report_.packetCount<80?report_.packetCount:79];
  if(phase_==2) { // explicit histogram clearing, counted work
    w_->histogram[0][modeCursor_]=w_->histogram[1][modeCursor_]=0;
    if(++modeCursor_==2049) { modeCursor_=0;phase_=3; } return;
  }
  if(phase_==3) {
    int16_t x=w_->raw[cursor_];uint32_t m=magnitude(x);sum_+=m;
    if(!x) ++zeros_;
    if(cursor_ && ((x<0)!=(w_->raw[cursor_-1]<0))) ++alternating_;
    uint16_t bin=uint16_t((m+8)/16);if(!bin) bin=1;
    w_->classes[pulseBase_+cursor_]=x<0?-int16_t(bin):int16_t(bin);
    ++w_->histogram[x<0?0:1][bin];
    if(++cursor_==r.pulses) {
      if(zeros_ || sum_!=r.durationUs || alternating_*100< uint32_t(r.pulses-1)*95) r.reasons|=BAD_TIMING;
      cursor_=0;phase_=4;
    } return;
  }
  if(phase_==4) { // 4 strongest bins, deterministic count/time tie break
    for(unsigned s=0;s<2;++s) {
      uint16_t count=w_->histogram[s][modeCursor_];
      if(count) for(unsigned k=0;k<4;++k) if(count>r.modeCounts[s][k]) {
        for(unsigned j=3;j>k;--j) {r.modeCounts[s][j]=r.modeCounts[s][j-1];r.modes[s][j]=r.modes[s][j-1];}
        r.modeCounts[s][k]=count;r.modes[s][k]=uint16_t(modeCursor_*16);break;
      }
    }
    if(++modeCursor_==2049) {
      for(unsigned s=0;s<2;++s) for(unsigned k=0;k<4;++k) covered_+=r.modeCounts[s][k];
      r.coveragePermille=uint16_t(covered_*1000/r.pulses);
      if(r.coveragePermille<800) r.reasons|=POOR_MODES;
      period_=24;cursor_=24;bestPeriod_=0;phase_=5;
    } return;
  }
  if(phase_==5) { // every compared pulse charged, no first-block-only period acceptance
    if(period_>config_.periodLimit || period_*2>r.pulses) {
      if(bestPeriod_) {
        r.period=bestPeriod_;r.repeatCount=r.pulses/bestPeriod_;r.tail=r.pulses%bestPeriod_;
        if(r.tail) r.reasons|=PARTIAL_FRAME;
      }
      r.eligible=r.reasons==0;
      if(r.eligible) ++report_.eligiblePackets;
      pulseBase_+=r.pulses;++report_.packetCount;++packet_;phase_=1;return;
    }
    const int16_t* p=w_->classes+pulseBase_;
    if(!near(p[cursor_],p[cursor_%period_])) { ++period_;cursor_=period_;return; }
    if(++cursor_==r.pulses) {
      // A partial repeat tail is not silently discarded.
      if(!bestPeriod_) bestPeriod_=period_;
      else if(period_%bestPeriod_!=0) r.ambiguousPeriod=true;
      ++period_;cursor_=period_;
    } return;
  }
  if(phase_==6) { // pair setup (all <=3160 pairs, including within press)
    if(report_.packetCount<2 || a_>=report_.packetCount-1) {seed_=0;phase_=9;return;}
    auto& x=report_.packets[a_];auto& y=report_.packets[b_];
    ++report_.pairCount;
    uint32_t fd=x.frequencyKHz>y.frequencyKHz?x.frequencyKHz-y.frequencyKHz:y.frequencyKHz-x.frequencyKHz;
    if(!x.eligible || !y.eligible || x.radio!=y.radio || fd>100) {phase_=8;return;}
    shift_=-2;cursor_=compared_=matched_=polarity_=bestScore_=secondScore_=bestMismatch_=0;phase_=7;return;
  }
  if(phase_==7) {
    const auto& x=report_.packets[a_];const auto& y=report_.packets[b_];
    int ix=int(cursor_)+(shift_<0?-shift_:0),iy=int(cursor_)+(shift_>0?shift_:0);
    if(ix>=x.period || iy>=y.period) {
      uint32_t length=x.period>y.period?x.period:y.period;
      uint16_t score=compared_?uint16_t(uint32_t(matched_)*1000/compared_):0;
      if(compared_>=24 && uint32_t(compared_)*100>=length*90 &&
         uint32_t(polarity_)*100>=uint32_t(compared_)*95) {
        if(score>bestScore_) {secondScore_=bestScore_;bestScore_=score;bestMismatch_=compared_-matched_;}
        else if(score>secondScore_) secondScore_=score;
      }
      if(++shift_>2) {
        if(bestScore_<950 || bestScore_-secondScore_<30) bestScore_=0;
        w_->scores[a_][b_]=w_->scores[b_][a_]=bestScore_;w_->mismatch[a_][b_]=w_->mismatch[b_][a_]=bestMismatch_;phase_=8;
      }
      else cursor_=compared_=matched_=polarity_=0;
      return;
    }
    int16_t px=w_->classes[w_->offsets[a_]+unsigned(ix)],py=w_->classes[w_->offsets[b_]+unsigned(iy)];
    ++compared_;if((px<0)==(py<0)) ++polarity_;if(near(px,py)) ++matched_;++cursor_;return;
  }
  if(phase_==8) {
    uint16_t score=w_->scores[a_][b_];
    if(score) {
      ++report_.packets[a_].compatiblePairs;++report_.packets[b_].compatiblePairs;
      if(score>report_.packets[a_].bestPairScore) report_.packets[a_].bestPairScore=score;
      if(score>report_.packets[b_].bestPairScore) report_.packets[b_].bestPairScore=score;
    }
    if(++b_>=report_.packetCount) {++a_;b_=a_+1;}phase_=6;return;
  }
  if(phase_==9) {
    if(seed_==report_.packetCount) {phase_=12;return;}
    building_=Candidate{};building_.members[0]=seed_;building_.count=1;
    building_.memberMask[seed_/64]|=uint64_t(1)<<(seed_%64);
    building_.supportMask=uint8_t(1U<<report_.packets[seed_].press);
    member_=0;check_=0;compatible_=true;pendingScore_=1000;pendingVariable_=false;phase_=10;return;
  }
  if(phase_==10) { // complete-link, each inspected edge costs one unit
    if(!report_.packets[seed_].eligible || member_==report_.packetCount) {phase_=11;return;}
    if(member_==seed_ || !report_.packets[member_].eligible) {++member_;return;}
    uint16_t s=w_->scores[member_][building_.members[check_]];
    if(!s) compatible_=false;
    if(s<pendingScore_) pendingScore_=s;
    if(w_->mismatch[member_][building_.members[check_]]) pendingVariable_=true;
    if(++check_==building_.count) {
      if(compatible_) {
        if(pendingScore_<building_.minimumScore) building_.minimumScore=pendingScore_;
        building_.variable=building_.variable || pendingVariable_;
        building_.memberMask[member_/64]|=uint64_t(1)<<(member_%64);
        building_.members[building_.count++]=member_;
        building_.supportMask|=uint8_t(1U<<report_.packets[member_].press);
      }
      ++member_;check_=0;compatible_=true;pendingScore_=1000;pendingVariable_=false;
    } return;
  }
  if(phase_==11) {
    if(building_.supportMask==31 && report_.packets[seed_].eligible) {
      bool duplicate=false;
      for(unsigned c=0;c<report_.candidateCount;++c) {
        const auto& old=report_.candidates[c];
        bool common=(old.memberMask[0]&building_.memberMask[0]) || (old.memberMask[1]&building_.memberMask[1]);
        if(common) duplicate=true; // overlapping cliques are an unresolved competing explanation
        if(common && (old.memberMask[0]!=building_.memberMask[0] || old.memberMask[1]!=building_.memberMask[1])) report_.reasons|=COMPETING_FAMILIES;
      }
      if(!duplicate) {
        if(report_.candidateCount==8) {report_.searchTruncated=true;fail(Status::BUDGET_EXHAUSTED,CANDIDATE_CAP);return;}
        report_.candidates[report_.candidateCount++]=building_;
      }
    }
    ++seed_;phase_=9;return;
  }
  if(phase_==12) {
    if(report_.candidateCount>1 || (report_.reasons&COMPETING_FAMILIES)) {
      report_.verdict=Verdict::CONFLICTING;report_.reasons|=COMPETING_FAMILIES;
    } else if(report_.candidateCount==1 && report_.fitPressMask==31) report_.verdict=Verdict::CONSISTENT_STRUCTURE;
    else {
      report_.reasons|=NO_FIVE_PRESS_FAMILY;
      uint8_t mask=0;for(unsigned i=0;i<report_.packetCount;++i) if(report_.packets[i].eligible) mask|=uint8_t(1U<<report_.packets[i].press);
      if(mask==31) report_.verdict=Verdict::CONFLICTING;
    }
    cursor_=0;phase_=13;
  }
  if(phase_==13) { // packet-level final explanations, one record per unit
    if(cursor_==report_.packetCount) {report_.status=Status::COMPLETE;return;}
    auto& p=report_.packets[cursor_];bool member=false;
    for(unsigned c=0;c<report_.candidateCount;++c)
      if(report_.candidates[c].memberMask[cursor_/64] & (uint64_t(1)<<(cursor_%64))) member=true;
    if(p.eligible && !member) p.reasons|=NO_FIVE_PRESS_FAMILY;
    if(p.eligible && !p.compatiblePairs) p.reasons|=NO_COMPATIBLE_PAIR;
    ++cursor_;
  }
}
const char* statusName(Status s) {
  const char* names[]={"IDLE","RUNNING","COMPLETE","INVALID_INPUT","SOURCE_CHANGED","BUDGET_EXHAUSTED","CANCELLED"};
  return names[unsigned(s)];
}
const char* verdictName(Verdict v) {const char* n[]={"INSUFFICIENT","CONFLICTING","CONSISTENT_STRUCTURE"};return n[unsigned(v)];}
namespace {
struct Writer {
  Sink sink;void* context;bool ok=true;
  Writer(Sink s,void* c):sink(s),context(c) {}
  void out(const char* format,...) {
    if(!ok) return;
    char buf[512];va_list args;va_start(args,format);int n=std::vsnprintf(buf,sizeof(buf),format,args);va_end(args);
    ok=n>=0 && size_t(n)<sizeof(buf) && sink(context,buf,size_t(n));
  }
};
}
static bool jsonSegment(const Report& r,Sink sink,void* context,unsigned section,unsigned index) {
  if(!sink) return false;
  Writer w(sink,context);
  if(section==0) {
  w.out("{\"schema_version\":1,\"algorithm\":\"3B-1.0\",\"config_version\":1,\"input_kind\":\"%s\",",r.synthetic?"synthetic/labelled_corpus":"validated_v1");
  w.out("\"evidence_key\":{\"boot_id\":\"%llu\",\"session\":\"%u\",\"revision\":\"%llu\"},\"content_hash\":\"",(unsigned long long)r.evidence.key.bootId,r.evidence.key.session,(unsigned long long)r.evidence.key.revision);
  for(unsigned i=0;i<32;++i) w.out("%02x",unsigned(r.evidence.contentHash[i]));
  w.out("\",\"status\":\"%s\",\"recognition\":\"%s\",\"confidence\":\"%s\",",statusName(r.status),verdictName(r.verdict),r.status==Status::COMPLETE && r.verdict==Verdict::CONSISTENT_STRUCTURE?"SUPPORTED_FIVE_PRESS":"LIMITED");
  w.out("\"score_meaning\":\"structural_similarity_not_probability\",\"rolling_code\":\"NOT_PROVEN\",\"physical_validation\":\"NOT_RUN\",\"tx_authorized\":false,");
  w.out("\"code_behavior\":\"%s\",\"replay\":\"%s\",",r.status==Status::COMPLETE && r.candidateCount==1?(r.candidates[0].variable?"VARIABLE_POSITIONS_OBSERVED":"FIXED_PATTERN_OBSERVED"):"NOT_ASSESSABLE",r.status==Status::COMPLETE && r.verdict==Verdict::CONSISTENT_STRUCTURE?"OFFLINE_CANDIDATE":"BLOCKED");
  w.out("\"policy\":{\"quantization_us\":16,\"frequency_tolerance_khz\":100,\"minimum_pulses\":24,\"coverage_permille\":900,\"polarity_permille\":950,\"match_permille\":950,\"margin_permille\":30,\"shift_limit\":2},");
  w.out("\"work\":{\"units\":%u,\"limit\":%u,\"complete\":%s,\"truncated_candidate_search\":%s},\"reason_bits\":%u,",r.workUnits,r.workLimit,r.status==Status::COMPLETE?"true":"false",r.searchTruncated?"true":"false",r.reasons);
  w.out("\"work_categories\":{");
  const char* categories[]={"source","histogram","pulse","period","alignment","family","finalize"};
  for(unsigned i=0;i<7;++i) w.out("%s\"%s\":%u",i?",":"",categories[i],r.workByCategory[i]);
  w.out("},");
  w.out("\"fit_press_mask\":%u,\"press_reason_bits\":[",unsigned(r.fitPressMask));
  for(unsigned i=0;i<5;++i) w.out("%s%u",i?",":"",r.pressReasons[i]);
  w.out("],\"packets\":[");
  return w.ok;
  }
  if(section==1) {
    unsigned i=index;
    const auto& p=r.packets[i];
    w.out("%s{\"press\":%u,\"packet\":%u,\"eligibility\":\"%s\",\"reason_bits\":%u,\"decision\":%u,\"base_valid\":%s,\"complete\":%s,\"quality_flags\":%u,",i?",":"",p.press,p.packet,p.eligible?"PRIMARY":"DIAGNOSTIC_ONLY",p.reasons,p.decision,p.baseValid?"true":"false",p.complete?"true":"false",p.qualityFlags);
    w.out("\"pulses\":%u,\"period\":%u,\"repeat_count\":%u,\"tail\":%u,\"ambiguous_period\":%s,\"mode_coverage_permille\":%u,\"radio\":%u,\"frequency_khz\":%u,\"rssi_tenths_dbm\":%d,\"modes_us\":[",p.pulses,p.period,p.repeatCount,p.tail,p.ambiguousPeriod?"true":"false",p.coveragePermille,p.radio,p.frequencyKHz,p.rssiTenths);
    for(unsigned s=0;s<2;++s) {w.out("%s[",s?",":"");for(unsigned k=0;k<4;++k) w.out("%s%u",k?",":"",p.modes[s][k]);w.out("]");}
    w.out("],\"mode_counts\":[");
    for(unsigned s=0;s<2;++s) {w.out("%s[",s?",":"");for(unsigned k=0;k<4;++k) w.out("%s%u",k?",":"",p.modeCounts[s][k]);w.out("]");}
    w.out("],\"compatible_pairs\":%u,\"best_pair_score_permille\":%u}",p.compatiblePairs,p.bestPairScore);
    return w.ok;
  }
  if(section==2) {
    if(index==0) w.out("],\"candidates\":[");
    if(index<r.candidateCount) {
    unsigned c=index;
    const auto& x=r.candidates[c];w.out("%s{\"id\":%u,\"support_press_mask\":%u,\"minimum_score_permille\":%u,\"variable\":%s,\"member_refs\":[",c?",":"",c,x.supportMask,x.minimumScore,x.variable?"true":"false");
    for(unsigned j=0;j<x.count;++j) {const auto& p=r.packets[x.members[j]];w.out("%s[%u,%u]",j?",":"",p.press,p.packet);}
    w.out("]}");
    }
    return w.ok;
  }
  w.out("],\"reason_codes\":{");
  const char* codes[]={"v2_owned","ambiguous_branch","invalid_frame","partial_frame_or_repeat_tail","quality_flags","bad_timing","bad_metadata","press_unfit","too_short","poor_mode_coverage","no_five_press_family","competing_families","source_fault","work_limit","candidate_cap","duplicate_origin","no_compatible_pair"};
  for(unsigned i=0;i<17;++i) w.out("%s\"%u\":\"%s\"",i?",":"",1U<<i,codes[i]);
  w.out("},\"period_limit\":%u,\"total_pulses\":%u,\"eligible_packets\":%u,\"pair_count\":%u,",r.periodLimit,r.totalPulses,r.eligiblePackets,r.pairCount);
  w.out("\"limitations\":[\"16us_quantization\",\"no_symbol_or_bit_mapping\",\"no_transmitter_identity\",\"ordered_multipacket_and_field_evidence_deferred_3B2\",\"no_physical_validation\"]}\n");
  return w.ok;
}
bool JsonSerializer::begin(const Report& r,Sink s,void* c) {
  if(active_) return false;
  report_=&r;sink_=s;context_=c;index_=section_=0;
  ok_=s && r.packetCount<=80 && r.candidateCount<=8;active_=ok_;return ok_;
}
bool JsonSerializer::step(uint16_t quota) {
  while(active_ && quota--) {
    if(!jsonSegment(*report_,sink_,context_,section_,index_)) {ok_=false;active_=false;break;}
    if(section_==0) {section_=report_->packetCount?1:2;index_=0;}
    else if(section_==1 && ++index_==report_->packetCount) {section_=2;index_=0;}
    else if(section_==2 && ++index_>=report_->candidateCount) {section_=3;index_=0;}
    else if(section_==3) active_=false;
  }
  return ok_;
}
bool json(const Report& r,Sink sink,void* context) {
  JsonSerializer serializer;
  if(!serializer.begin(r,sink,context)) return false;
  while(!serializer.done()) if(!serializer.step()) return false;
  return serializer.ok();
}
}
