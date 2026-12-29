#include "deep_recognition_fields.h"
#include <cstring>
#include <new>
#include <cstdio>
#include <cstdarg>

namespace deep_recognition_fields {
namespace {
uint32_t mag(int16_t p) {return p<0?uint32_t(-int32_t(p)):uint32_t(p);}
bool near(int16_t a,int16_t b) {
  if((a<0)!=(b<0)) return false;
  uint32_t x=mag(a),y=mag(b),d=x>y?x-y:y-x;
  return d<=1 || d*100<=(x>y?x:y)*20;
}
int pulseClass(const deep_recognition::PacketReport& p,int16_t x) {
  unsigned s=x<0?0:1;int found=-1;
  for(unsigned k=0;k<4;++k) if(p.modeCounts[s][k]) {
    int16_t mode=int16_t(p.modes[s][k]/16);if(x<0) mode=-mode;
    if(near(x,mode)) {
      if(found>=0) return -1; // overlapping mode neighborhoods are ambiguous
      unsigned order=0;
      for(unsigned j=0;j<4;++j) if(p.modeCounts[s][j] && p.modes[s][j]<p.modes[s][k]) ++order;
      found=int(s*4+order);
    }
  }
  return found;
}
bool alphabet(const deep_recognition::PacketReport& a,const deep_recognition::PacketReport& b) {
  if(a.coveragePermille!=1000 || b.coveragePermille!=1000) return false;
  for(unsigned s=0;s<2;++s) {
    unsigned ac=0,bc=0;
    for(unsigned k=0;k<4;++k) {if(a.modeCounts[s][k]) ++ac;if(b.modeCounts[s][k]) ++bc;}
    if(!ac || ac!=bc) return false;
    for(unsigned k=0;k<4;++k) if(a.modeCounts[s][k]) {
      int16_t v=int16_t(a.modes[s][k]/16);if(!s) v=-v;
      if(pulseClass(a,v)<0 || pulseClass(b,v)!=pulseClass(a,v)) return false;
    }
  }
  return true;
}
}
void Engine::fail(Status s,uint32_t reason) {
  report_.status=s;report_.structure=report_.sequence=Verdict::INSUFFICIENT;
  report_.completeEvidence=false;report_.reasons|=reason;
}
bool Engine::stable() {
  deep_evidence_codec::Info now;const auto& expected=baseReport().evidence;
  if(!source_.getInfo(source_.context,now) || now.key.bootId!=expected.key.bootId ||
     now.key.session!=expected.key.session || now.key.revision!=expected.key.revision ||
     now.packets!=expected.packets || now.pulses!=expected.pulses || std::memcmp(now.contentHash,expected.contentHash,32)) {
    fail(Status::SOURCE_CHANGED,deep_recognition::SOURCE_FAULT);return false;
  }
  return true;
}
Status Engine::begin(const deep_evidence_codec::Source& s,Workspace& w,deep_recognition::Config c) {
  if(report_.status==Status::RUNNING) return report_.status;
  this->~Engine();new(this) Engine; // placement construction, no heap or large stack temporary
  source_=s;w_=&w;report_.workLimit=c.workLimit;
  std::memset(report_.packetFamily,-1,sizeof(report_.packetFamily));
  report_.status=legacy_.begin(s,w.legacy,c);
  return report_.status;
}
void Engine::cancel() {if(report_.status==Status::RUNNING) {legacy_.cancel();fail(Status::CANCELLED,0);}}
Status Engine::step(uint32_t quota) {
  if(report_.status!=Status::RUNNING || !quota) return report_.status;
  if(phase_==0) {
    legacy_.step(quota);report_.workUnits=baseReport().workUnits;
    if(baseReport().status==Status::COMPLETE) {phase_=1;return report_.status;}
    if(baseReport().status!=Status::RUNNING) fail(baseReport().status,baseReport().reasons);
    return report_.status;
  }
  if(!stable()) return report_.status;
  while(quota-- && report_.status==Status::RUNNING) {
    if(report_.workUnits==report_.workLimit) {fail(Status::BUDGET_EXHAUSTED,deep_recognition::WORK_LIMIT);break;}
    ++report_.workUnits;
    ++report_.workCategories[phase_<=2?0:phase_<=5?1:phase_<=7?2:(phase_==8 || phase_==13 || phase_==14)?3:4];
    unit();
  }
  if(report_.status==Status::COMPLETE) stable();
  return report_.status;
}
void Engine::unit() {
  const auto& base=baseReport();auto& w=w_->legacy;
  if(phase_==1) {
    if(base.packetCount<2 || a_>=base.packetCount-1) {phase_=3;seed_=0;return;}
    const auto& x=base.packets[a_];const auto& y=base.packets[b_];
    w.scores[a_][b_]=w.scores[b_][a_]=0;
    uint32_t fd=x.frequencyKHz>y.frequencyKHz?x.frequencyKHz-y.frequencyKHz:y.frequencyKHz-x.frequencyKHz;
    compatible_=x.eligible && y.eligible && x.radio==y.radio && fd<=100 &&
      x.period==y.period && !(x.period%2) && alphabet(x,y);
    cursor_=0;phase_=2;return;
  }
  if(phase_==2) {
    const auto& x=base.packets[a_];const auto& y=base.packets[b_];
    if(compatible_ && cursor_<x.period) {
      const int16_t* px=w.classes+w.offsets[a_]+cursor_;
      const int16_t* py=w.classes+w.offsets[b_]+cursor_;
      uint32_t sx=mag(px[0])+mag(px[1]),sy=mag(py[0])+mag(py[1]);
      uint32_t delta=sx>sy?sx-sy:sy-sx;
      if((px[0]<0)!=(py[0]<0) || (px[1]<0)!=(py[1]<0) ||
         pulseClass(x,px[0])<0 || pulseClass(x,px[1])<0 || pulseClass(y,py[0])<0 || pulseClass(y,py[1])<0 ||
         delta*100>(sx>sy?sx:sy)*10 || (cursor_<8 && (!near(px[0],py[0]) || !near(px[1],py[1])))) compatible_=false;
      cursor_+=2;return;
    }
    if(compatible_) w.scores[a_][b_]=w.scores[b_][a_]=1000;
    if(++b_==base.packetCount) {++a_;b_=a_+1;}phase_=1;return;
  }
  if(phase_==3) {
    if(seed_==base.packetCount) {family_=0;member_=0;cursor_=0;phase_=6;return;}
    building_=deep_recognition::Candidate{};building_.members[0]=seed_;building_.count=1;
    building_.memberMask[seed_/64]|=uint64_t(1)<<(seed_%64);
    building_.supportMask=uint8_t(1U<<base.packets[seed_].press);
    member_=check_=0;compatible_=true;phase_=4;return;
  }
  if(phase_==4) {
    if(!base.packets[seed_].eligible || member_==base.packetCount) {phase_=5;return;}
    if(member_==seed_ || !base.packets[member_].eligible) {++member_;return;}
    if(!w.scores[member_][building_.members[check_]]) compatible_=false;
    if(++check_==building_.count) {
      if(compatible_) {
        building_.memberMask[member_/64]|=uint64_t(1)<<(member_%64);
        building_.members[building_.count++]=member_;
        building_.supportMask|=uint8_t(1U<<base.packets[member_].press);
      }
      ++member_;check_=0;compatible_=true;
    }return;
  }
  if(phase_==5) {
    if(base.packets[seed_].eligible && building_.supportMask==31) {
      bool duplicate=false;
      for(unsigned i=0;i<report_.familyCount;++i) {
        const auto& c=report_.families[i].members;
        if((c.memberMask[0]&building_.memberMask[0]) || (c.memberMask[1]&building_.memberMask[1])) {
          duplicate=true;
          if(c.memberMask[0]!=building_.memberMask[0] || c.memberMask[1]!=building_.memberMask[1]) report_.competing=true;
        } else {
          const auto& x=base.packets[c.members[0]];const auto& y=base.packets[seed_];
          if(x.period==y.period && x.radio==y.radio && alphabet(x,y)) report_.competing=true;
        }
      }
      if(!duplicate) {
        if(report_.familyCount==8) {fail(Status::BUDGET_EXHAUSTED,deep_recognition::CANDIDATE_CAP);return;}
        report_.families[report_.familyCount++].members=building_;
      }
    }
    ++seed_;phase_=3;return;
  }
  if(phase_==6) { // assignment and one positional member observation per unit
    if(family_==report_.familyCount) {a_=b_=0;phase_=8;return;}
    auto& f=report_.families[family_];
    if(cursor_==base.packets[f.members.members[0]].period) {++family_;cursor_=0;member_=0;return;}
    unsigned n=f.members.members[member_];report_.packetFamily[n]=int8_t(family_);
    int c=pulseClass(base.packets[n],w.classes[w.offsets[n]+cursor_]);
    if(c<0) positionAligned_=false;else positionMask_|=uint8_t(1U<<unsigned(c));
    positionSupport_|=uint8_t(1U<<base.packets[n].press);
    if(++member_==f.members.count) {member_=0;phase_=7;}return;
  }
  if(phase_==7) {
    auto& f=report_.families[family_];
    bool one=positionMask_ && !(positionMask_&(positionMask_-1));
    SectionKind kind=!positionAligned_ || positionSupport_!=31?SectionKind::UNALIGNED:one?SectionKind::STABLE:SectionKind::VARIABLE;
    if(kind==SectionKind::STABLE) ++f.stablePositions;
    else if(kind==SectionKind::VARIABLE) ++f.variablePositions;
    else ++f.unalignedPositions;
    if(!f.sectionCount || f.sections[f.sectionCount-1].kind!=kind) {
      if(f.sectionCount==32) {report_.sectionsTruncated=true;fail(Status::BUDGET_EXHAUSTED,deep_recognition::CANDIDATE_CAP);return;}
      auto& s=f.sections[f.sectionCount++];s.begin=cursor_;s.kind=kind;
    }
    auto& s=f.sections[f.sectionCount-1];s.end=cursor_+1;s.supportMask|=positionSupport_;s.observedClasses|=positionMask_;
    ++cursor_;positionMask_=positionSupport_=0;positionAligned_=true;phase_=6;return;
  }
  if(phase_==8) {
    if(a_==base.packetCount) {family_=member_=0;phase_=13;return;}
    const auto& x=base.packets[a_];const auto& y=base.packets[b_];
    if(x.reasons&deep_recognition::BAD_METADATA) {report_.rssiRank[a_]=0;++a_;b_=0;return;}
    if(!b_) report_.rssiRank[a_]=1;
    uint32_t fd=x.frequencyKHz>y.frequencyKHz?x.frequencyKHz-y.frequencyKHz:y.frequencyKHz-x.frequencyKHz;
    if(a_!=b_ && x.press==y.press && x.radio==y.radio && fd<=100 &&
       !(x.reasons&deep_recognition::BAD_METADATA) && !(y.reasons&deep_recognition::BAD_METADATA) &&
       (y.rssiTenths>x.rssiTenths || (y.rssiTenths==x.rssiTenths && b_<a_))) ++report_.rssiRank[a_];
    if(++b_==base.packetCount) {++a_;b_=0;}return;
  }
  if(phase_==13) {
    if(family_==report_.familyCount) {a_=b_=0;phase_=14;return;}
    auto& f=report_.families[family_];f.rssiRankSum+=report_.rssiRank[f.members.members[member_]];
    if(++member_==f.members.count) {f.meanRssiRankPermille=uint16_t(f.rssiRankSum*1000/f.members.count);member_=0;++family_;}
    return;
  }
  if(phase_==14) {
    if(a_==report_.familyCount) {press_=packet_=0;phase_=9;return;}
    auto& x=report_.families[a_];const auto& y=report_.families[b_];
    if(!b_) x.rssiRank=1;
    if(y.meanRssiRankPermille<x.meanRssiRankPermille || (y.meanRssiRankPermille==x.meanRssiRankPermille && b_<a_)) ++x.rssiRank;
    if(++b_==report_.familyCount) {++a_;b_=0;}return;
  }
  if(phase_==9) {
    if(press_==5) {left_=0;right_=1;row_=col_=0;phase_=10;return;}
    if(packet_==w.presses[press_].packets) {++press_;packet_=0;return;}
    unsigned n=0;for(unsigned p=0;p<press_;++p) n+=w.presses[p].packets;n+=packet_;
    int8_t f=report_.packetFamily[n];auto& seq=report_.sequences[press_];
    if(f<0) ++seq.foreignPackets;
    if(f>=0 && seq.count && seq.runs[seq.count-1].family==f) ++seq.runs[seq.count-1].count;
    else {auto& run=seq.runs[seq.count++];run.family=f;run.firstPacket=packet_;run.count=1;}
    ++packet_;return;
  }
  if(phase_==10) { // <=17x17 DP, one cell per work unit
    if(left_==4) {phase_=12;return;}
    const auto& l=report_.sequences[left_];const auto& r=report_.sequences[right_];
    if(!row_) {w_->dp[row_][col_]=uint16_t(col_*2);w_->trace[row_][col_]=3;}
    else if(!col_) {w_->dp[row_][col_]=uint16_t(row_*2);w_->trace[row_][col_]=2;}
    else {
      int x=l.runs[row_-1].family,y=r.runs[col_-1].family;
      uint16_t diag=uint16_t(w_->dp[row_-1][col_-1]+(x>=0 && x==y?0:4));
      uint16_t up=w_->dp[row_-1][col_]+2,side=w_->dp[row_][col_-1]+2;
      w_->dp[row_][col_]=diag;w_->trace[row_][col_]=1;
      if(up<diag || (up==diag && !(x>=0 && x==y))) {w_->dp[row_][col_]=up;w_->trace[row_][col_]=2;}
      if(side<w_->dp[row_][col_]) {w_->dp[row_][col_]=side;w_->trace[row_][col_]=3;}
    }
    if(++col_>r.count) {col_=0;if(++row_>l.count) {
      auto& pair=report_.sequencePairs[report_.sequencePairCount];pair.left=left_;pair.right=right_;
      pair.cost=w_->dp[l.count][r.count];row_=l.count;col_=r.count;phase_=11;
    }}return;
  }
  if(phase_==11) {
    auto& pair=report_.sequencePairs[report_.sequencePairCount];
    const auto& l=report_.sequences[left_];const auto& r=report_.sequences[right_];
    if(!row_ && !col_) {
      ++report_.sequencePairCount;if(++right_==5) {++left_;right_=left_+1;}
      row_=col_=0;phase_=10;return;
    }
    uint8_t t=w_->trace[row_][col_];
    if(t==1) {
      int a=l.runs[row_-1].family,b=r.runs[col_-1].family;
      if(a>=0 && a==b) ++pair.matched;else pair.knownConflict=true;
      --row_;--col_;
    } else if(t==2) {++pair.missingRight;if(l.runs[row_-1].family>=0) pair.knownConflict=true;--row_;}
    else {++pair.missingLeft;if(r.runs[col_-1].family>=0) pair.knownConflict=true;--col_;}
    return;
  }
  if(phase_==12) {
    report_.completeEvidence=base.fitPressMask==31 && report_.familyCount>0;
    bool conflict=false;
    for(unsigned i=0;i<report_.sequencePairCount;++i) {const auto& p=report_.sequencePairs[i];if(p.cost) report_.completeEvidence=false;if(p.knownConflict) conflict=true;}
    for(unsigned i=0;i<5;++i) if(report_.sequences[i].foreignPackets || !report_.sequences[i].count) report_.completeEvidence=false;
    report_.structure=report_.familyCount && base.fitPressMask==31?Verdict::CONSISTENT_STRUCTURE:Verdict::INSUFFICIENT;
    report_.sequence=conflict?Verdict::CONFLICTING:report_.completeEvidence?Verdict::CONSISTENT_STRUCTURE:Verdict::INSUFFICIENT;
    if(report_.competing) {report_.structure=Verdict::CONFLICTING;report_.reasons|=deep_recognition::COMPETING_FAMILIES;report_.completeEvidence=false;}
    report_.status=Status::COMPLETE;
  }
}
namespace {
struct Writer {
  deep_recognition::Sink sink;void* ctx;bool ok=true;
  Writer(deep_recognition::Sink s,void* c):sink(s),ctx(c) {}
  void out(const char* fmt,...) {
    if(!ok) return;
    char buf[512];va_list args;va_start(args,fmt);int n=std::vsnprintf(buf,sizeof(buf),fmt,args);va_end(args);
    ok=n>=0 && size_t(n)<sizeof(buf) && sink(ctx,buf,size_t(n));
  }
};
const char* sectionName(SectionKind k) {return k==SectionKind::STABLE?"STABLE":k==SectionKind::VARIABLE?"VARIABLE":"UNALIGNED";}
}
bool JsonSerializer::begin(const Engine& e,deep_recognition::Sink s,void* c) {
  if(active_) return false;
  engine_=&e;sink_=s;context_=c;stage_=index_=0;active_=ok_=s!=nullptr;return ok_;
}
bool JsonSerializer::step(uint16_t quota) {
  while(active_ && quota--) {
    const auto& r=engine_->report();const auto& b=engine_->baseReport();Writer w(sink_,context_);
    if(stage_==0) {
      w.out("{\"schema_version\":2,\"algorithm\":\"3B-2.0\",\"input_kind\":\"%s\",\"status\":\"%s\",\"structural_match\":\"%s\",\"ordered_sequence\":\"%s\",\"complete_evidence\":%s,",b.synthetic?"synthetic/labelled_corpus":"validated_v1",deep_recognition::statusName(r.status),deep_recognition::verdictName(r.structure),deep_recognition::verdictName(r.sequence),r.completeEvidence?"true":"false");
      w.out("\"evidence_key\":[\"%llu\",\"%u\",\"%llu\"],\"content_hash\":\"",(unsigned long long)b.evidence.key.bootId,b.evidence.key.session,(unsigned long long)b.evidence.key.revision);
      for(unsigned i=0;i<32;++i) w.out("%02x",b.evidence.contentHash[i]);
      w.out("\",\"work\":{\"total\":%u,\"legacy\":%u,\"limit\":%u,\"new_categories\":[",r.workUnits,b.workUnits,r.workLimit);
      for(unsigned i=0;i<5;++i) w.out("%s%u",i?",":"",r.workCategories[i]);
      w.out("]},\"competing_hypotheses\":%s,\"sections_truncated\":%s,\"reason_bits\":%u,\"families\":[",r.competing?"true":"false",r.sectionsTruncated?"true":"false",r.reasons);
      stage_=1;
    } else if(stage_==1) {
      if(index_<r.familyCount) {
        const auto& f=r.families[index_];
        w.out("%s{\"id\":%u,\"support_press_mask\":%u,\"coordinate\":\"PULSE_CLASS\",\"timing_mapping\":\"OBSERVED_PAIR_ENVELOPE_NO_BIT_MAPPING\",\"stable_positions\":%u,\"variable_positions\":%u,\"unaligned_positions\":%u,\"member_refs\":[",index_?",":"",index_,f.members.supportMask,f.stablePositions,f.variablePositions,f.unalignedPositions);
        for(unsigned j=0;j<f.members.count;++j) {const auto& p=b.packets[f.members.members[j]];w.out("%s[%u,%u]",j?",":"",p.press,p.packet);}
        w.out("],\"sections\":[");
        for(unsigned j=0;j<f.sectionCount;++j) {const auto& s=f.sections[j];w.out("%s{\"begin\":%u,\"end\":%u,\"kind\":\"%s\",\"support_mask\":%u,\"observed_class_mask\":%u}",j?",":"",s.begin,s.end,sectionName(s.kind),s.supportMask,s.observedClasses);}
        w.out("],\"field_boundary_hypotheses\":[");
        bool comma=false;
        for(unsigned j=0;j<f.sectionCount;++j) if(f.sections[j].kind==SectionKind::VARIABLE) {
          w.out("%s{\"begin\":%u,\"end\":%u,\"coordinate\":\"PULSE_CLASS\",\"meaning\":\"OBSERVED_VARIATION_ONLY\"}",comma?",":"",f.sections[j].begin,f.sections[j].end);comma=true;
        }
        w.out("],\"relative_rssi_rank\":%u,\"mean_local_rssi_rank_permille\":%u}",f.rssiRank,f.meanRssiRankPermille);++index_;
      } else {w.out("],\"packets\":[");index_=0;stage_=2;}
    } else if(stage_==2) {
      if(index_<b.packetCount) {
        const auto& p=b.packets[index_];
        w.out("%s{\"press\":%u,\"packet\":%u,\"family\":%d,\"rssi_rank\":%u,\"rssi_tenths_dbm\":%d,\"primary_eligible\":%s,\"quality_reason_bits\":%u,\"original_decision\":%u,\"original_base_valid\":%s,\"original_complete\":%s,",index_?",":"",p.press,p.packet,int(r.packetFamily[index_]),r.rssiRank[index_],p.rssiTenths,p.eligible?"true":"false",p.reasons&~(deep_recognition::NO_FIVE_PRESS_FAMILY|deep_recognition::NO_COMPATIBLE_PAIR),p.decision,p.baseValid?"true":"false",p.complete?"true":"false");
        w.out("\"pulses\":%u,\"canonical_pulses\":%u,\"repeat_count\":%u,\"radio\":%u,\"frequency_khz\":%u,\"analysis_reason\":\"%s\",\"timing_modes_us\":[",p.pulses,p.period,p.repeatCount,p.radio,p.frequencyKHz,r.packetFamily[index_]>=0?"FIVE_PRESS_STRUCTURAL_MEMBER":p.eligible?"UNALIGNED_OR_FOREIGN":"QUALITY_EXCLUDED");
        for(unsigned s=0;s<2;++s) {w.out("%s[",s?",":"");for(unsigned k=0;k<4;++k) w.out("%s%u",k?",":"",p.modes[s][k]);w.out("]");}
        w.out("],\"alignment_sections\":[");
        if(r.packetFamily[index_]<0) w.out("{\"begin\":0,\"end\":%u,\"kind\":\"UNALIGNED\",\"coordinate\":\"PULSE_CLASS\",\"support_mask\":%u}",p.pulses,1U<<p.press);
        w.out("]}");++index_;
      } else {w.out("],\"sequences\":[");stage_=3;index_=0;}
    } else if(stage_==3) {
      const auto& s=r.sequences[index_];w.out("%s{\"press\":%u,\"foreign_packets\":%u,\"runs\":[",index_?",":"",index_,s.foreignPackets);
      for(unsigned i=0;i<s.count;++i) {const auto& run=s.runs[i];w.out("%s{\"family\":%d,\"first_packet\":%u,\"count\":%u}",i?",":"",int(run.family),run.firstPacket,run.count);}
      w.out("]}");if(++index_==5) {w.out("],\"sequence_pairs\":[");stage_=4;index_=0;}
    } else if(stage_==4) {
      if(index_<r.sequencePairCount) {
        const auto& p=r.sequencePairs[index_];w.out("%s{\"left\":%u,\"right\":%u,\"cost\":%u,\"matched_runs\":%u,\"missing_left\":%u,\"missing_right\":%u,\"known_conflict\":%s}",index_?",":"",p.left,p.right,p.cost,p.matched,p.missingLeft,p.missingRight,p.knownConflict?"true":"false");++index_;
      } else {
        bool variable=false;for(unsigned i=0;i<r.familyCount;++i) if(r.families[i].variablePositions) variable=true;
        w.out("],\"code_behavior\":\"%s\",\"replay\":\"%s\",\"rolling_code\":\"NOT_PROVEN\",\"transmitter_identity\":\"NOT_PROVEN\",\"command_identity\":\"NOT_PROVEN\",\"physical_replay\":\"NOT_PROVEN\",\"physical_validation\":\"NOT_RUN\",\"tx_authorized\":false,",r.status==Status::COMPLETE && r.familyCount?(variable?"VARIABLE_POSITIONS_OBSERVED":"FIXED_PATTERN_OBSERVED"):"NOT_ASSESSABLE",r.status==Status::COMPLETE && r.completeEvidence && !variable && r.structure==Verdict::CONSISTENT_STRUCTURE && r.sequence==Verdict::CONSISTENT_STRUCTURE?"OFFLINE_CANDIDATE":"BLOCKED");
        w.out("\"rssi_reference\":\"within_press_radio_and_100khz_frequency_distance_no_noise_floor\",\"policy\":{\"stable_prefix_pulses\":8,\"pair_envelope_tolerance_percent\":10,\"mode_coverage_permille\":1000,\"sequence_gap_cost\":2,\"sequence_substitution_cost\":4,\"maximum_sections_per_family\":32},");
        w.out("\"limitations\":[\"timing_family_is_not_identity\",\"no_symbol_or_bit_semantics\",\"pair_envelope_policy_not_universal_decoder\",\"rssi_is_relative_not_snr\",\"no_rf218_physical_waveform_validation\"]}\n");active_=false;
      }
    }
    if(!w.ok) {ok_=false;active_=false;}
  }
  return ok_;
}
bool json(const Engine& e,deep_recognition::Sink sink,void* context) {
  JsonSerializer writer;if(!writer.begin(e,sink,context)) return false;
  while(!writer.done()) if(!writer.step()) return false;
  return writer.ok();
}
}
