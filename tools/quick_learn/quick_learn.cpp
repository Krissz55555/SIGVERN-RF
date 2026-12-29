#include "quick_learn.h"
#include <sstream>
#include <algorithm>
namespace quick_learn {
const char* name(Verdict v) {
 switch(v) {
 case Verdict::RAW_CANDIDATE:return "RAW_CANDIDATE";
 case Verdict::DEEP_RECOMMENDED:return "DEEP_RECOMMENDED";
 case Verdict::CAPTURE_RETRY:return "CAPTURE_RETRY";
 case Verdict::KNOWN_PROTOCOL:return "KNOWN_PROTOCOL";
 default:return "INCONCLUSIVE";
 }
}
const char* name(State s) {
 switch(s) {
 case State::IDLE:return "IDLE";case State::READY1:return "READY1";case State::ARM1:return "ARM1";
 case State::REVIEW1:return "REVIEW1";case State::READY2:return "READY2";
 case State::ARM2:return "ARM2";case State::REVIEW2:return "REVIEW2";
 case State::COMPLETE:return "COMPLETE";default:return "CANCELLED";
 }
}
static bool usable(const Capture& c) {
 if (!c.valid || !c.complete || c.qualityFlags || !c.frequencyHz || !c.radio ||
     c.raw.size()<SigvernRawMatch::kMinimumUsefulPulses ||
     c.raw.size()>SigvernRawMatch::kMaxPatternPulses) return false;
 for(auto p:c.raw) if(!p || p==INT16_MIN) return false;
 return true;
}
Assessment assess(const Capture& a,const Capture& b) {
 Assessment r;
 // Preserve the original matcher diagnostics even for rejected evidence.
 int16_t pa[512]={},pb[512]={};
 if(a.raw.size()<=65535 && b.raw.size()<=65535) {
  r.prepared[0]=SigvernRawMatch::prepare(a.raw.data(),static_cast<uint16_t>(a.raw.size()),pa,512);
  r.prepared[1]=SigvernRawMatch::prepare(b.raw.data(),static_cast<uint16_t>(b.raw.size()),pb,512);
  r.matcher=SigvernRawMatch::comparePrepared(pa,r.prepared[0].pulseCount,pb,r.prepared[1].pulseCount);
 }
 if(a.owner==Owner::AMBIGUOUS || b.owner==Owner::AMBIGUOUS) {
  r.reason="V2_AMBIGUOUS_NO_ACTION";return r;
 }
 if(a.owner==Owner::KNOWN || b.owner==Owner::KNOWN) {
  r.verdict=Verdict::KNOWN_PROTOCOL;r.reason="V2_OWNS_KNOWN";return r;
 }
 if(!usable(a)||!usable(b) ||
    r.prepared[0].pulseCount<SigvernRawMatch::kMinimumUsefulPulses ||
    r.prepared[1].pulseCount<SigvernRawMatch::kMinimumUsefulPulses) {
  r.verdict=Verdict::CAPTURE_RETRY;r.reason="INVALID_INCOMPLETE_OR_UNBOUNDED_CAPTURE";return r;
 }
 r.deepRecommended=true;
 if(a.radio!=b.radio || a.frequencyHz!=b.frequencyHz) {
  r.reason="RF_SOURCE_CHANGED";return r;
 }
 // Conservative extra diagnostic, never a replacement matcher threshold:
 // aligned normalized positions with >25% duration change are content-change
 // suspects. Different prepared lengths/polarities leave content unresolved.
 const auto n=r.prepared[0].pulseCount;
 r.contentComparable=n>=12 && n==r.prepared[1].pulseCount;
 for(uint16_t i=0;r.contentComparable && i<n;++i)
  if((pa[i]<0)!=(pb[i]<0)) r.contentComparable=false;
 if(r.contentComparable) for(uint16_t i=0;i<n;++i) {
  int x=pa[i]<0?-int(pa[i]):pa[i], y=pb[i]<0?-int(pb[i]):pb[i];
  if(std::abs(x-y)*100>std::max(x,y)*25) ++r.changedPulses;
 }
 // Repeat reduction must not hide variation later in either burst. Check
 // all normalized pulses against that sample's prepared period as a separate
 // conservative diagnostic, without changing matcher output.
 bool repeatUncertain=false;
 for(unsigned sample=0;sample<2;++sample) {
  const auto& c=sample?b:a;
  const auto& prep=r.prepared[sample];
  if(!prep.repeatReduced || !prep.pulseCount)continue;
  int16_t normalized[512]={};
  const auto count=SigvernRawMatch::normalize(c.raw.data(),static_cast<uint16_t>(c.raw.size()),normalized,512);
  const auto* reference=sample?pb:pa;
  for(uint16_t i=prep.pulseCount;i<count;++i) {
   const int x=reference[i%prep.pulseCount],y=normalized[i];
   const int ax=std::abs(x),ay=std::abs(y);
   if((x<0)!=(y<0) || std::abs(ax-ay)*100>std::max(ax,ay)*25)repeatUncertain=true;
  }
 }
 if(!r.matcher.matched || r.changedPulses || repeatUncertain) {
  r.verdict=Verdict::DEEP_RECOMMENDED;
  r.reason=r.changedPulses?"CONTENT_CHANGE_SUSPECTED":repeatUncertain?"BURST_REPEAT_VARIATION_SUSPECTED":"RX_MATCH_DIFFERENT";
 } else if(!r.contentComparable) r.reason="CONTENT_COMPARISON_UNCERTAIN";
 else {
  r.verdict=Verdict::RAW_CANDIDATE;r.reason="TWO_CAPTURE_RX_CANDIDATE_ONLY";
  r.deepRecommended=false;
 }
 return r;
}
bool Session::clock(uint64_t now) {if(now<lastMs_)return false;lastMs_=now;return true;}
bool Session::armed() const {return state_==State::ARM1||state_==State::ARM2;}
unsigned Session::index() const {return state_==State::ARM1||state_==State::REVIEW1?0:1;}
bool Session::start(uint64_t now,uint32_t timeout) {
 if(state_!=State::IDLE||!timeout||timeout>60000||!clock(now))return false;
 timeoutMs_=timeout;state_=State::READY1;return true;
}
bool Session::arm(uint64_t now,bool attested) {
 if(!attested || (state_!=State::READY1 && state_!=State::READY2))return false;
 if(state_==State::READY2 && now<=presses_[0].closedMs)return false;
 if(!clock(now))return false;
 const unsigned i=state_==State::READY1?0:1;
 presses_[i].armedMs=now;state_=i?State::ARM2:State::ARM1;return true;
}
bool Session::tick(uint64_t now) {
 if(!clock(now))return false;
 if(armed() && now-presses_[index()].armedMs>=timeoutMs_) {
  auto& p=presses_[index()];p.closedMs=now;p.timedOut=true;
  state_=index()?State::REVIEW2:State::REVIEW1;
 }
 return true;
}
bool Session::observe(const Capture& c,uint64_t now) {
 if(!tick(now)||!armed())return false;
 auto& p=presses_[index()];
 if(c.finalizedMs<p.armedMs || c.finalizedMs>now)return false;
 // Explicit bounded retention; fail closed and report any omitted packet.
 if(p.packets.size()>=16 || c.raw.size()>1024) {
  p.overflow=true;++p.droppedPackets;return false;
 }
 p.packets.push_back(c);return true;
}
bool Session::finish(uint64_t now) {
 if(!tick(now)||!armed())return false;
 auto i=index();presses_[i].closedMs=now;state_=i?State::REVIEW2:State::REVIEW1;return true;
}
bool Session::approve(uint64_t now) {
 if((state_!=State::REVIEW1&&state_!=State::REVIEW2)||!clock(now))return false;
 unsigned i=index();presses_[i].approved=true;
 if(!i) {state_=State::READY2;return true;}
 state_=State::COMPLETE;
 // Never cherry-pick one favorable packet out of a multi-packet press.
 const auto& a=presses_[0];const auto& b=presses_[1];
 if(a.overflow||b.overflow||a.packets.empty()||b.packets.empty()) {
  result_.verdict=Verdict::CAPTURE_RETRY;result_.reason="MISSING_OR_OVERFLOW_EVIDENCE";
 } else {
  result_=assess(a.packets.front(),b.packets.front());
  // Any V2 ownership observed in either window blocks a RAW candidate.
  for(const auto* p:{&a,&b}) for(const auto& c:p->packets) {
   if(c.owner==Owner::AMBIGUOUS) {result_=Assessment();result_.reason="V2_AMBIGUOUS_NO_ACTION";return true;}
  }
  for(const auto* p:{&a,&b}) for(const auto& c:p->packets) {
   if(c.owner==Owner::KNOWN) {result_.verdict=Verdict::KNOWN_PROTOCOL;result_.reason="V2_OWNS_KNOWN";result_.deepRecommended=false;return true;}
  }
  for(const auto* p:{&a,&b}) for(const auto& c:p->packets) {
   if(!usable(c)) {result_.verdict=Verdict::CAPTURE_RETRY;result_.reason="REJECTED_PACKET_RETAINED";result_.deepRecommended=false;return true;}
   if(c.radio!=a.packets.front().radio||c.frequencyHz!=a.packets.front().frequencyHz) {
    result_.verdict=Verdict::INCONCLUSIVE;result_.reason="RF_SOURCE_CHANGED";result_.deepRecommended=true;return true;
   }
  }
  // All cross-window pairs must support the candidate; repeats are still
  // packets inside one press. No favorable-reference selection.
  for(const auto& x:a.packets) for(const auto& y:b.packets) {
   const auto next=assess(x,y);
   if(next.verdict==Verdict::DEEP_RECOMMENDED) {
    result_.verdict=next.verdict;result_.reason="PACKET_PAIR_DEEP_RECOMMENDED";
    result_.deepRecommended=true;
   } else if(next.verdict!=Verdict::RAW_CANDIDATE &&
             result_.verdict==Verdict::RAW_CANDIDATE) {
    result_.verdict=Verdict::INCONCLUSIVE;result_.reason="PACKET_PAIR_UNCERTAIN";
    result_.deepRecommended=true;
   }
  }
 }
 return true;
}
bool Session::cancel(uint64_t now) {
 if(state_==State::COMPLETE||state_==State::CANCELLED||!clock(now))return false;
 if(armed())presses_[index()].closedMs=now;
 state_=State::CANCELLED;return true;
}
static void quoted(std::ostream& s,const std::string& t) {
 s<<'"';const char* hex="0123456789abcdef";
 for(unsigned char c:t) {if(c=='"'||c=='\\')s<<'\\'<<char(c);else if(c<32)s<<"\\u00"<<hex[c>>4]<<hex[c&15];else s<<char(c);}s<<'"';
}
std::string Session::json() const {
 std::ostringstream s;s<<"{\"schema\":\"SIGVERN-QUICK-LEARN-1\",\"mode\":\"HOST_SHADOW\",\"state\":\""<<name(state_)<<"\",\"assessment\":{\"verdict\":\""<<name(result_.verdict)<<"\",\"reason\":";
 quoted(s,result_.reason);s<<",\"matcher_matched\":"<<(result_.matcher.matched?"true":"false")<<",\"similarity\":"<<unsigned(result_.matcher.similarity)<<",\"timing_similarity\":"<<unsigned(result_.matcher.timingSimilarity)<<",\"count_similarity\":"<<unsigned(result_.matcher.countSimilarity)<<",\"sign_agreement\":"<<unsigned(result_.matcher.signAgreement)<<",\"compared_pulses\":"<<result_.matcher.comparedPulses<<",\"content_comparable\":"<<(result_.contentComparable?"true":"false")<<",\"changed_pulses\":"<<result_.changedPulses<<",\"deep_recommended\":"<<(result_.deepRecommended?"true":"false")<<",\"fixed_code_proven\":false,\"rolling_code_proven\":false,\"rx_verified\":false,\"tx_authorized\":false,\"prepared\":[";
 for(unsigned i=0;i<2;++i) {if(i)s<<',';s<<"{\"count\":"<<result_.prepared[i].pulseCount<<",\"repeat_reduced\":"<<(result_.prepared[i].repeatReduced?"true":"false")<<'}';}
 s<<"]},\"presses\":[";
 for(unsigned i=0;i<2;++i) {if(i)s<<',';const auto& p=presses_[i];
 s<<"{\"armed_ms\":"<<p.armedMs<<",\"closed_ms\":"<<p.closedMs<<",\"approved\":"<<(p.approved?"true":"false")<<",\"timeout\":"<<(p.timedOut?"true":"false")<<",\"overflow\":"<<(p.overflow?"true":"false")<<",\"dropped_packets\":"<<p.droppedPackets<<",\"packets\":[";
 for(size_t j=0;j<p.packets.size();++j) {if(j)s<<',';const auto& c=p.packets[j];s<<"{\"radio\":"<<unsigned(c.radio)<<",\"frequency_hz\":"<<c.frequencyHz<<",\"quality_flags\":"<<c.qualityFlags<<",\"valid\":"<<(c.valid?"true":"false")<<",\"complete\":"<<(c.complete?"true":"false")<<",\"owner\":"<<unsigned(c.owner)<<",\"finalized_ms\":"<<c.finalizedMs<<",\"rejection\":";quoted(s,c.rejection);s<<",\"finalize_reason\":";quoted(s,c.finalizeReason);s<<",\"raw\":[";for(size_t k=0;k<c.raw.size();++k){if(k)s<<',';s<<c.raw[k];}s<<"]}";}
 s<<"]}";}
 s<<"],\"raw_save_candidate\":"<<(state_==State::COMPLETE && result_.verdict==Verdict::RAW_CANDIDATE?"true":"false");
 s<<",\"matcher_scope\":\"FIRST_PACKET_PAIR\",\"pair_diagnostics\":[";
 bool comma=false;
 if(state_==State::COMPLETE) for(size_t i=0;i<presses_[0].packets.size();++i)
  for(size_t j=0;j<presses_[1].packets.size();++j) {
   const auto r=assess(presses_[0].packets[i],presses_[1].packets[j]);
   if(comma)s<<',';
   comma=true;
   s<<"{\"packet1\":"<<i<<",\"packet2\":"<<j<<",\"verdict\":\""<<name(r.verdict)<<"\",\"matched\":"<<(r.matcher.matched?"true":"false")<<",\"similarity\":"<<unsigned(r.matcher.similarity)<<",\"timing_similarity\":"<<unsigned(r.matcher.timingSimilarity)<<",\"count_similarity\":"<<unsigned(r.matcher.countSimilarity)<<",\"sign_agreement\":"<<unsigned(r.matcher.signAgreement)<<",\"compared_pulses\":"<<r.matcher.comparedPulses<<",\"content_comparable\":"<<(r.contentComparable?"true":"false")<<",\"changed_pulses\":"<<r.changedPulses<<",\"reason\":";
   quoted(s,r.reason);s<<'}';
  }
 s<<"]}";return s.str();
}
}

