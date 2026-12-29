#include "deep_pattern.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <new>

namespace deep_pattern {
namespace {
uint32_t magnitude(int16_t pulse) { return pulse < 0 ? -static_cast<int32_t>(pulse) : pulse; }
uint8_t percent(uint32_t n, uint32_t d) { return d ? static_cast<uint8_t>(n * 100U / d) : 0; }
bool sameSign(int16_t a, int16_t b) { return (a < 0) == (b < 0); }
}
bool Engine::begin(uint32_t id, uint16_t count, uint32_t workLimit) {
  if (!count || count > kDeepAnalyzerMaxSamples || !workLimit || workLimit > MaxWork) return false;
  report_.~Report();
  new (&report_) Report;
  report_.sessionId = id; report_.inputCount = count;
  workLimit_ = workLimit; phase_ = Phase::AWAIT_INPUT;
  sample_ = 0; cursor_ = 0; bin_ = 0; clusterEnd_ = 0; clusterCount_ = clusterSum_ = 0;
  pairA_ = 0; pairB_ = 1; groupSample_ = sectionGroup_ = 0; sectionInitialized_ = false;
  return true;
}
bool Engine::seal() {
  if (phase_ != Phase::AWAIT_INPUT || !report_.inputCount) return false;
  for (uint16_t i = 0; i < report_.inputCount; ++i) {
    const auto& m = report_.metadata[i];
    if (!m.pulseCount || m.pulseCount > kDeepAnalyzerMaxPulses ||
        !std::isfinite(m.frequencyMHz) || m.frequencyMHz <= 0 || !std::isfinite(m.rssiDbm) ||
        m.radioId < 1 || m.radioId > 2 ||
        (m.decision != ProtocolEngineDecisionState::UNKNOWN && m.decision != ProtocolEngineDecisionState::AMBIGUOUS)) return false;
  }
  std::memset(histogram_, 0, sizeof histogram_);
  phase_ = Phase::HISTOGRAM;
  return true;
}
bool Engine::frequenciesCompatible(const DeepAnalyzerMetadata& a, const DeepAnalyzerMetadata& b) {
  // Same 100 MHz band AND <=100 kHz separation. In particular 433/868 never mix.
  return a.radioId == b.radioId && std::isfinite(a.frequencyMHz) && std::isfinite(b.frequencyMHz) &&
      a.frequencyMHz > 0 && b.frequencyMHz > 0 && a.frequencyMHz < 10000 && b.frequencyMHz < 10000 &&
      static_cast<unsigned>(a.frequencyMHz / 100) == static_cast<unsigned>(b.frequencyMHz / 100) &&
      std::fabs(a.frequencyMHz - b.frequencyMHz) <= 0.10001F;
}
uint32_t Engine::normalized(uint8_t sample, uint16_t index) const {
  const uint32_t base = report_.features[sample].baseUs;
  const uint32_t n = base ? magnitude(raw_[sample][index]) * 1024U / base : 0;
  return n;
}
uint8_t Engine::closeness(uint8_t a, uint16_t ai, uint8_t b, uint16_t bi) const {
  if (!sameSign(raw_[a][ai], raw_[b][bi])) return 0;
  const uint32_t x = normalized(a, ai), y = normalized(b, bi);
  const uint32_t hi = std::max(x,y), lo = std::min(x,y);
  if (!hi) return 0;
  const uint32_t error = (hi - lo) * 100U / hi;
  return error <= 20 ? 100 : error >= 60 ? 0 : static_cast<uint8_t>((60 - error) * 100 / 40);
}
bool Engine::stable(uint8_t a, uint16_t ai, uint8_t b, uint16_t bi) const { return closeness(a,ai,b,bi) == 100; }
void Engine::nextSample() {
  ++report_.processedCount;
  if (++sample_ == report_.inputCount) {
    phase_ = report_.inputCount > 1 ? Phase::PAIRS : Phase::GROUPS;
    resetPair(); return;
  }
  cursor_ = 0; bin_ = clusterEnd_ = 0; clusterCount_ = clusterSum_ = 0;
  std::memset(histogram_,0,sizeof histogram_);
  phase_ = Phase::HISTOGRAM;
}
void Engine::resetPair() {
  shift_ = -2; comparePosition_ = 0; scoreSum_ = signs_ = matches_ = 0;
  bestScore_ = secondScore_ = -1; bestShift_ = 0;
  bestCoverage_ = bestPolarity_ = bestMatches_ = 0; bestCompared_ = 0;
}
void Engine::nextPair() {
  ++report_.pairCount;
  if (++pairB_ >= report_.inputCount) { ++pairA_; pairB_ = pairA_ + 1; }
  if (pairB_ >= report_.inputCount) phase_ = Phase::GROUPS;
  resetPair();
}
const Pair& Engine::pairFor(uint8_t a, uint8_t b) const {
  if (a > b) std::swap(a,b);
  const uint16_t index = a * (2 * report_.inputCount - a - 1) / 2 + b - a - 1;
  return report_.pairs[index];
}
void Engine::step(uint16_t budget) {
  // Clamp external callers too. One iteration has bounded work (<=16 members).
  budget = std::min(budget, SliceWork);
  while (budget-- && phase_ != Phase::DONE && phase_ != Phase::AWAIT_INPUT) {
    if (++report_.workUnits > workLimit_) {
      report_.budgetExhausted = true; phase_ = Phase::DONE; return;
    }
    if (phase_ == Phase::HISTOGRAM) {
      const uint32_t v = magnitude(raw_[sample_][cursor_++]);
      if (!v) { report_.invalidInput = true; phase_ = Phase::DONE; return; }
      ++histogram_[(v + 8) / 16];
      if (cursor_ == report_.metadata[sample_].pulseCount) { phase_ = Phase::MODES; bin_ = 0; }
    } else if (phase_ == Phase::MODES) {
      auto& f = report_.features[sample_];
      if (bin_ <= 2048) {
        if (!clusterCount_ && histogram_[bin_]) clusterEnd_ = std::min<uint16_t>(2048, bin_ + std::max<uint16_t>(1, bin_ / 5));
        if (histogram_[bin_]) { clusterCount_ += histogram_[bin_]; clusterSum_ += uint32_t(histogram_[bin_]) * std::max<uint16_t>(1, bin_ * 16); }
        if (clusterCount_ && (bin_ >= clusterEnd_ || bin_ == 2048)) {
          // Keep the four most populated clusters, with deterministic duration tie-break.
          const uint16_t value = clusterSum_ / clusterCount_;
          const uint16_t minimum = std::max<uint16_t>(2, report_.metadata[sample_].pulseCount / 20);
          if (clusterCount_ >= minimum) {
            uint8_t pos = f.modeCount;
            if (pos < 4) ++f.modeCount;
            else { pos = 0; for (uint8_t j=1;j<4;++j) if (f.modeCounts[j] < f.modeCounts[pos]) pos=j; }
            if (pos < 4 && (f.modeCounts[pos] == 0 || clusterCount_ > f.modeCounts[pos])) {
              f.modesUs[pos] = value; f.modeCounts[pos] = clusterCount_;
            }
          }
          clusterCount_ = clusterSum_ = 0;
        }
        ++bin_;
      } else {
        for (uint8_t i=0;i<f.modeCount;++i) for (uint8_t j=i+1;j<f.modeCount;++j)
          if (f.modesUs[j] < f.modesUs[i]) { std::swap(f.modesUs[j],f.modesUs[i]); std::swap(f.modeCounts[j],f.modeCounts[i]); }
        f.baseUs = f.modeCount ? f.modesUs[0] : 0;
        if (f.modeCount > 1 && f.baseUs) f.shortLongRatio1000 = uint32_t(f.modesUs[1])*1000/f.baseUs;
        f.effectiveCount = report_.metadata[sample_].pulseCount;
        period_ = 1; repeatPosition_ = 1; repeatMatches_ = 0;
        if (!f.baseUs) nextSample(); else phase_ = Phase::REPEAT;
      }
    } else if (phase_ == Phase::REPEAT) {
      auto& f = report_.features[sample_];
      const uint16_t n = report_.metadata[sample_].pulseCount;
      if (period_ > n/2) { nextSample(); continue; }
      if (stable(sample_, repeatPosition_ % period_, sample_, repeatPosition_)) ++repeatMatches_;
      ++repeatPosition_;
      const uint16_t compared = repeatPosition_ - period_;
      // Reject early once >5% of the entire suffix mismatches (conservative).
      const bool failed = (compared - repeatMatches_) * 100U > uint32_t(n-period_) * 5U;
      if (failed || repeatPosition_ == n) {
        const bool covered = uint32_t(n/period_) * period_ * 100U >= uint32_t(n)*95U;
        if (!failed && covered) {
          f.repeatPeriod = period_; f.repeatCount = n / period_;
          f.repeatAgreement = percent(repeatMatches_, n-period_);
          f.timingPeriodOnly = period_ < 24 || f.modeCount < 2;
          // Reduction is only a view on an already fully checked private copy.
          if (!f.timingPeriodOnly && f.repeatAgreement == 100) f.effectiveCount = period_;
          nextSample();
        } else { ++period_; repeatPosition_ = period_; repeatMatches_ = 0; }
      }
    } else if (phase_ == Phase::PAIRS) {
      Pair& pair = report_.pairs[report_.pairCount]; pair.a = pairA_; pair.b = pairB_;
      const auto& a = report_.features[pairA_]; const auto& b = report_.features[pairB_];
      if (!frequenciesCompatible(report_.metadata[pairA_], report_.metadata[pairB_])) {
        pair.status = PairStatus::INCOMPATIBLE; nextPair(); continue;
      }
      if (!a.baseUs || !b.baseUs || a.effectiveCount < 24 || b.effectiveCount < 24) {
        pair.status = PairStatus::INSUFFICIENT; nextPair(); continue;
      }
      if (uint32_t(std::max(a.baseUs,b.baseUs))*100 > uint32_t(std::min(a.baseUs,b.baseUs))*125) {
        pair.status = PairStatus::POOR_ALIGNMENT; nextPair(); continue;
      }
      const uint16_t sa = shift_ < 0 ? -shift_ : 0, sb = shift_ > 0 ? shift_ : 0;
      const uint16_t count = std::min<uint16_t>(a.effectiveCount-sa, b.effectiveCount-sb);
      const uint16_t ai = sa+comparePosition_, bi = sb+comparePosition_;
      const uint8_t close = closeness(pairA_,ai,pairB_,bi);
      scoreSum_ += close; matches_ += close == 100; signs_ += sameSign(raw_[pairA_][ai],raw_[pairB_][bi]);
      if (++comparePosition_ == count) {
        const uint16_t length = std::max(a.effectiveCount,b.effectiveCount);
        const int score = scoreSum_ / length;
        if (score > bestScore_ || (score == bestScore_ && std::abs(shift_) < std::abs(bestShift_))) {
          secondScore_ = bestScore_; bestScore_ = score; bestShift_ = shift_;
          bestCoverage_ = percent(count,length); bestPolarity_ = percent(signs_,count);
          bestMatches_ = percent(matches_,count); bestCompared_ = count;
        } else secondScore_ = std::max(secondScore_,score);
        if (++shift_ > 2) {
          pair.score = bestScore_; pair.shift = bestShift_; pair.coverage = bestCoverage_;
          pair.polarity = bestPolarity_; pair.timingAgreement = bestMatches_; pair.compared = bestCompared_;
          pair.margin = bestScore_ - secondScore_;
          const bool geometry = pair.coverage >= 90 && pair.polarity >= 95 && pair.compared >= 24;
          pair.status = !geometry || pair.score < 75 ? PairStatus::POOR_ALIGNMENT :
                        pair.margin < 3 ? PairStatus::UNCERTAIN : PairStatus::ALIGNED;
          pair.groupCompatible = pair.status == PairStatus::ALIGNED && pair.score >= 92 && pair.timingAgreement >= 85;
          nextPair();
        } else { comparePosition_ = 0; scoreSum_ = signs_ = matches_ = 0; }
      }
    } else if (phase_ == Phase::GROUPS) {
      int target = -1;
      for (uint8_t g=0;g<report_.groupCount && target<0;++g) {
        bool compatible = true;
        for (uint8_t m=0;m<groupSample_;++m)
          if ((report_.groups[g].members & (1U<<m)) && !pairFor(m,groupSample_).groupCompatible) compatible=false;
        if (compatible) target=g;
      }
      if (target<0) { target=report_.groupCount++; report_.groups[target].representative=groupSample_; }
      auto& group = report_.groups[target];
      for (uint8_t m=0;m<groupSample_;++m)
        if (group.members & (1U<<m)) group.minScore=std::min(group.minScore,pairFor(m,groupSample_).score);
      group.members |= 1U<<groupSample_; ++group.count;
      if (++groupSample_ == report_.inputCount) phase_=Phase::SECTIONS;
    } else if (phase_ == Phase::SECTIONS) {
      auto& g = report_.groups[sectionGroup_]; const uint8_t ref = g.representative;
      if (!sectionInitialized_) {
        if (g.count < 2) { g.sectionStatus=SectionStatus::INSUFFICIENT; }
        else {
          g.sectionStatus=SectionStatus::AVAILABLE;
          sectionPosition_=0; sectionEnd_=report_.features[ref].effectiveCount;
          for (uint8_t m=ref+1;m<report_.inputCount;++m) if (g.members & (1U<<m)) {
            const auto& p=pairFor(ref,m);
            if (p.status!=PairStatus::ALIGNED) { g.sectionStatus=SectionStatus::UNRELIABLE; break; }
            const uint16_t sa=p.shift<0?-p.shift:0, sb=p.shift>0?p.shift:0;
            sectionPosition_=std::max(sectionPosition_,sa);
            sectionEnd_=std::min<uint16_t>(sectionEnd_,sa+std::min<uint16_t>(report_.features[ref].effectiveCount-sa,report_.features[m].effectiveCount-sb));
          }
        }
        sectionInitialized_=true;
      }
      if (g.sectionStatus==SectionStatus::AVAILABLE && sectionPosition_<sectionEnd_) {
        bool isStable=true;
        for (uint8_t m=ref+1;m<report_.inputCount;++m) if (g.members & (1U<<m)) {
          const int mapped=int(sectionPosition_)+pairFor(ref,m).shift;
          if (mapped<0 || mapped>=report_.features[m].effectiveCount || !stable(ref,sectionPosition_,m,mapped)) isStable=false;
        }
        if (!g.sectionCount || g.sections[g.sectionCount-1].stable!=isStable) {
          if (g.sectionCount==MaxSections) { g.sectionCount=0; g.sectionStatus=SectionStatus::TOO_FRAGMENTED; }
          else { auto& s=g.sections[g.sectionCount++]; s.begin=sectionPosition_; s.end=sectionPosition_+1; s.stable=isStable; }
        } else g.sections[g.sectionCount-1].end=sectionPosition_+1;
        ++sectionPosition_;
      } else {
        sectionInitialized_=false;
        if (++sectionGroup_==report_.groupCount) { report_.complete=true; phase_=Phase::DONE; }
      }
    }
  }
}
const char* pairStatusName(PairStatus s) {
  switch(s) {
    case PairStatus::INCOMPATIBLE:return "incompatible_radio_or_frequency";
    case PairStatus::INSUFFICIENT:return "insufficient_evidence";
    case PairStatus::POOR_ALIGNMENT:return "poor_alignment";
    case PairStatus::UNCERTAIN:return "uncertain_alignment";
    case PairStatus::ALIGNED:return "aligned";
  } return "unknown";
}
const char* sectionStatusName(SectionStatus s) {
  switch(s) {
    case SectionStatus::INSUFFICIENT:return "insufficient_samples";
    case SectionStatus::UNRELIABLE:return "unreliable_alignment";
    case SectionStatus::TOO_FRAGMENTED:return "too_fragmented";
    case SectionStatus::AVAILABLE:return "available";
  } return "unknown";
}
static_assert(sizeof(Engine) <= 90*1024, "Analysis workspace must stay bounded");
}
