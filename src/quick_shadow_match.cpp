#include "quick_shadow_match.h"
#include <limits.h>
namespace quick_shadow {
namespace {
uint32_t mag(int16_t x){return x<0?uint32_t(-int32_t(x)):uint32_t(x);}
uint8_t score(uint32_t a,uint32_t b){if(!a||!b)return 0;uint32_t m=a>b?a:b,d=a>b?a-b:b-a;return uint8_t(100-d*100/m);}
}
void PrepareJob::begin(const int16_t* raw,uint16_t n,Prepared& out){
 raw_=raw;input_=n;out_=&out;pos_=0;phase_=0;out.normalized=0;out.count=0;
 out.reduced=false;out.invalidPulse=false;period_=16;
}
bool PrepareJob::step(){
 auto& o=*out_;
 if(phase_==3)return true;
 if(phase_==0){
  if(pos_==input_){o.count=o.normalized;phase_=1;return false;}
  const int16_t v=raw_[pos_++];
  if(!v||v==INT16_MIN)o.invalidPulse=true;
  if(!v)return false;
  if(o.normalized && (v<0)==(o.pulse[o.normalized-1]<0)){
   int32_t n=int32_t(o.pulse[o.normalized-1])+v;
   if(n>INT16_MAX)n=INT16_MAX;
   if(n<INT16_MIN+1)n=INT16_MIN+1;
   o.pulse[o.normalized-1]=int16_t(n);return false;
  }
  if(o.normalized==512){o.count=512;phase_=1;return false;}
  o.pulse[o.normalized++]=v;return false;
 }
 if(phase_==1){
  if(period_>o.normalized/2 || period_>256){phase_=3;return true;}
  blocks_=o.normalized/period_;if(blocks_>5)blocks_=5;
  block_=1;k_=0;sum_=0;signs_=0;timingSum_=0;worstTiming_=100;worstSign_=100;phase_=2;return false;
 }
 if(k_<period_){
  const auto a=o.pulse[k_],b=o.pulse[block_*period_+k_];
  sum_+=score(mag(a),mag(b));if((a<0)==(b<0))++signs_;++k_;return false;
 }
 const uint8_t timing=uint8_t(sum_/period_),sign=uint8_t(signs_*100/period_);
 timingSum_+=timing;if(timing<worstTiming_)worstTiming_=timing;if(sign<worstSign_)worstSign_=sign;
 if(++block_<blocks_){k_=0;sum_=0;signs_=0;return false;}
 if(timingSum_/(blocks_-1)>=(blocks_>=3?88U:93U) &&
    worstTiming_>=(blocks_>=3?78U:88U) && worstSign_>=98){
  o.count=period_;o.reduced=period_<o.normalized;phase_=3;return true;
 }
 ++period_;phase_=1;return false;
}
void CompareJob::begin(const Prepared& a,const Prepared& b){
 a_=&a;b_=&b;result=SigvernRawMatch::MatchResult();shift_=-2;phase_=0;
}
bool CompareJob::step(){
 if(phase_==2)return true;
 const auto& a=*a_;const auto& b=*b_;
 if(a.count<12||b.count<12){phase_=2;return true;}
 if(phase_==0){
  if(shift_>2){phase_=2;return true;}
  ai_=shift_<0?uint16_t(-shift_):0;bi_=shift_>0?uint16_t(shift_):0;
  if(ai_>=a.count||bi_>=b.count){++shift_;return false;}
  count_=a.count-ai_<b.count-bi_?a.count-ai_:b.count-bi_;
  const uint16_t small=a.count<b.count?a.count:b.count,large=a.count>b.count?a.count:b.count;
  if(count_<12||uint32_t(count_)*100<uint32_t(small)*90){++shift_;return false;}
  countScore_=uint8_t(uint32_t(small)*100/large);k_=0;sum_=0;signs_=0;phase_=1;return false;
 }
 if(k_<count_){
  const auto x=a.pulse[ai_+k_],y=b.pulse[bi_+k_];sum_+=score(mag(x),mag(y));
  if((x<0)==(y<0))++signs_;
  ++k_;return false;
 }
 SigvernRawMatch::MatchResult r;r.timingSimilarity=uint8_t(sum_/count_);
 r.signAgreement=uint8_t(signs_*100/count_);r.countSimilarity=countScore_;r.comparedPulses=count_;
 r.similarity=uint8_t((uint32_t(r.timingSimilarity)*85+uint32_t(countScore_)*15)/100);
 r.matched=r.similarity>=SigvernRawMatch::kMatchThreshold && r.signAgreement>=SigvernRawMatch::kMinimumSignAgreement && r.countSimilarity>=SigvernRawMatch::kMinimumCountSimilarity;
 if(r.similarity>result.similarity)result=r;
 ++shift_;phase_=0;return false;
}
}
