#pragma once
#include "raw_match.h"
namespace quick_shadow {
struct Prepared {
 int16_t pulse[512];uint16_t normalized=0,count=0;bool reduced=false,invalidPulse=false;
};
// Each step executes at most one pulse operation or one constant-time transition.
// Prepared storage and job live in the PSRAM workspace, not the task stack.
class PrepareJob {
 public:void begin(const int16_t*,uint16_t,Prepared&);bool step();
 private:const int16_t* raw_=nullptr;Prepared* out_=nullptr;
 uint16_t input_=0,pos_=0,period_=16,block_=1,k_=0,blocks_=0;
 uint32_t sum_=0,signs_=0,timingSum_=0;uint8_t worstTiming_=100,worstSign_=100,phase_=0;
};
class CompareJob {
 public:void begin(const Prepared&,const Prepared&);bool step();
 SigvernRawMatch::MatchResult result;
 private:const Prepared* a_=nullptr;const Prepared* b_=nullptr;
 int shift_=-2;uint16_t ai_=0,bi_=0,count_=0,k_=0;uint32_t sum_=0,signs_=0;
 uint8_t countScore_=0,phase_=0;
};
}
