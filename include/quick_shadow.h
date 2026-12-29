#pragma once
#include <stdint.h>
#include <stddef.h>
#include "raw_capture.h"
#include "protocol_engine.h"
#include "raw_match.h"
#ifndef SIGVERN_QUICK_SHADOW_ENABLE
#define SIGVERN_QUICK_SHADOW_ENABLE 0
#endif
namespace quick_shadow {
constexpr unsigned MaxPackets=8, MaxRaw=2048, SliceOperations=64;
constexpr uint32_t SliceTargetUs=500, SessionLimitMs=120000;
enum class State:uint8_t { DISABLED, IDLE, READY1, ARM1, REVIEW1, READY2, ARM2, REVIEW2, ANALYZING, COMPLETE, CANCELLED, FAILED };
enum class Verdict:uint8_t { INCONCLUSIVE, RAW_CANDIDATE, DEEP_RECOMMENDED, CAPTURE_RETRY, KNOWN_PROTOCOL };
enum class Result:uint8_t { OK, DISABLED, WRONG_OWNER, BUSY, BAD_TOKEN, BAD_STATE, NO_MEMORY, BAD_ARGUMENT };
enum class Failure:uint8_t { NONE, TIME_LIMIT, WORK_LIMIT };
enum class Command:uint8_t { ARM, FINISH, APPROVE, CANCEL, DISCARD };
struct Metadata {
 uint16_t count=0;uint32_t durationUs=0,atMs=0,qualityFlags=0;
 float frequencyMHz=0,rssiDbm=0;uint8_t radio=0;
 ProtocolEngineDecisionState decision=ProtocolEngineDecisionState::UNKNOWN;
 bool valid=false,complete=false,textTruncated=false;char rejection[48]={},finalize[32]={};
};
struct Press {
 uint32_t armedMs=0,closedMs=0;uint16_t packets=0;
 bool approved=false,timedOut=false,overflow=false;
 uint32_t lost=0;
};
struct Pair {
 SigvernRawMatch::MatchResult matcher;
 uint16_t prepared[2]={},changed=0;bool reduced[2]={};
 bool comparable=false,repeatUncertain=false;
 Verdict verdict=Verdict::INCONCLUSIVE;
};
struct Summary {
 State state=State::DISABLED;Verdict verdict=Verdict::INCONCLUSIVE;Failure failure=Failure::NONE;
 uint32_t session=0,revision=0,allocatedBytes=0,work=0,maxSliceUs=0,maxCopyUs=0;
 uint32_t contentionDrops=0,maxStepOperations=0;
 uint32_t maxCore0CallUs=0,maxObserveCallUs=0,core0Busy=0;
 Press press[2];uint16_t pairs=0;
 // Diagnostic eligibility is independent of RAW quality. Never starts Deep.
 bool deepDiagnosticAllowed=false,deepRecommended=false;
 bool rxVerified=false,txAuthorized=false,slotWriteAuthorized=false;
};
// All operations except observe are callable only by the bound Core0 owner.
// Explicit opt-in Core0 adapter may call these operations. No automatic START/ARM.
bool begin();
Result start(uint32_t expectedSession,uint32_t expectedRevision,uint32_t timeoutMs=10000);
Result command(Command,uint32_t session,uint32_t revision,bool separatePressAttested=false);
void loop(bool rfBusy);
void observe(const RawCapture&,ProtocolEngineDecisionState,bool valid,bool complete,
             const char* rejection,const char* finalize);
Result summary(Summary&);
Result readPacket(uint32_t session,uint32_t revision,unsigned press,unsigned packet,
                  Metadata&,unsigned offset,int16_t* output,unsigned capacity,unsigned& copied);
Result readPair(uint32_t session,uint32_t revision,unsigned index,Pair&);
size_t workspaceBytes();
}
