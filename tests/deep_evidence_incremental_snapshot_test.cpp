// Generated verbatim from the accepted snapshot test's fixture prefix.
#include "incremental_snapshot_fixture.h"
#include "deep_evidence_decoder.h"

int main() {
  (void)&encodeReady; // Fixture helper retained verbatim, intentionally not executed.
  assert(deepAnalyzerBegin());
  codec::Workspace work; codec::SnapshotSource adapter; codec::IncrementalEncoder encoder;
  codec::Quota q; q.pulses=8; q.bytes=32;
  for(bool maximum:{false,true}) {
    captures(maximum); ready(maximum?80:15);
    Output ref,stepped;
    assert(codec::encodeSnapshot(work,sink,&ref).error==codec::Error::OK);
    assert(encoder.begin(adapter.source(),work,sink,&stepped,q)==codec::Error::OK);
    unsigned steps=0;
    while(encoder.status().active) { assert(++steps<200000); encoder.step(); }
    assert(encoder.status().result.error==codec::Error::OK && stepped.data==ref.data);
    deep_evidence_decoder::Evidence decoded;
    assert(deep_evidence_decoder::decode(stepped.data.data(),stepped.data.size(),decoded)==deep_evidence_decoder::Error::OK);
    cleanup(); assert(bytes==0);
  }
  for(auto phase:{codec::Phase::MEASURE,codec::Phase::HASH,codec::Phase::EMIT,codec::Phase::VERIFY}) {
    for(auto revoke:{Revoke::CANCEL,Revoke::CLEAR,Revoke::INVALIDATE,Revoke::START}) {
      captures(); ready(15); Output out;
      assert(encoder.begin(adapter.source(),work,sink,&out,q)==codec::Error::OK);
      unsigned steps=0;
      while(encoder.status().phase!=phase || encoder.status().pulse==0) {
        assert(encoder.status().active && ++steps<200000); encoder.step();
      }
      if(revoke==Revoke::CANCEL) assert(cmd(pc::Command::CANCEL)==pc::Result::OK);
      if(revoke==Revoke::CLEAR) deepAnalyzerClear();
      if(revoke==Revoke::INVALIDATE) ev::invalidate();
      if(revoke==Revoke::START) assert(deepAnalyzerStart());
      auto s=encoder.step();
      assert(!s.active && s.result.error==codec::Error::SOURCE_CHANGED && s.result.fileBytes==0);
      cleanup(); assert(bytes==0);
    }
  }
  std::puts("PASS incremental production snapshot: multi/max, B0.2b decode, CANCEL/CLEAR/START/invalidate in all four passes, no stale RAW read or leak");
}
