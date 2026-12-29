#include "deep_evidence_codec.h"
#include "deep_export_runtime.h"
#include <cstring>

namespace deep_evidence_codec {
namespace {
namespace ev=deep_evidence;
using Context = SnapshotSource;
bool info(void* context, Info& out) {
  deep_export_runtime::Scope measured(deep_export_runtime::Cost::INFO);
  const auto s=ev::status();
  const auto& key=static_cast<Context*>(context)->key;
  if (s.state!=ev::State::READY || s.key!=key) return false;
  out.key=s.key; out.packets=s.copiedPackets; out.pulses=s.pulses;
  std::memcpy(out.contentHash,s.contentHash,32); return true;
}
bool press(void* context, uint8_t i, press_capture::Press& out) {
  deep_export_runtime::Scope measured(deep_export_runtime::Cost::PRESS);
  return ev::readPress(static_cast<Context*>(context)->key,i,out);
}
bool packet(void* context, uint8_t i, uint16_t j, press_capture::Packet& out, int16_t* raw, size_t n) {
  deep_export_runtime::Scope measured(deep_export_runtime::Cost::PACKET);
  return ev::readPacket(static_cast<Context*>(context)->key,i,j,out,raw,n);
}
}
Result encodeSnapshot(Workspace& work, Sink sink, void* sinkContext) {
  SnapshotSource context;
  return encode(context.source(),work,sink,sinkContext);
}
Source SnapshotSource::source() {
  key=ev::status().key;
  Source s;
  s.context=this; s.getInfo=info; s.readPress=press; s.readPacket=packet;
  return s;
}
}
