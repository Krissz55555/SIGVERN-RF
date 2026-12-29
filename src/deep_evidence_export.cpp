#include "deep_evidence_export.h"
#include "deep_export_runtime.h"
#include "deep_export_boot_storage.h"
#include <type_traits>
#include "deep_analyzer_platform.h"
#include <cstring>
#include <new>
#include <algorithm>

namespace deep_evidence_export {
namespace codec = deep_evidence_codec;
namespace { Manager* storageOwner = nullptr; } // owner-task-only, deliberately no cross-task lock
struct Manager::Context {
  codec::IncrementalEncoder encoder;
  codec::Workspace workspace;
  codec::SnapshotSource source;
  deep_evidence::Sha256 storageHash;
};
size_t Manager::contextBytes() {
  static_assert(sizeof(Context)<=8192,"Export persistent PSRAM context ceiling");
  return sizeof(Context);
}
size_t Manager::contextAlignment() { return alignof(Context); }
void Manager::constructContext(void* p) {
  static_assert(std::is_trivially_destructible<Context>::value,"Context must not own heap resources");
  const uint64_t t=provider_?provider_->ops_.micros():0;
  context_=new(p) Context{};
  if (provider_) { ++timing_.constructions; timing_.constructUs+=provider_->ops_.micros()-t; }
}
void Manager::destroyContext() {
  const uint64_t t=provider_?provider_->ops_.micros():0;
  context_->~Context();
  if (provider_) { ++timing_.destructions; timing_.destructUs+=provider_->ops_.micros()-t; }
}
Error Manager::attachBoot(BootStorage& p) {
  if (kind_!=StorageKind::NONE || storageOwner) return Error::BUSY;
  if (!p.claim(this)) return Error::BAD_ARGUMENT;
  provider_=&p; generation_=p.generation_; kind_=StorageKind::BORROWED_BOOT;
  constructContext(p.context_); buffer_=p.buffer_; capacity_=codec::MaxFileBytes;
  used_=checked_=0; status_=Status{}; status_.storageGeneration=generation_; storageOwner=this; return Error::OK;
}
Error Manager::detachBoot() {
  if (kind_!=StorageKind::BORROWED_BOOT) return Error::BAD_ARGUMENT;
  if (!provider_->valid(this,generation_)) return Error::REVOKED;
  release(); return Error::OK;
}
Manager::~Manager() { release(); }
void Manager::fail(State s, Error e) {
  if (context_) { context_->encoder.cancel(); status_.encoder=context_->encoder.status(); }
  status_.encoder.result.fileBytes=0;
  status_.state=s; status_.error=e; status_.fileBytes=0;
  status_.checkingStorage=false; used_=checked_=0;
}
void Manager::release() {
  if (provider_ && !provider_->valid(this,generation_)) return; // owner task contract
  cancel();
  if (context_) {
    destroyContext();
    if (kind_==StorageKind::OWNED_DYNAMIC) deep_analyzer_platform::release(context_);
    context_=nullptr;
  }
  if (buffer_ && kind_==StorageKind::OWNED_DYNAMIC) deep_analyzer_platform::release(buffer_);
  if (provider_) provider_->unclaim(this,generation_);
  buffer_=nullptr; provider_=nullptr; generation_=0; kind_=StorageKind::NONE; capacity_=0;
  status_.storageGeneration=0;
  if (storageOwner==this) storageOwner=nullptr;
}

Error Manager::reserve(size_t capacity) {
  if (kind_==StorageKind::BORROWED_BOOT) return Error::BUSY;
  if (status().state==State::PREPARING || status_.state==State::READY) return Error::BUSY;
  if (!capacity || capacity>codec::MaxFileBytes) return Error::BAD_ARGUMENT;
  if (storageOwner && storageOwner!=this) return Error::BUSY;
  release();
  void* memory=deep_analyzer_platform::allocate(sizeof(Context));
  kind_=StorageKind::OWNED_DYNAMIC;
  if (memory) constructContext(memory);
  if (context_) buffer_=static_cast<uint8_t*>(deep_analyzer_platform::allocate(capacity));
  if (!buffer_) { release(); fail(State::ERROR,Error::NO_MEMORY); return Error::NO_MEMORY; }
  capacity_=capacity; storageOwner=this; status_=Status{}; return Error::OK;
}
bool Manager::valid() {
  if (provider_ && !provider_->valid(this,generation_)) return false;
  if (status_.state!=State::PREPARING && status_.state!=State::READY) return false;
  const auto s=deep_evidence::status(); const auto& i=status_.identity;
  if (s.state!=deep_evidence::State::READY || s.key!=i.key ||
      s.copiedPackets!=i.packets || s.pulses!=i.pulses || std::memcmp(s.contentHash,i.contentHash,32)) {
    fail(State::CANCELLED,Error::REVOKED); return false;
  }
  return true;
}
Status Manager::status() {
  deep_export_runtime::Scope measured(deep_export_runtime::Cost::STATUS);
  if (provider_ && !provider_->valid(this,generation_)) {
    Status revoked; revoked.state=State::CANCELLED; revoked.error=Error::REVOKED; return revoked;
  }
  valid(); Status result=status_; result.storageGeneration=generation_; return result;
}
Error Manager::start(codec::Quota quota) {
  if (provider_ && !provider_->valid(this,generation_)) return Error::REVOKED;
  if (storageOwner && storageOwner!=this) return Error::BUSY;
  if (status().state==State::PREPARING || status_.state==State::READY) return Error::BUSY;
  if (!quota.bytes || !quota.pulses) return Error::BAD_ARGUMENT;
  if (!context_ || !buffer_) { fail(State::ERROR,Error::NO_MEMORY); return Error::NO_MEMORY; }
  const auto snapshot=deep_evidence::status();
  if (snapshot.state!=deep_evidence::State::READY || !snapshot.copiedPackets ||
      snapshot.copiedPackets>codec::MaxPackets || !snapshot.pulses || snapshot.pulses>codec::MaxPulses)
    return Error::NOT_READY;
  // Every accepted export gets a fresh capability, even for the same snapshot.
  if (provider_) {
    if (provider_->generation_==UINT64_MAX) { fail(State::CANCELLED,Error::REVOKED); return Error::REVOKED; }
    generation_=++provider_->generation_;
  }
  // Reconstruct continuation to remove all previous callback/workspace bindings.
  void* memory=context_; destroyContext(); constructContext(memory);
  status_=Status{}; status_.storageGeneration=generation_; status_.identity.key=snapshot.key;
  status_.identity.packets=snapshot.copiedPackets; status_.identity.pulses=snapshot.pulses;
  std::memcpy(status_.identity.contentHash,snapshot.contentHash,32);
  used_=checked_=0; status_.state=State::PREPARING;
  auto e=context_->encoder.begin(context_->source.source(),context_->workspace,sink,this,quota);
  status_.encoder=context_->encoder.status();
  if (e!=codec::Error::OK) { fail(State::ERROR,Error::CODEC); return Error::CODEC; }
  valid(); return status_.error;
}
bool Manager::sink(void* p,const uint8_t* bytes,size_t n) {
  auto& self=*static_cast<Manager*>(p);
  if (!self.valid() || !bytes || self.used_>self.capacity_ || n>self.capacity_-self.used_) return false;
  std::memcpy(self.buffer_+self.used_,bytes,n); self.used_+=n; return true;
}
Status Manager::tick() {
  if (!valid() || status_.state!=State::PREPARING) return status();
  if (!status_.checkingStorage) {
    {
      deep_export_runtime::Scope measured(deep_export_runtime::Cost::ENCODER);
      status_.encoder=context_->encoder.step();
    }
    if (!valid()) return status_;
    const auto& p=status_.encoder;
    if (p.active) return status_;
    if (p.result.error!=codec::Error::OK || !p.result.fileBytes || p.result.fileBytes!=used_ ||
        used_<codec::HeaderBytes || used_>capacity_) { fail(State::ERROR,Error::CODEC); return status_; }
    // Independently hash the exact stored header prefix + payload, in bounded ticks.
    // Header bytes 32..63 hold the digest and are omitted by the v1 hash contract.
    context_->storageHash.reset(); checked_=0; status_.checkingStorage=true;
    return status_;
  }
  deep_export_runtime::Scope measured(deep_export_runtime::Cost::HASH);
  const size_t end=checked_<32 ? 32 : used_;
  const size_t n=std::min(size_t(128),end-checked_);
  context_->storageHash.update(buffer_+checked_,n); checked_+=n;
  if (checked_==32) checked_=64;
  if (checked_==used_) {
    uint8_t digest[32]; context_->storageHash.finish(digest);
    if (std::memcmp(digest,buffer_+32,32) || std::memcmp(digest,status_.encoder.result.digest,32))
      fail(State::ERROR,Error::INTEGRITY);
    else if (valid()) { status_.state=State::READY; status_.fileBytes=used_; status_.checkingStorage=false; }
  }
  return status_;
}
void Manager::cancel() {
  if (provider_ && !provider_->valid(this,generation_)) return;
  fail(State::CANCELLED,Error::OK);
}
bool Manager::read(const deep_evidence::EvidenceKey& key,size_t offset,void* out,size_t bytes) {
  return kind_==StorageKind::OWNED_DYNAMIC && readCurrent(key,offset,out,bytes);
}
bool Manager::readBoot(uint64_t generation,const deep_evidence::EvidenceKey& key,size_t offset,void* out,size_t bytes) {
  return kind_==StorageKind::BORROWED_BOOT && generation && generation==generation_ && readCurrent(key,offset,out,bytes);
}
bool Manager::readCurrent(const deep_evidence::EvidenceKey& key,size_t offset,void* out,size_t bytes) {
  if (!valid() || status_.state!=State::READY || key!=status_.identity.key || !out ||
      offset>status_.fileBytes || bytes>status_.fileBytes-offset || bytes>128) return false;
  std::memcpy(out,buffer_+offset,bytes); return true;
}
}
