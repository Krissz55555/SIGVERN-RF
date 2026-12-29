#include "deep_export_boot_storage.h"
#include <limits>
namespace deep_evidence_export {
bool BootStorage::validateRegions(const BootStorageOps& ops,const void* c,size_t cn,const void* b,size_t bn) {
  const uintptr_t x=reinterpret_cast<uintptr_t>(c), y=reinterpret_cast<uintptr_t>(b);
  if (!x || !y || cn!=Manager::contextBytes() || bn!=deep_evidence_codec::MaxFileBytes ||
      x%Manager::contextAlignment() || y%alignof(uint32_t) ||
      cn>UINTPTR_MAX-x || bn>UINTPTR_MAX-y || !ops.externalRange) return false;
  if (!(x+cn<=y || y+bn<=x)) return false;
  return ops.externalRange(c,cn) && ops.externalRange(b,bn);
}
bool BootStorage::finishBoot(BootResult result,uint64_t started) {
  diagnostics_.result=result;
  if (ops_.micros) diagnostics_.totalUs=ops_.micros()-started;
  return result==BootResult::READY;
}
bool BootStorage::begin() {
  if (attempted_) return false;
  attempted_=true;
  const uint64_t started=ops_.micros?ops_.micros():0;
  if (!ops_.available || !ops_.allocate || !ops_.rollback || !ops_.task || !ops_.micros)
    return finishBoot(BootResult::MISSING_SERVICE,started);
  if (!ops_.available()) return finishBoot(BootResult::NO_PSRAM,started);
  uint64_t t=ops_.micros();
  void* c=ops_.allocate(Manager::contextBytes());
  diagnostics_.contextAllocUs=ops_.micros()-t;
  diagnostics_.contextAllocated=c!=nullptr;
  if (!c) return finishBoot(BootResult::CONTEXT_ALLOCATION_FAILED,started);
  t=ops_.micros();
  auto b=static_cast<uint8_t*>(ops_.allocate(deep_evidence_codec::MaxFileBytes));
  diagnostics_.bufferAllocUs=ops_.micros()-t;
  diagnostics_.bufferAllocated=b!=nullptr;
  diagnostics_.contextExternal=ops_.externalRange && ops_.externalRange(c,Manager::contextBytes());
  diagnostics_.bufferExternal=b && ops_.externalRange && ops_.externalRange(b,deep_evidence_codec::MaxFileBytes);
  diagnostics_.regionsValid=b && validateRegions(ops_,c,Manager::contextBytes(),b,deep_evidence_codec::MaxFileBytes);
  if (!diagnostics_.regionsValid) {
    if (b && b!=c) ops_.rollback(b);
    ops_.rollback(c);
    return finishBoot(b?BootResult::INVALID_REGIONS:BootResult::BUFFER_ALLOCATION_FAILED,started);
  }
  context_=c; buffer_=b; ready_=true;
  return finishBoot(BootResult::READY,started);
}
bool BootStorage::takeOwnership() {
  if (!ready_ || transferred_) return false;
  const uintptr_t t=ops_.task(); if (!t) return false;
  owner_=t; transferred_=true; return true;
}
bool BootStorage::claim(Manager* m) {
  if (!ready_ || !transferred_ || ops_.task()!=owner_ || claimant_ || generation_==UINT64_MAX ||
      !validateRegions(ops_,context_,Manager::contextBytes(),buffer_,deep_evidence_codec::MaxFileBytes)) return false;
  ++generation_; claimant_=m; return true;
}
bool BootStorage::valid(const Manager* m,uint64_t g) const {
  return ready_ && transferred_ && owner_==ops_.task() && claimant_==m && g && generation_==g;
}
void BootStorage::unclaim(Manager* m,uint64_t g) {
  if (valid(m,g)) claimant_=nullptr;
}
}
