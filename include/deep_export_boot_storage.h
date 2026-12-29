#pragma once
#include "deep_evidence_export.h"
namespace deep_evidence_export {
// All callbacks are trusted platform services, fixed for the provider lifetime.
// A successful provider must outlive every attached Manager and the entire boot.
struct BootStorageOps {
  bool (*available)();
  void* (*allocate)(size_t);
  void (*rollback)(void*);
  bool (*externalRange)(const void*,size_t);
  uintptr_t (*task)();
  uint64_t (*micros)();
};
enum class BootResult : uint8_t { NOT_ATTEMPTED, MISSING_SERVICE, NO_PSRAM,
  CONTEXT_ALLOCATION_FAILED, BUFFER_ALLOCATION_FAILED, INVALID_REGIONS, READY };
struct BootAllocationDiagnostics {
  BootResult result=BootResult::NOT_ATTEMPTED;
  bool contextAllocated=false, bufferAllocated=false;
  bool contextExternal=false, bufferExternal=false, regionsValid=false;
  uint64_t contextAllocUs=0, bufferAllocUs=0, totalUs=0;
};
class BootStorage {
 public:
  explicit BootStorage(BootStorageOps ops):ops_(ops) {}
  BootStorage(const BootStorage&)=delete;
  BootStorage& operator=(const BootStorage&)=delete;
  // One attempt, pre-radio only; failures permanently disable this provider.
  bool begin();
  // Called once by the future SystemTask owner, never by setup().
  bool takeOwnership();
  BootAllocationDiagnostics diagnostics() const { return diagnostics_; }
  bool ready() const { return ready_; }
  uint64_t generation() const { return generation_; }
  bool claimed() const { return claimant_!=nullptr; }
  static bool validateRegions(const BootStorageOps&,const void*,size_t,const void*,size_t);
 private:
  friend class Manager;
  BootStorageOps ops_;
  BootAllocationDiagnostics diagnostics_{};
  bool finishBoot(BootResult,uint64_t);
  void* context_=nullptr;
  uint8_t* buffer_=nullptr;
  bool attempted_=false,ready_=false,transferred_=false;
  uintptr_t owner_=0;
  Manager* claimant_=nullptr;
  uint64_t generation_=0;
  bool claim(Manager*);
  bool valid(const Manager*,uint64_t) const;
  void unclaim(Manager*,uint64_t);
};
// Production instance owns allocations; no Context is constructed by setup.
BootStorage& bootStorage();
}
