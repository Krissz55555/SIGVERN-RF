#pragma once
#include "deep_export_boot_storage.h"
#include <atomic>

#ifndef SIGVERN_EXPORT_RUNTIME_ENABLE
#define SIGVERN_EXPORT_RUNTIME_ENABLE 0
#endif
namespace deep_export_runtime {
constexpr unsigned MailboxCapacity=4;
constexpr uint16_t PulseQuota=32, ByteQuota=128;
enum class Operation : uint8_t { START, STATUS, CANCEL, RELEASE, READ };
struct Command {
  uint32_t id=0;
  Operation operation=Operation::STATUS;
  uint64_t generation=0;
  deep_evidence::EvidenceKey key{};
  size_t offset=0;
  uint16_t bytes=0;
};
struct Timing { uint64_t calls=0,totalUs=0,maxUs=0; };
enum class Cost { PACKET, PRESS, INFO, STATUS, ENCODER, HASH };
struct Metrics { Timing start,status,cancel,read,encoder,storage;
  Timing readPacket,readPress,getInfo,managerStatus,encoderStep,storageHash;
#if SIGVERN_EXPORT_DIAG_ENABLE
  Timing phases[4]; // MEASURE, HASH, EMIT, VERIFY
#endif
  uint64_t ticks=0,skipped=0; };
#ifndef SIGVERN_EXPORT_DIAG_ENABLE
#define SIGVERN_EXPORT_DIAG_ENABLE 0
#endif
#if SIGVERN_EXPORT_DIAG_ENABLE
struct DiagnosticSample {
  Metrics metrics{};
  deep_evidence_export::BootAllocationDiagnostics boot{};
  uint32_t rfDepth=0,rfProcessed=0,rfDropped=0;
  uint32_t freeHeap=0,freePsram=0,largestPsram=0,stackFree=0;
  unsigned mailboxUsed=0;
  bool runtimeEnabled=false;
};
void samplePlatform(DiagnosticSample&); // called on owner, copies only
#endif
struct Response {
  uint32_t id=0;
  deep_evidence_export::Error error=deep_evidence_export::Error::REVOKED;
  deep_evidence_export::Status status{};
  deep_evidence::Status snapshot{}; // discovery copy; never a lease
#if SIGVERN_EXPORT_DIAG_ENABLE
  DiagnosticSample diagnostic{};
#endif
  uint16_t bytes=0;
  uint8_t data[128]={};
};
// Fixed slots include responses. A ticket is a slot held until take(); only
// its submitting caller may take it. No pointers, allocation or waiting.
class Mailbox {
 public:
  bool submit(const Command&, unsigned& ticket);
  bool take(unsigned ticket, Response&);
 private:
  friend class Runtime;
  enum : unsigned { FREE, WRITING, QUEUED, WORKING, DONE, TAKING };
  struct Slot { std::atomic<unsigned> state{FREE}; Command command; Response response; uint32_t epoch=0; };
  Slot slots_[MailboxCapacity];
  std::atomic<uint32_t> epoch_{1};
};
// Construct, begin, cycle, revoke, metrics and destroy on the sole SystemTask.
class Runtime {
 public:
  Runtime(Mailbox& box, uintptr_t (*task)(), uint64_t (*micros)());
  bool begin(deep_evidence_export::BootStorage&);
  void cycle(bool rfBusy);
  void revoke(); // BEFORE snapshot mutation; owner only
  Metrics metrics() const { return metrics_; }
  uint64_t now() const { return clock_(); }
  void cost(Cost,uint64_t);
 private:
  Mailbox& box_;
  uintptr_t (*task_)();
  uint64_t (*clock_)();
  uintptr_t owner_;
  bool enabled_=false;
  deep_evidence_export::Manager manager_;
  Metrics metrics_{};
#if SIGVERN_EXPORT_DIAG_ENABLE
  deep_evidence_export::BootAllocationDiagnostics boot_{};
#endif
  void record(Timing&,uint64_t);
  void process(Mailbox::Slot&);
};
// Internal diagnostics entry point, not HTTP/auth. Submit/take only cross-task.
Mailbox& diagnostics();
// Owner hook called by Evidence Snapshot before invalidation.
void snapshotInvalidated();
void bindOwner(Runtime*);
struct Scope {
#if SIGVERN_EXPORT_RUNTIME_ENABLE
  Cost kind; uint64_t started;
  explicit Scope(Cost);
  ~Scope();
#else
  explicit Scope(Cost) {}
#endif
};
}
