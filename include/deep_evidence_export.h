#pragma once
#include "deep_evidence_codec.h"

// Sole snapshot owner only, including destruction. No concurrent/reentrant calls.
namespace deep_evidence_export {
class BootStorage;
enum class StorageKind : uint8_t { NONE, OWNED_DYNAMIC, BORROWED_BOOT };
struct LifecycleTiming { uint64_t constructions=0, destructions=0, constructUs=0, destructUs=0; };
enum class State : uint8_t { IDLE, PREPARING, READY, ERROR, CANCELLED };
enum class Error : uint8_t { OK, BUSY, NOT_READY, NO_MEMORY, BAD_ARGUMENT, CODEC, INTEGRITY, REVOKED };
struct Status {
  State state = State::IDLE;
  Error error = Error::OK;
  deep_evidence_codec::Info identity{};
  deep_evidence_codec::Progress encoder{};
  uint64_t storageGeneration = 0;
  size_t fileBytes = 0;
  bool checkingStorage = false;
};
class Manager {
 public:
  Manager() = default;
  ~Manager();
  Manager(const Manager&) = delete;
  Manager& operator=(const Manager&) = delete;
  // Explicit maintenance/preallocation boundary; NEVER in the RF service loop.
  // Capacity may be smaller for admission/fault tests; never exceeds 196608.
  Error reserve(size_t capacity = deep_evidence_codec::MaxFileBytes);
  void release();
  Error attachBoot(BootStorage&);
  Error detachBoot();
  StorageKind storageKind() const { return kind_; }
  uint64_t storageGeneration() const { return generation_; }
  LifecycleTiming lifecycleTiming() const { return timing_; }
  static size_t contextAlignment();
  Error start(deep_evidence_codec::Quota = deep_evidence_codec::Quota{});
  Status tick(); // <= one encoder step OR <=128 storage-hash bytes
  Status status(); // revalidates READY as well as PREPARING
  void cancel();
  // Copies only; no staging address escapes. Stale keys and overflowing ranges fail.
  bool read(const deep_evidence::EvidenceKey&, size_t offset, void* out, size_t bytes);
  bool readBoot(uint64_t generation, const deep_evidence::EvidenceKey&, size_t offset, void* out, size_t bytes);
  static size_t contextBytes();
 private:
  struct Context;
  StorageKind kind_=StorageKind::NONE;
  BootStorage* provider_=nullptr;
  uint64_t generation_=0;
  LifecycleTiming timing_{};
  void constructContext(void*);
  void destroyContext();
  Context* context_ = nullptr;
  uint8_t* buffer_ = nullptr;
  size_t capacity_ = 0, used_ = 0, checked_ = 0;
  Status status_{};
  bool readCurrent(const deep_evidence::EvidenceKey&, size_t, void*, size_t);
  bool valid();
  void fail(State, Error);
  static bool sink(void*, const uint8_t*, size_t);
};
}
