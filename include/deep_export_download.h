#pragma once
#include "deep_export_runtime.h"
namespace deep_export_download {
struct Request { deep_evidence::EvidenceKey key{}; uint64_t generation=0; uint32_t offset=0; uint16_t bytes=0; };
// Strict GET with canonical decimal query; bytes=0 requests full-file SHA-256 metadata.
bool parse(const char* http, const char* secret, Request& out);
class Transfer {
 public:
  explicit Transfer(deep_export_runtime::Mailbox& box):box_(box){}
  bool begin(const Request&);
  void cycle(); // one mailbox action, no waiting/allocation
  void abort(); // drain outstanding ticket before reuse, never cancel export
  bool idle() const { return stage_==IDLE; }
  bool done() const { return stage_==DONE; }
  unsigned code() const { return code_; }
  uint32_t total() const { return total_; }
  uint16_t bytes() const { return bytes_; }
  const uint8_t* data() const { return data_; }
  const uint8_t* digest() const { return digest_; }
 private:
  enum Stage { IDLE, STATUS, READ, DONE, DRAIN } stage_=IDLE;
  deep_export_runtime::Mailbox& box_; Request request_{};
  bool pending_=false; unsigned ticket_=0, code_=0;
  uint32_t id_=0,total_=0,offset_=0; uint16_t bytes_=0;
  uint8_t data_[128]{},digest_[32]{}; deep_evidence::Sha256 sha_;
  void fail(unsigned code);
};
}
