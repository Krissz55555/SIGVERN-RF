#pragma once
#ifndef SIGVERN_EXPORT_DIAG_ENABLE
#define SIGVERN_EXPORT_DIAG_ENABLE 0
#endif
#if SIGVERN_EXPORT_DIAG_ENABLE != 0 && SIGVERN_EXPORT_DIAG_ENABLE != 1
#error Invalid export diagnostic flag
#endif
#if SIGVERN_EXPORT_DIAG_ENABLE
#include "deep_export_runtime.h"
namespace deep_export_diag {
// Arduino loop only. No Serial calls on the snapshot owner.
void begin(); // setup, before dualCoreBegin(): configure TX without writer races
void poll();
class Bridge {
 public:
  explicit Bridge(deep_export_runtime::Mailbox& box):box_(box) {}
  void input(char c, uint32_t now);
  void service(uint32_t now);
  const char* output() const { return tx_+sent_; }
  size_t available() const { return size_-sent_; }
  void consumed(size_t n);
  void suppressedWrites(uint32_t n){suppressedWrites_=n;}
  // One attempt per poll; callbacks must never wait. Kept host-testable.
  template<class Port> void transmit(Port& port) {
    if(!available()) return;
    ++txPolls_;
    const int space=port.availableForWrite();
    if(space<=0){++txStalls_;return;}
    size_t n=available();if(n>32)n=32;if(n>size_t(space))n=size_t(space);
    const size_t written=port.write(reinterpret_cast<const uint8_t*>(output()),n);
    if(written<n) ++txShort_;
    consumed(written<=n?written:0);
  }
 private:
  deep_export_runtime::Mailbox& box_;
  char rx_[160]={},tx_[4096]={};
  size_t used_=0,size_=0,sent_=0;
  uint32_t lastByte_=0,lastCommand_=0,nextId_=1,activeId_=0;
  uint32_t submitted_=0,ready_=0,waitMs_=0,previousTxMs_=0;
  uint32_t txPolls_=0,txStalls_=0,txShort_=0;
  uint32_t suppressedWrites_=0;
  unsigned ticket_=0;
  bool discard_=false,pending_=false,haveCommand_=false;
  void error(const char*);
  void command(uint32_t);
  void format(const deep_export_runtime::Response&);
};
}
#else
namespace deep_export_diag { inline void begin() {} inline void poll() {} }
#endif
