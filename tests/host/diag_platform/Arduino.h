#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <cassert>
using TaskHandle_t=void*;
extern TaskHandle_t fakeTask;
extern uint32_t fakeNow;
inline TaskHandle_t xTaskGetCurrentTaskHandle(){return fakeTask;}
inline uint32_t millis(){return fakeNow;}
extern "C" bool sigvernExportDiagWriteAllowed();
struct FakeSerial {
  bool connected=true;int space=32;size_t limit=32;
  unsigned reads=0,writes=0;uint32_t timeout=999;
  std::string rx,tx;
  explicit operator bool() const{return connected;}
  void setTxTimeoutMs(uint32_t n){timeout=n;}
  int available() const{return rx.size();}
  int read(){++reads;char c=rx[0];rx.erase(0,1);return c;}
  int availableForWrite(){assert(timeout==0);return space;}
  size_t write(const uint8_t* p,size_t n){
    assert(sigvernExportDiagWriteAllowed());assert(n<=32 && n<=size_t(space));
    ++writes;size_t k=n<limit?n:limit;tx.append(reinterpret_cast<const char*>(p),k);return k;
  }
};
extern FakeSerial Serial;
struct FakeESP {uint32_t getFreeHeap(){return 100;}uint32_t getFreePsram(){return 200;}};
extern FakeESP ESP;
