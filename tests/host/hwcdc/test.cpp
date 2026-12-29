// Execute the real driver's write body against deterministic RTOS/USB fakes.
#include <cassert>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <stdexcept>
static int resource=1;
static void *tx_ring_buf=&resource,*tx_lock=&resource;
static uint32_t tx_timeout_ms=0;
static bool connected=true,lockOk=true,enqueueOk=true;
static size_t capacity=0;
static unsigned sends=0,gives=0,kicks=0,overwrites=0;
static bool allowed=true;
extern "C" bool sigvernExportDiagWriteAllowed(){return allowed;}
static constexpr int pdPASS=1,pdTRUE=1,portTICK_PERIOD_MS=1;
static constexpr int USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY=1;
static int xSemaphoreTake(void*,unsigned ticks){assert(ticks==0);return lockOk;}
static void xSemaphoreGive(void*){++gives;}
static size_t xRingbufferGetCurFreeSize(void*){return capacity;}
static int xRingbufferSend(void*,void*,size_t n,unsigned ticks){
  assert(ticks==0);++sends;assert(sends<=1);assert(n<=capacity);return enqueueOk;
}
static void usb_serial_jtag_ll_txfifo_flush(){++kicks;}
static void usb_serial_jtag_ll_ena_intr_mask(int){}
static bool usb_serial_jtag_ll_txfifo_writable(){return true;}
static void flushTXBuffer(const uint8_t*,size_t){++overwrites;}
static void delay(unsigned){throw std::runtime_error("wait reached");}
#define log_w(...) ((void)0)
struct HWCDC {
  bool isCDC_Connected(){return connected;}
  size_t write(const uint8_t*,size_t);
};
#if ORIGINAL_DRIVER
#include "write_original.inc"
#else
#include "write_patched.inc"
#endif
int main(){
  HWCDC serial;const uint8_t bytes[32]={};
#if ORIGINAL_DRIVER
  connected=false;
  assert(serial.write(bytes,32)==32 && overwrites==1); // false full acceptance
  connected=true;capacity=0;sends=0;
  try{serial.write(bytes,32);assert(false);}
  catch(const std::runtime_error&){std::puts("PASS original-driver defect reproduction: disconnected false acceptance and zero-timeout wait");}
  return 0;
#endif
  for(size_t n=0;n<=32;++n){
    capacity=n;sends=gives=kicks=0;
    assert(serial.write(bytes,sizeof(bytes))==n);
    assert(gives==1 && kicks==1 && sends==(n?1u:0u));
  }
  // availableForWrite() said 32, a competing writer took all/part of it.
  capacity=3;sends=0;assert(serial.write(bytes,32)==3);
  capacity=32;sends=0;enqueueOk=false;assert(serial.write(bytes,32)==0);enqueueOk=true;
  connected=false;sends=0;assert(serial.write(bytes,32)==0 && overwrites==0 && sends==0);
  connected=true;lockOk=false;sends=0;assert(serial.write(bytes,32)==0 && sends==0);
  lockOk=true;allowed=false;sends=0;assert(serial.write(bytes,32)==0 && sends==0);
  std::puts("PASS actual patched HWCDC write: capacity race 0..32, lock busy, enqueue failure, disconnected retention, zero waits");
}
