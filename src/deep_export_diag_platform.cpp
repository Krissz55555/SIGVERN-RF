#include "deep_export_diag.h"
#if SIGVERN_EXPORT_DIAG_ENABLE
#include <Arduino.h>
#include <esp_heap_caps.h>
#include "dualcore.h"
#include <hal/usb_serial_jtag_ll.h>
#include <atomic>
#if !ARDUINO_USB_MODE || !ARDUINO_USB_CDC_ON_BOOT
#error "Export diagnostics require USB Serial/JTAG HWCDC"
#endif
namespace {
std::atomic<TaskHandle_t> diagnosticTask{nullptr};
std::atomic<uint32_t> suppressedWrites{0};
bool diagnosticWrite=false; // read only by the Arduino loop task
}
extern "C" bool sigvernExportDiagWriteAllowed(){
  const auto owner=diagnosticTask.load(std::memory_order_acquire);
  if(!owner || (owner==xTaskGetCurrentTaskHandle() && diagnosticWrite)) return true;
  ++suppressedWrites;
  return false;
}
namespace deep_export_runtime {
void samplePlatform(DiagnosticSample& d){
  d.rfDepth=rfEventQueueDepth();d.rfProcessed=rfEventProcessedCount();d.rfDropped=rfEventDroppedCount();
  d.freeHeap=ESP.getFreeHeap();d.freePsram=ESP.getFreePsram();
  d.largestPsram=heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
  d.stackFree=dualCoreStackSample().systemMinimumFreeBytes;
}
}
namespace deep_export_diag {
void begin(){
  // Called before concurrent tasks start. HWCDC defaults to 100ms mutex/ring
  // waits; a space snapshot alone cannot prevent waiting behind a writer.
  Serial.setTxTimeoutMs(0);
}
void poll(){
  static Bridge bridge(deep_export_runtime::diagnostics());
  static bool needsSync=true;
  // After setup(), dedicate diagnostic-build Serial to complete ED frames.
  // Other tasks keep running; their console writes return immediately instead
  // of splicing health/MQTT/RF log fragments into a multi-poll JSON line.
  diagnosticTask.store(xTaskGetCurrentTaskHandle(),std::memory_order_release);
  const uint32_t now=millis();
  bridge.suppressedWrites(suppressedWrites.load(std::memory_order_relaxed));
  bridge.service(now);
  for(unsigned i=0;i<32 && Serial.available();++i) bridge.input(static_cast<char>(Serial.read()),now);
  if(Serial){
    diagnosticWrite=true;
    if(needsSync){
      // Terminate any startup log fragment before the first ED frame.
      // A failed/short write is retried without consuming a response byte.
      if(Serial.availableForWrite()>0){
        const uint8_t lf='\n';
        if(Serial.write(&lf,1)==1) needsSync=false;
      }
    }else{
      bridge.transmit(Serial);
    }
    diagnosticWrite=false;
    // Bounded TX progress kick, including after the final bridge byte was
    // queued. HWCDC::flush() can wait and can discard its queue: do NOT use it.
    // Re-arm the IN-empty service even when no new command/RX arrives.
    usb_serial_jtag_ll_txfifo_flush();
    usb_serial_jtag_ll_ena_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_IN_EMPTY);
  }
}
}
#endif
