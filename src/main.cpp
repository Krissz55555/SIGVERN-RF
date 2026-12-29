#include "deep_analyzer.h"
#include "deep_export_diag.h"
#include "deep_export_boot_storage.h"
#include "hardware_preflight.h"
#include <Arduino.h>
#include <LittleFS.h>

#include "version.h"
#include "config.h"
#include "sigvern_wifi.h"
#include "web.h"
#include "radio.h"
#include "mqtt.h"
#include "rxslots.h"
#include "dualcore.h"
#include "psram_buffers.h"
#include "analyzer.h"
#include "scratch.h"
#include "status_led.h"
#include "hardware_status.h"
#include "protocol_engine.h"
#include "raw_slot_matcher.h"

namespace {
bool delayedMemoryReportPrinted = false;
uint32_t bootStartedAtMs = 0;

void printMemoryDiagnostics() {
  Serial.println(F("=== Sigvern ESP32-S3 Memory ==="));
  Serial.print(F("Flash total: ")); Serial.print(ESP.getFlashChipSize() / (1024.0 * 1024.0), 2); Serial.println(F(" MB"));
  Serial.print(F("PSRAM total: ")); Serial.print(ESP.getPsramSize() / (1024.0 * 1024.0), 2); Serial.println(F(" MB"));
  Serial.print(F("PSRAM free:  ")); Serial.print(ESP.getFreePsram() / (1024.0 * 1024.0), 2); Serial.println(F(" MB"));
  Serial.print(F("Heap total:  ")); Serial.print(ESP.getHeapSize() / 1024.0, 1); Serial.println(F(" KB"));
  Serial.print(F("Heap free:   ")); Serial.print(ESP.getFreeHeap() / 1024.0, 1); Serial.println(F(" KB"));
  Serial.print(F("Sigvern PSRAM buffers: ")); Serial.print(psramSigvernAllocatedBytes() / 1024.0, 1);
  Serial.print(F(" KB (")); Serial.print(psramBuffersUsingExternalRam() ? F("external") : F("internal fallback")); Serial.println(F(")"));
  Serial.print(F("Analyzer PSRAM stores: ")); Serial.print(analyzerPsramAllocatedBytes() / 1024.0, 1);
  Serial.print(F(" KB (")); Serial.print(analyzerUsingExternalRam() ? F("external") : F("internal fallback")); Serial.println(F(")"));
  Serial.println(ESP.getPsramSize() ? F("PSRAM detected and available") : F("WARNING: PSRAM not detected"));
  Serial.println(F("==============================="));
}
}

void setup() {
  // Always show a visible boot/restart indication before normal startup.
  statusLedBootSequence();

  Serial.begin(115200);
  bootStartedAtMs = millis();
  delay(1000);

  Serial.println();
  Serial.println(FW_NAME);
  Serial.println(FW_VERSION);

  Serial.println(F("ESP32-S3 memory configuration:"));
  Serial.print(F("  Flash: "));
  Serial.print(ESP.getFlashChipSize() / (1024UL * 1024UL));
  Serial.println(F(" MB"));
  Serial.print(F("  PSRAM: "));
  Serial.print(ESP.getPsramSize() / (1024UL * 1024UL));
  Serial.println(F(" MB"));
  Serial.print(F("  Free PSRAM: "));
  Serial.print(ESP.getFreePsram() / 1024UL);
  Serial.println(F(" KB"));
  if (ESP.getPsramSize() == 0) {
    Serial.println(F("  WARNING: PSRAM not detected"));
  } else {
    Serial.println(F("  PSRAM detected and available"));
  }

  // Arduino has initialized PSRAM before setup. One attempt before any RF startup.
  hardware_preflight::bootMemoryBegin();

  if (!LittleFS.begin()) {
    Serial.println(F("LittleFS mount failed"));
  } else {
    Serial.println(F("LittleFS mounted"));
  }

  // Keep startup order identical to the stable ESP32-S3 port. Only the
  // recurring loop work is split between the two pinned FreeRTOS tasks.
  if (!psramBuffersBegin()) {
    Serial.println(F("FATAL: PSRAM/Sigvern buffer initialization failed"));
    return;
  }
  sigvernScratch = psramSystemScratch();
  const bool analyzerOk=analyzerBegin();
  if (!analyzerOk) {
    Serial.println(F("FATAL: Analyzer PSRAM initialization failed"));
    return;
  }

  configBegin();

  const bool v2Ok=protocolEngineBegin();
  if (!v2Ok) {
    Serial.println(F("WARNING: V2 Protocol Engine initialization failed"));
  }

  // Deselect both shared-SPI CC1101 devices before Radio 1 initialization.
  // This prevents the second module from contending on MISO/CS during boot.
  hardwareStatusPrepareBus();

  wifiBegin();

  bool radioOk=false;
  if (config.radio1Enabled || config.radio2Enabled) {
    radioOk=Radio.begin();
  } else {
    Serial.println(F("Both CC1101 radios are disabled in System"));
  }

  hardwareStatusBegin();
  mqttBegin();
  rxSlotsBegin();
  if (!rawSlotMatcherBegin()) {
    Serial.println(F("WARNING: Bidirectional RAW matcher initialization failed"));
  }
  webBegin();

  Serial.print(F("Free heap after startup: "));
  Serial.println(ESP.getFreeHeap());

  const bool deepOk=deepAnalyzerBegin();
  if (!deepOk) {
    Serial.println(F("WARNING: Deep Analyzer unavailable; RF continues"));
  }
#if SIGVERN_DEEP_ANALYZER_BOOT_SESSION_MS > 0
  if (!deepAnalyzerStart(SIGVERN_DEEP_ANALYZER_BOOT_SESSION_MS)) {
    Serial.println(F("WARNING: Deep Analyzer session could not start"));
  }
#endif

  hardware_preflight::startupResult(v2Ok,analyzerOk,deepOk,radioOk,config.radio1Enabled,config.radio2Enabled);

  deep_export_diag::begin();
  if (!dualCoreBegin()) {
    Serial.println(F("FATAL: dual-core runtime failed to start"));
  }
}

void loop() {
  if (!delayedMemoryReportPrinted && millis() - bootStartedAtMs >= 5000UL) {
    delayedMemoryReportPrinted = true;
    printMemoryDiagnostics();
    hardware_preflight::startupSample();
  }

  hardware_preflight::poll();
  deep_export_diag::poll();

  // Sigvern recurring work runs in pinned FreeRTOS tasks after setup(). Keep the
  // Arduino loop task dormant so it does not compete with RadioTask on Core 1.
#if SIGVERN_EXPORT_DIAG_ENABLE
  vTaskDelay(pdMS_TO_TICKS(10));
#else
  vTaskDelay(pdMS_TO_TICKS(1000));
#endif
}
