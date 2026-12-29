# HWCDC source fixture

`write_original.inc` retains the unmodified `HWCDC::write(const uint8_t*,
size_t)` implementation from the installed Espressif Arduino framework
`3.20017.241212+sha.dcc1105b`, `cores/esp32/HWCDC.cpp`.
Copyright 2015–2024 Espressif Systems (Shanghai) PTE LTD; Apache-2.0,
full license in `LICENSE`. The full original source SHA-256 is recorded
in the fixture header and enforced by the diagnostic build middleware.

`tools/export_diag_hwcdc_patch.py` adds a diagnostic console guard and strict
zero-timeout try-write behavior in a generated build-local copy. The fixture
stays unchanged so host tests can reproduce the original failures and execute
the patched body with deterministic RTOS/USB functions. Firmware-generated
copies preserve the original copyright/license header and mark changed branches.
