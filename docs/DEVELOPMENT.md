# Development source snapshot

Current extension: [3B-5F.04 Shadow query integration](3B-5F.04_SHADOW.md).
Its explicit source overlay is `3B-5F.04_SOURCE.json`; the original import hashes
below remain the historical baseline. The structure verifier checks both layers.

Base: `origin/esp32-s3` at `0a8161a038139eb9e821177401a9fe4f805e124d`.
Only `dev` is published; the ESP32-S3 and ESP8266 branch refs are preserved.

Firmware: **3B-5D**, `2.0.0-beta.3-deep.3b-b0.1`. All compiled source, headers,
WebUI files, board definition, library declarations and PlatformIO configuration
come byte-for-byte from one verified checkpoint. Its 557-entry pre-build source
snapshot matched, and its firmware tree matched two independent local checkpoint
copies. The older workspace root was not used as firmware input. Historical host
and build checks passed; no new firmware build or hardware operation was performed.
Physical performance acceptance remains incomplete.

`docs/SOURCE_PROVENANCE.json` records exact hashes of the imported source files.
`tools/verify_source_layout.cjs` checks those hashes, complete firmware directory
sets, project-local includes, the version and separation of the offline modules.

The root `lib/README` and `platformio.ini` preserve the checkpoint dependency
layout. RadioLib, PubSubClient and ArduinoJson are PlatformIO dependencies, not
vendored copies from `.pio`. Diagnostic environments still require an externally
supplied private build token. No token header is published. Authenticated host
tests require an external test-only header directory via `SIGVERN_TEST_SECRET_INCLUDE`;
without it those runners stop with an explicit prerequisite message. The header
must be supplied locally and must never contain a production credential.

Focused public checks:

```text
node tools/verify_source_layout.cjs
node --test offline/3B-5F.01/test.cjs offline/3B-5F.02/test.cjs
node tests/deep_capture_ui_test.cjs
```

Offline algorithm files are unchanged from their verified local checkpoints.
Only their test fixture paths were adapted for a source-only publication.
The authenticated shadow-control runner additionally accepts an external test-header
include directory; download/deadline tests containing fixed bearer-token literals
and their runner are excluded. No firmware implementation was changed.
The offline suites report private-data regressions as skipped unless explicitly
given external fixture directories. The small public SGR golden corpus is
synthetic Source-test material, documented in `tests/fixtures/evidence_v1/README.md`;
none represents a physical RF measurement. Other C++/Python runners need a host
compiler and Python; browser runners additionally need a compatible browser.

Publication checks passed: 284 imported files matched their recorded hashes;
the public offline run passed 17 tests with two private-fixture tests explicitly
skipped; the WebUI data/integrity check passed all 22 cases. Content scanning
found no credential literals or matches for the two locally known private build
tokens. Build-time header generation code contains no embedded token value.

Excluded: private RF captures and derived results, device configurations, serial
logs, deployment/readback evidence, private firmware/filesystem binaries, `.pio`,
build trees, repeated checkpoint/export archives and historical packaging tools.
Old waveform notes and waveform-dependent legacy tests were also removed from
the new branch tip; original local checkpoints and existing Git history remain
untouched. The exact legacy omissions are listed in the provenance manifest.
No real profiles or device actions are published. The current query-only Shadow
port is a separately documented opt-in overlay, with no RX Slot activation or TX.
