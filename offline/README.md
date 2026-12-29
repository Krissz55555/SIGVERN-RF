# Offline development modules

These modules are isolated from the firmware build. Node.js is the only runtime
dependency. Public tests construct synthetic signals; physical captures and their
derived JSON files are deliberately absent.

* `3B-5F.01`: bounded deterministic signed-RAW structure discovery, timing classes,
  boundary candidates, both symbol-pair phases and repeated timing sections.
* `3B-5F.02`: the latest verified stable-feature extension. It consumes 5F.01
  structured output, retains competing phases and boundary alignments, and reports
  stable, variable or uncertain fields with independent-press evidence. Repeats
  from one press do not count as additional independent presses.
* [3B-5F.03](3B-5F.03/README.md): learned conditional profiles and recognition,
  with competing-profile evidence, bounded timing mapping and a one-shot frozen
  validation runner. Actual profiles remain private, outside this repository.

```text
node --test offline/3B-5F.01/test.cjs offline/3B-5F.02/test.cjs
node offline/3B-5F.01/io.cjs /private/raw.json /private/structure.json
node offline/3B-5F.02/cli.cjs /private/structure.json /private/features.json
```

Both CLIs refuse to overwrite existing output. Keep real inputs and derived results
outside this public checkout. Symbol and field claims are conditional observations,
not protocol identity, bit meanings, replay permission or a completed RX recognizer.

Optional original-training regressions use external directories selected through
`SIGVERN_PRIVATE_FIXTURES` (original RAW wrappers for 5F.01) and
`SIGVERN_PRIVATE_STRUCTURES` (5F.01 result files for 5F.02). With neither variable
set, those two tests are explicitly skipped. No private dataset is fabricated or
silently treated as passed. Source hashes are in `docs/SOURCE_PROVENANCE.json`.
