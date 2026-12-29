# 3B-5F.03 – Learned Profile Recognition

Offline Node.js implementation on the unchanged 3B-5F.01/02 modules. No firmware
integration, device access, RX Slot changes or transmission. Profiles and verbose
recognition evidence contain learned signal material: keep them outside this public
repository. The actual A/B profiles are retained in the private local checkpoint.

```text
node --test offline/3B-5F.03/test.cjs
node offline/3B-5F.03/cli.cjs train /private/groups.json /private/profiles.json
node offline/3B-5F.03/cli.cjs recognize /private/profiles.json /private/structure.json /private/result.json
node offline/3B-5F.03/cli.cjs shadow-structure /private/saved-export /private/structure.json
```

The training manifest has `groups: [{id, structure}]`; structure paths refer to
3B-5F.01 output. Training reruns the 3B-5F.02 feature analysis, using a common timing
dictionary fitted exclusively to the training groups. Every physical press remains
one independent sample, irrespective of its frames, packets or repetitions.

Profiles use contiguous observed-stable blocks of at least eight symbols, supported
unambiguously by every group member and at least three independent presses. Variable
and uncertain positions are recorded in training counts and omitted from matching.
All qualifying phases, lengths and left/right boundary alignments are retained.
Each block must exhibit at least two independently stable differences against every
other training group to qualify as a distinctive recognition template.
Without another training profile, distinctiveness is unproven: even exact repeated
observations yield `INSUFFICIENT_EVIDENCE`, not `MATCH`. Loaded libraries claiming
distinctiveness without contrast evidence are rejected.
Common blocks remain in the model as non-discriminating evidence; they cannot alone select a group.
No protocol-specific frame length, suffix or symbol position is part of the algorithm.

Query timing-class means must map uniquely into the learned mode envelope expanded
by a fixed factor of 1.2. Missing or multiply mapped classes remain unknown. `MATCH`
requires an entirely observed, exact distinctive block without conflicting repeated
or alternative-phase evidence. Partial evidence (at least 75% observed) and competing
matches yield `AMBIGUOUS`. Contradicted comparable profiles yield `UNKNOWN`; missing
or inadequate structure yields `INSUFFICIENT_EVIDENCE`. No majority vote, missing-pulse
repair or reconstruction occurs. These are conditional structural matches, not
protocol identity, replay permission or population-level accuracy claims.

Bounds: at most 8 profiles, 32 training presses, 128 packets, 64 model templates,
64 active timing modes, 256 symbols/candidate and 2,000,000 recognition comparison
units. Input files are capped at 4 MiB; upstream candidate budgets remain enforced.
Resource saturation fails closed. All output writers refuse overwrite.

`experiment.cjs freeze groups.json NEW-private-directory NEW-public-freeze.json`
records code, rules, training provenance and the private library hash. The directory
must be outside the repository. `experiment.cjs validate private-directory queries.json`
checks that freeze, fsyncs an exclusive one-shot intent, and evaluates each physical
press once. A query manifest has `sources: [{id, expected_profile, format:
"shadow-directory", path}]`; expected labels are used only in the report, never
passed to the recognizer. An optional `expected_total_presses` checks the final count.
Saved chunks must have exact canonical SHA-256 envelopes, consistent snapshot
metadata and complete non-conflicting pulse ranges. Missing chunks stay rejected.

15/15 targeted synthetic test groups passed, including single-profile conservatism,
loaded-library checks, multi-profile contrast requirements, common-only ambiguity,
conflicting repeats, missing/timing-uncertain data, label independence, limits,
determinism, original-input preservation, CLI round trip, canonical chunk integrity
and freeze/re-entry protection. The old A/B training groups each matched 5/5 of their
own samples (training recall only); all five old DSC presses remained insufficient.

The four separated physical validation presses were evaluated once after freeze.
See [the historical result table](../../docs/3B-5F.03_VALIDATION.md). That run used
the original frozen code, before this single-profile fix; it was not rerun and is
not claimed as validation of the corrected code. Only code, synthetic tests, frozen
hashes and the small result table are public; actual learned profiles, RAW and
verbose diagnostic exports remain private.
