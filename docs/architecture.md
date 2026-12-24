# Architecture And Safety Contract

## System Boundary

The implementation is a libfprint user-space driver. Linux kernel USB support
already enumerates `06cb:0088`; this repository neither owns nor requires a
kernel driver.

libfprint owns the public fingerprint-device API and asynchronous lifecycle.
`drivers/validity-0088/` owns this reader's framing, initialization, secure
session, capture, enrollment, verification and cleanup. USB transport and OS
integration stay at the libfprint edge. Descriptor discovery does not OPEN the
device. Registered OPEN selects bounded plaintext diagnostics, authenticated
cached transport, or calibrated transport; only the explicit
[isolated beta](#isolated-registered-beta) admits registered biometric actions.
The private four-view pilot is a separate candidate. Ordinary system
authentication stays behind a separate gate. The
[README mode table](../README.md#development-commands) owns operator selectors
and launch instructions.

## Dependency Direction

```text
fprintd or libfprint example
        -> libfprint public API
        -> validity-0088 device state machine
        -> libgusb
        -> 06cb:0088 hardware
```

Offline trace and state-machine tests may feed sanitized byte fixtures into
driver-owned parsers; fixtures never become runtime configuration.

- `validity.c` owns class registration, OPEN/CLOSE, calibration and the one-use
  acquisition child, including encrypted exchange, worker lifetimes and
  settling the reader after a capture ends without an image.
  Acquisition stays with calibration because both use the private encrypted
  exchange and response handlers.
- `validity-actions.c` owns the registered biometric action state machine,
  scoring and typed print codec, and alone owns admission of captured views
  and rearming between views and actions.
- The two share state through `validity-private.h`; private callers prepare OPEN
  through `validity-native-open.h`.
- The ordinary library compiles `validity-pairing.c` (cached snapshots, shared
  key/crypto helpers) and omits `validity-pretls-pair.c` (fresh-store ceremony,
  its directory state and exclusive writers); only the offline ceremony suite
  compiles the latter, with the same snapshot validator. Registered OPEN reaches
  strict cached TLS via `validity_start_strict_tls_handshake`, never provisioning.
- The cached-TLS, pairing snapshot, ceremony and TLS crypto suites define
  `VALIDITY0088_RESEARCH` before including driver sources. Only those offline
  builds compile the synchronous handshake and its exclusive parsers, legacy
  identity loaders and generators, shared-key and OSB derivation, and
  flash-write orchestration and builders. The switch provides no runtime
  fallback for OPEN.

## State Ownership

| State | Owner | Default treatment |
|---|---|---|
| Windows fingerprint database | Windows biometric stack | Preserve; never read into Git or modify from Linux |
| Device flash and certificate store | Physical reader | Preserve; persistent writes need a gated hardware task |
| Linux pairing keys and certificates | Isolated test state or fprintd state directory | Task-local state first; never commit |
| Linux fingerprint templates | Isolated caller or fprintd storage; driver owns typed print publication | Create only during explicit enrollment; preserve old prints, reject incompatible formats, never commit |
| Raw USB captures | Local evidence directory | Sensitive, ignored, sanitized before any retained derivative |
| Sanitized protocol fixtures | This repository | Exclude biometric data, identifiers and live secrets |

## Protocol Evidence Order

When sources disagree: (1) repeatable observation from this reader under a
recorded state; (2) a controlled working Windows USB trace from the same
revision; (3) the installed signed Windows driver; (4) upstream libfprint
contracts and related open drivers; (5) the imported community implementation.
Static binary analysis supplies hypotheses; it never by itself authorizes a
device command.

## Research Source Selection And Retention

Maintained code lives in `drivers/validity-0088/`; build and test entrypoints in
`tools/`. Private packets in `.work/` are evidence for a named input domain and
outcome, not interchangeable implementations; preserving one does not select it.
Observations: [findings index](protocol-findings.md#question-and-candidate-index);
dependencies: [research plan](implementation-plan.md#current-direction-and-dependencies);
prior decisions: [research history](research-history.md). Invariants and source
selection stay here.

Reuse a component only from the source that passed the relevant boundary,
including its regression proof; a preparation-only PASS, checkbox, timestamp or
matching function name is insufficient, and a failed experiment stays failed.
Name the specific component borrowed.

| Component | Selected private source | Boundary |
|---|---|---|
| Candidate-fetch observer | `.work/windows-matching-research-20261005/quantum-wrapper-core-fetch-index-20261012/` | Qualified pre-call index and fetch observation; supersedes `quantum-wrapper-core-20261012/`, whose pinned resources may still be referenced. |
| Full250 representations | `.work/windows-matching-research-20261005/quantum-gallery-full250-representation-20261021/` | Serialization/restoration qualified for the first three fixed inputs; preserve complete records and the frame domain. |
| Collection graph | `.work/windows-collection-contract-20261009/graph.py` | Model and seven bounded original comparisons qualified. |
| Collection payload codec | `.work/windows-collection-contract-20261009/codec.py` | Source/model and synthetic proof accepted. |
| Windows replay control | `.work/windows-replay-control-20261020/` | Sole owner of guest lifecycle; experiment packets supply no competing live control path. |

The table admits no execution and widens no result's domain. Keep referenced
evidence at its recorded paths and bytes (moves or symlinks break absolute
references and identity checks). Never delete or rewrite failed attempts, frozen
source, captures, expected frames, review receipts or referenced build/tool
environments as housekeeping. Remove disposable caches and unreferenced build
outputs only after checking recorded dependencies and process use; VM disks,
snapshots and enrollment/pairing state are not disposable.

## Mutation Classes

- **Class 0, offline:** builds, parsing, binary inspection, fixture tests.
- **Class 1, enumeration:** USB discovery and libfprint driver selection without
  opening a fingerprint session.
- **Class 2, volatile session:** commands expected to reset on close, unplug or
  power cycle, after the exact sequence is known.
- **Class 3, host persistence:** creating or deleting Linux pairing or
  fingerprint files in an isolated state directory.
- **Class 4, device persistence:** pairing ownership changes, flash erase/write,
  firmware-extension writes, database changes, or resets with uncertain
  persistence.
- **Class 5, authentication integration:** fprintd service overrides, PAM,
  login, screen-lock or sudo changes.

Classes 0–1 are the default lanes. Class 2 needs a bounded command transcript
and recovery step. Classes 3–5 need an explicit task, pre-change evidence and
post-change verification; Class 4 also a Windows interoperability check;
Class 5 also password fallback and a recovery session before modification.

## Proven Implementation Boundary

Upstream Ubuntu libfprint has no match for `06cb:0088`. A bounded Linux probe
reproduced status `0x04af` at `0x43 0x02`. The working Windows trace's normal
path: 661-byte normal capsule, `0x5b`, `0x01`, `0x19`, `0x1a`. Its
fresh-certificate pass: normal capsule, `0x5b`, 6117-byte clean capsule, `0x4f`,
`0x01`, `0x50`, `0x1a`, TLS.

The normal capsule matches the repository byte-for-byte. The imported 5797-byte
frame differed from the signed driver's clean capsule and was removed. Only the
offline research ceremony loads the local 6116-byte payload, after length and
SHA-256 validation; the ordinary driver never does. Keep raw trace and capsule
out of Git. Pitfall: loading the Windows driver entered the fresh-certificate
path and may have changed device certificate state; fresh pairing stays behind
the Class 4 gate with a Windows interoperability check.

The pre-TLS ceremony owns response assembly and CSR bytes. It requires status
`0x0000` before each next command or host publication, including split
certificate and peer replies. The issued certificate must declare 184 bytes and
echo both generated host coordinates. It reuses `validity-crypto.c` (PRF) and
`validity-pairing.c` (key generation, coordinate export) and owns exclusive
cert/key/peer persistence. [Fresh-store provisioning](#explicit-fresh-store-provisioning)
never truncates or replaces existing material. Publication is sequential; a
failure leaves partial state with no multi-file or device rollback. Cached
snapshot admission and UUID policy are separate.

## Capture Construction Boundary

`validity-capture-builder.c` owns ordinary capture-command construction: a
synchronous, offline-capable ROM33 builder over explicit in-memory resources and
calibration inputs. A small GLib-only header (included by `validity.h`) owns its
input types and ROM/mode declarations; this is internal, not public libfprint
API. The caller owns immutable spans throughout the call; the builder validates
the admitted profile, copies before edits, retains no input, and returns
independent memory freed with `g_free()`. Failure returns NULL with length zero;
unsupported domains fail closed. The header owns exact resource, scalar and
extent constraints.

[Cached session admission](#native-cached-session-admission) and
[acquisition](#native-acquisition-and-extraction) own resource lifetimes. No
loader or replay fallback; fixtures are synthetic; vendor templates and private
calibration data stay outside Git. Factory fallback, alternate profiles, generic
properties, register edits and enrollment-mode generalization stay out of the
ordinary builder.

The additive calibration-command entrypoint takes the same template and static
spans, mandatory nonconstant 56-byte S68, and S80 either absent (`NULL,0`) or
8512 bytes. It selects mode 0/flags 430, operation 02, argument6=0, C294=2/C4c=1,
stride 152, header rows 337, NULL properties. It emits only the edited template,
empty tag17 and translated records (six initially, 42 with S80); no baseline or
ordinary configuration/mode2 nodes. The caller must establish that S80 came
from an accepted initial calibration. Reuse the ordinary builder's resource
admission, compression, prefix edit, scaling and optional post-edit without
widening its API domain. An explicit-input synthetic reference must precede this
C extension, and its proof never permits sending a calibration command to
hardware.

`validity-protocol.c` owns fixed calibration-record request encoding and bounded
response decoding: it validates the whole plaintext frame before publishing
copied selected fields and represents missing records as absence; its header
owns limits and selection rules. It exchanges no commands and does not enter
vendor preparation, retry or dispatch paths; live reads need separate admission
of the command and session transcript.

The one-use Class 2 [record-read](protocol-findings.md#calibration-record-request-boundary)
and [calibration](protocol-findings.md#fresh-calibration-producer-boundary)
trials constrain supported inputs; they give no runtime fallback or permission
to repeat. Keep paired raw acquisitions and session lineage private. The
[maintained OPEN child](#native-calibration-preparation) owns calibration.

## Matcher Research Boundary

The target runtime is the native libfprint driver. The signed Windows matcher is
an offline reference for preserved local inputs, never a Linux runtime
dependency. A replacement extractor/matcher must pass a predeclared saved-corpus
experiment before driver integration, and still needs live negative and
lifecycle proof. Private evaluators own research transforms and scalars until
then.

Enrollment fusion cannot repair the tested NBIS probe's failure to meet
Bozorth's minimum feature count. Never infer the vendor feature family from
allocation sizes or wrapper return codes. No whole vendor algorithm port or
learned-model runtime is selected. Rejected matchers:
[research history](research-history.md#matchers-tried-and-rejected).

### Selected Native Feature Research

The private extractor reference covers the observed 144×56, one-level,
one-octave configuration; output ends at ordered records of 128 binary decisions
before projection. Original machine instructions and opaque 128→64 projection
banks stay in the private comparison oracle, out of the driver and its
dependencies. Every vendor-derived table, scalar and seed needs recorded
provenance; independent replacements need numerical equivalence evidence.
Proprietary inputs without that provenance block production adoption even when private
parity passes.

Extending the reference domain first requires qualifying synthetic whole-strip
composition, intermediate arithmetic, point bounds and memory lifetimes; reject
other domains as `DOMAIN_UNSUPPORTED` before comparison. Never drop points or
substitute arithmetic to pass a case. Synthetic coverage never authorizes
biometric reads. The Windows reference combines Quantum and ASP.

Research retains each accepted sample separately; native experiments preserve
accepted source identities, explicit comparison semantics, finite work,
numerical proof and private custody, and preparation alone admits no biometric
reads. Windows can score direct views without eligible stored relationships, and
graph traversal/augmentation can change statistics and suppress later fits. The
native matcher compares samples separately; Windows projected-descriptor gates
and score calibration do not transfer to native preprojection inputs.

The pair owner ports the accepted full-128-bit reciprocal-location matching and
exact rigid-support semantics without changing the extractor (see
[Native Component Adoption](#native-component-adoption)); the pinned Python
implementation is synthetic differential proof, not a fallback. The
[historical thirty-gallery rule](research-history.md#thirty-gallery-pilot-and-fixture)
required every comparison to finish and two supports at L ≥ 6, above the
observed development negative maximum U = 5; work-limit exits are inconclusive.
The [registered beta](#isolated-registered-beta) owns its own decision rule.

## Native Component Adoption

**Pair matcher.** `validity-feature-match.c/.h` is the driver-internal pure C
pair owner. It accepts borrowed records of canvas coordinates and full 128-bit
descriptors (ordinals from input position) and never extracts images or loads
files, vendor tables, configuration or another runtime. The
[isolated beta](#isolated-registered-beta) uses it for four-view consistency and
verification. The raw-frame correlation/template implementation is retired;
native capture keeps its image decoder in the protocol owner, and the extractor
alone owns row reversal. Retiring correlation neither selects beta opt-in nor
migrates/deletes stored prints.

- Input: 0–250 records per image, signed 32-bit coordinates on the 144×56
  canvas, exactly 16 descriptor bytes; NULL with nonzero count is invalid. The
  private binary adapter's five unused fields are not core inputs.
- Preserve alternate descriptors per location, unique reciprocal location
  minima, original-ordinal tie breaks, both ordered anchors, inclusive two-pixel
  residuals, six-pixel separation, spread, and independent deterministic
  support/upper witnesses.
- Orders: location (y,x); candidate IDs follow query-location order; greedy
  geometry (distance,query-y,query-x,gallery-y,gallery-x); support key
  (-L,-U,distance-sum,anchors); upper key (-U,-L,distance-sum,anchors);
  descriptor alternatives choose minimum (distance,query-ordinal,gallery-ordinal).
  Keep complete diagnostic output.
- Inputs immutable; outputs own their arrays; no logging or serialization of
  coordinate/witness data. Empty inputs are valid. Invalid input, unsupported
  domain, exhausted work and allocation failure are explicit failures, never
  zero-support or NO_MATCH, and publish no partial result.
- Per-pair budgets reset on entry; caller limits may only lower the ceilings
  5625000 distances, 5602500 hypotheses, 200000000 residuals, 200000000 spacing
  checks. Increment before checking, including the first over-cap count in
  diagnostics. Signed 128-bit intermediates keep radical comparisons exact; no
  floating point. Process CPU/wall limits and binary transport belong to the
  private test adapter.
- Canonical synthetic C tests and a private full-output differential against the
  frozen source must pass before adoption claims; saved feature arrays are a
  separate regression lane, and biometric data stays out of fixtures. It selects
  no enrollment format, gallery size, decision rule or shared libfprint matcher
  API.

**Calibration.** `validity-calibration.c/.h` produces calibrated state from
explicit values: the decoder's projected `ValidityCalibrationRecords` (S68 and
reference both required) and borrowed raw-transfer bytes with requested,
returned and body lengths all 51224. Transport success and no short transfer are
the caller's responsibility. Geometry: 152-byte stride, 112 rows, three planes
plus 152 trailing bytes; only the second plane contributes, averaging consecutive
row pairs with integer truncation to 152×56. No resource, device or filesystem
access.

- Two synchronous stages, one opaque immutable state owner. Initial stage:
  bypass block transform, disable quality rejection, compute terminal reference
  score, publish owned S68/S80 only when score<=200. Baseline stage: initial state
  only; transform nine 16-byte blocks per row from offset 8; publish an
  independent complete state only when at most 14 quality rows exceed 150.
- Preserve floor on negative transform intermediates, signed division toward
  zero in terminal scaling, saturation, selected row/column ranges and quality
  mean/peak. Complete state keeps initial score/quality and baseline quality.
  Const views live as long as their state; a failed baseline never changes the
  initial state.
- NULL/invalid arguments, missing records, unsupported extents, terminal
  rejection, baseline quality rejection and allocation failure are distinct
  outcomes; every failure publishes no state. Scalar diagnostics carry validity
  flags and cover only computed stages. It is an accepted-state producer, not a
  vendor dispatcher/status emulator: absent records refused before math, no
  invented lookup status, rejected S80 not exported. Constant S68 is not rejected
  here (the command builder keeps its nonconstant condition). No callback, retry,
  persisted state, command assembly or driver activation. Synthetic differential
  proof and a reviewed saved calibration regression precede adoption claims.

**Extractor.** `validity-feature-extract.c/.h` is the pure internal C extractor
called by native acquisition. It accepts exactly 8064 immutable raw bytes,
performs the one row reversal, and borrows explicit spans: 49 orientation
weights, 360 cosine and 360 sine values, 29 region triples, 128 aggregate-index
pairs and two binary64 scalar bit patterns. Response thresholds are the selected
5592/168 constants. Resources must pass structural/index/support guards; scalars
must be positive and finite. Fabricated resources prove mechanics and safety;
the maintained mathematical profile supplies the qualified view, which
acquisition selects explicitly. The extractor embeds no private table or
checksum gate.

- Result: count 0–250, a class boundary and ordered records (signed global x/y,
  class, strength, region, quality, final angle, 16 descriptor bytes) in a
  separate extractor record type; do not expand the pair matcher's input type.
  Empty extraction succeeds; invalid input, unsupported arithmetic/address/
  resource domain or environment, and allocation failure publish nothing.
- Preserve explicit 32-bit wrap, arithmetic floor shifts, truncating division,
  trap checks, the exact 9510 sorting behavior and payload association. Fixed
  scratch, nine tiles, 125 raw peaks per tile, 500 working slots and 250 final
  records bound work and storage; no configurable budgets or retained state.
- Support only x86_64 IEEE binary32/binary64: nearest rounding, no FTZ/DAZ, all
  MXCSR and x87 exceptions masked, no excess precision, fast-math reassociation
  or contraction. Check controls before any floating operation and never change
  the caller's; keep separate rounding per source operation. Float-to-signed32
  admits only finite binary64 in [-2147483648.0,2147483647.0], tested before
  casting. Reject anything else rather than altering the algorithm.
- The frozen private source is the differential reference (273 synthetic images,
  160 sorting cases; compare all final fields and payload association). No
  maintained trace, serialization or diagnostic-map API. Saved-image extraction
  needs its own reviewed bounded packet. No projection bank, matcher decision,
  template format, enrollment policy, resource loader or hardware operation.

### Private Native Enrollment-State Proof

The private [thirty-gallery state proof](research-history.md#thirty-gallery-pilot-and-fixture)
is a regression fixture; its support rule applied only to that experiment.
Registered print and action semantics belong to the
[isolated beta](#isolated-registered-beta).

### Native Driver Integration Direction

Extend the existing driver and libfprint persistence path; keep extraction and
pair math pure; follow the [module ownership map](#dependency-direction). Do not
enable native features via the experimental correlation flag or inherit its
eight samples, contrast filter, raw-image format or captured-command fallback.

Keep three input classes distinct: reproducibly generated extractor resources,
explicitly admitted capture-program resources, and volatile device/session
calibration. Typed consumers keep structural validation and ownership; no
generic profile registry, filesystem search or resource service. Known
mathematical recipes do not authorize capture programs or distribution.

The selected extractor profile is standalone mathematical: the qualified
trigonometric, angle-scalar and seeded pattern-construction recipes plus the full
Gaussian weight formula. Its unused weight at (6,6) is 5 (historical profile: 0);
preserve this, and never patch the generated value to resemble historical data.
Qualification required equality of all other inputs, proof the changed entry is
unreachable by maintained consumers, then synthetic extraction proof.
`validity-feature-profile.c/.h` owns the immutable typed resource view and
identity; a reproducible Python generator owns the checked-in data, using only
the mathematical recipe (no saved arrays, proprietary binary or runtime file
access). Normal builds consume the constants; offline checks regenerate, compare
and run the extractor with them. The profile adds no capture resources or
enrollment policy; explicit-resource extractor calls stay valid for their
qualified domains.

The isolated beta uses libfprint `FpPrint` persistence with explicit
representation/resource/policy compatibility and bounded typed data. Persist
only fields selected consumers need. Reject incompatible NBIS/correlation data
without fallback, conversion or deletion. Publish a print only at successful
enrollment completion; progress exposes no provisional biometric data.

Before choosing production enrollment count, retention/coverage/quality, retry
limits or decision parameters, predeclare a development assessment contrasting
stationary held-contact samples, empty-reader attempts and deliberately
repositioned captures, retaining contact/session lineage locally; assess
contribution to enrolled evidence and genuine/wrong-finger behavior, counting
failed and unfinished attempts. Experiment-only labels never become runtime
inputs.

<a id="enrollment-view-count"></a>
**Superseded 2026-12-16 by twelve views** (Windows' target; [margin and view
count](protocol-findings.md#verification-margin-and-view-count)). Four-view
prints still verify. The original record follows.

**Decision — registered beta enrollment count (four distinct views).** The
beta's enrolled print is four distinct repositioned views under the one-support
L≥6 rule: the smallest chronological prefix that saturated genuine recognition
in the predeclared assessment (two-view prints 9/12 and 3/12 versus 10–12/12 at
four; `D-first4` 12/12; all wrong-finger probes rejected). It reuses the beta
owner, matcher and `FpPrint` persistence, and versions the print policy so prior
two-view prints are refused (re-enroll on upgrade); a further policy version
reverses it. It supersedes the earlier two-view decision. A 75-record enrollment
floor (Windows minimum quality 30 on the shared 250-record scale) was added as
partial-contact hardening; it never fires on saved genuine captures (244–250
records). **Rejected:** two views (under-covers); ~12 Windows-like views (no
offline gain for this user); feature-side diversity admission (no inter-view L
cutoff separates held from repositioned — held max 45 < repositioned max 59;
reopen only with a genuinely new separating signal); device release detection
(no release indicator in Linux or Windows traces; operator-cued repositioning
plus the consistency/distinctness gate suffices). **Reopen if** hardware or fresh
multi-session recognition shows four views give no gain over two, or that four
distinct placements fail enrollment too often.

Asynchronous CPU work owns immutable input/state/resource lifetimes until
completion and never touches device/SSM/FpPrint objects; the main context checks
action identity and cancellation before publishing. Check floating controls on
the extraction thread. Measure supported worst-case total-operation and
cancellation latency before selecting a responsive live policy.

Native calibration is the qualified asynchronous OPEN child. The prepared native
parent owns open-session resources, including the profile later generated
capture needs; registered calibration requires the explicit selector below and
registered acquisition the isolated beta opt-in; ordinary system activation is a
separate gate. Never call the OPEN-only child from enrollment. Missing resources
refuse before device work. Activation requires live transcript/preservation
admission, teardown proof, and resolved open-time latency and any reader-empty
calibration requirement.

### Private Two-View Enrollment Experiment

The private FP3 policy `research2-consistent-one-L6-v1` (process-local
callbacks) keeps an identity separate from the thirty-gallery format and the
registered beta. Pitfall: its [trial](protocol-findings.md#private-two-view-public-enrollment-and-verification-trial)
missed a genuine probe despite enrollment consistency, so consistency and
duplicate rejection do not ensure a new placement or coverage.

### Isolated registered beta

The isolated beta enrolls twelve distinct repositioned views, as Windows 10/11 does (target 12), under the one-support L≥6 rule through libfprint's registered actions. It was raised from two views to four because two-view prints recognized 9/12 and 3/12 genuine probes versus 10–12/12 at four views ([coverage screen](protocol-findings.md#four-view-coverage-screen), [saved four-view replay](protocol-findings.md#offline-replay-of-the-saved-four-view-print)), and from four to twelve because live four-view verification sat at the threshold on 2 of 10 genuine touches while the offline margin keeps growing to twelve views ([margin and view count](protocol-findings.md#verification-margin-and-view-count); [decision record](#enrollment-view-count)). It is validated at build and unit level by the isolated libfprint meson suite, including the registered enroll/verify/identify/reload test and enrollment retries.

**Admission.**
- `VALIDITY0088_ISOLATED_BETA=1` is sampled at device construction; no former experimental matcher flag enables it. Without it the default path keeps refusing biometric actions.
- It uses the qualified local capture template and read-only pairing admission. Registered file-selected beta OPEN requires bounded initialization disabled (selector unset or not exactly `1`; `VALIDITY0088_BOUNDED_INIT=0` selects this explicitly) and the qualified absolute `VALIDITY0088_CAPTURE_TEMPLATE_FILE`. The [pre-staged private context](#explicit-capture-resources-for-registered-open) keeps its precedence. Missing resources or a bounded-diagnostic conflict fail before reset, claim or device commands.
- The prepared OPEN session owns the acquisition resources. A fresh session admits any action. A clean, drained action of any kind (a completed enrollment, a match, a no-match or a refused-capture retry) leaves the session ready, and the next action rearms a fresh acquisition. Admission depends only on that state, never on the action kind: fprintd identifies before every enrollment within one claim. A cancelled action also leaves the session ready when the reader ended idle: an armed capture or finger-up program is stopped (`04`, `52`) before the action completes, as Windows' cancel does. Any other failure needs a new OPEN. Rejecting an incompatible print before acquisition leaves the current admission unchanged.

**Enrollment.** Twelve accepted views, with an intermediate stage reported for each non-final view. Each touch is checked when it is captured. A touch is refused if it is invalid, has fewer than 75 retained records (partial contact), scores L ≥ 36 against a retained view (a finger still resting or a repeated placement: an `FP_DEVICE_RETRY_REMOVE_FINGER` retry), or scores L below 6 against every retained view. As in Windows (study L7 §4.2), the L ≥ 36 test runs only until six touches have been refused for it or for low quality; after that such touches are admitted, so an enrollment of similar placements still completes (live 2026-12-16 without this valve: 11 of 18 attempts refused, `.work/twelve-view-recheck-20261216/`). L 36 stands in for Windows' overlap threshold of 150 reselected correspondences, which is defined on Windows' own matcher. The first touch is never tested, as in Windows. Support by any retained view, not only the first, lets the print grow into regions the first view does not cover; Windows checks no consistency at all, so this keeps a same-finger guard without limiting coverage. The first view anchors the print only once a later touch corroborates it at L ≥ 6. Until then, each touch it does not support is held as a further candidate first view, using the view slots and dropping the oldest when they are full. The first candidate a new touch supports becomes the anchor. A wrong or poorly placed first touch therefore costs extra touches instead of locking the enrollment: saved genuine pairs clear L ≥ 6 only about half the time (8 of 15), so an arrival-order anchor was not reliable. A later touch that no retained view supports is held the same way, up to three, dropping the oldest, and is still reported as a refused touch. It joins the print once a later accepted touch supports it at L ≥ 6, and each view it adds is reported as its own stage. A held touch that is by then the same contact as a retained view (L ≥ 36, while that test runs) is dropped, and is not counted as an overlap refusal. Held touches never support each other, so every view joins through the print, and a held touch that never links is never admitted ([held enrollment touches](protocol-findings.md#held-enrollment-touches)). The one exception: while the print has fewer than four views it is provisional, and an unsupported touch that supports two held touches restarts it from those three, discarding the old views. A restart that leaves three views is reported as a retry, so two wrong touches that anchored the print no longer lock enrollment ([provisional print restart](protocol-findings.md#provisional-print-restart)). A refused touch is reported as an `FP_DEVICE_RETRY_GENERAL` progress at the unchanged stage count and captured again. Every touch, accepted or refused, counts as an attempt, as in Windows. After 18 attempts (Windows' target + 6), enrollment completes with the views it holds if there are at least four, the previous policy's size; with fewer it continues, and the beta never fails for refused touches (the client cancels). Windows' other valve, admitting near-duplicates after six refusals, is ported too (see the L ≥ 36 test above). A failed acquisition or an incomplete comparison still fails enrollment. After each touch, accepted or refused, the acquisition rearms at once, as Windows does ([held-contact control](#held-contact-control)). The 75-record floor maps Windows admission's minimum quality 30 onto the 250-record scale; saved genuine captures retain 238–250 records. Success publishes a versioned host print (policy `isolated-views-aligned-v3`) with its ordered views, four to twelve. Admission keeps the L ≥ 6 support test: it decides whether the print grows connected, not whether a finger is accepted.

**Verification.** Admits only its compatible typed formats: the current policy and the previous twelve-view policy (`isolated-views-one-L6-v2`), each with four to twelve views, and the earlier four-view policy with exactly four. Stored views do not depend on the decision rule, so earlier prints are verified with the current rule (re-enrolling four-view prints gives them the wider margin). It takes one fresh acquisition and compares it against the print's views. A view supports the query when L ≥ 4 and the median descriptor distance across the aligned overlap is at most 4L + 12. The matcher fits the representative witness's inliers rigidly, carries every query record into the gallery frame, and pairs each one with the nearest gallery record within 2.5 px. An unmeasured median never supports. Any supporting view matches. Counting fitted points alone (L ≥ 6) left a different finger one point below acceptance: 6.3% of wrong-finger probes reached L 5 against twelve-view prints. Windows weighs agreement across the whole aligned overlap instead, and on these touches the median carries that signal. In combined form the rule is L + (52 − median)/4 ≥ 10, one point above the lowest line that keeps genuine acceptance, for margin. Wrong fingers peak at 4.8, checked with each wrong finger held out of fitting and against the private Windows judge ([offline benchmark](protocol-findings.md#offline-benchmark-and-windows-scoring-signals)). A capture that is invalid or has fewer than 25 retained records (Windows' verification minimum, quality 10) is not compared. It is reported as an `FP_DEVICE_RETRY_GENERAL` match error, and the action completes cleanly, so the client can ask for another touch on the same OPEN.

<a id="held-contact-in-verification"></a>**Held contact in verification.** This reader re-captures a finger left resting (the finger-up wait only slows it). A verify or identify touch that would be a no-match and scores L ≥ 36 against the OPEN's last scored verify/identify touch is the same contact: it is reported as an `FP_DEVICE_RETRY_REMOVE_FINGER` match error instead of a no-match. fprintd 1.94.5 retries it at once without counting a PAM attempt (`device.c` `verify_cb`; `pam_fprintd.c` acts only on done results), so one placement costs at most one attempt. A match is never refused. Live through a private fprintd with a pam_fprintd-like client (2026-12-15, `.work/held-contact-pam-20261215/`): a re-captured resting finger was reported as remove-finger and cost no try, a resting enrolled finger matched at once, and a second separate tap was scored. In that run the finger-up wait after a no-match held for the whole 9.5 s rest and ended on the lift, unlike the tap-tool runs. A second fprintd run (2026-12-16, `.work/cancel-recovery-pam-20261215/`) logged it: reason 5 about 0.2 s after the program, then reason 6 only at the lift, 8 s later. Why the tap tool sees reason 6 at once is not yet known. The last touch lives in the OPEN and is cleansed with it; enrollment neither reads nor writes it. Windows has no such rule (it waits for finger-up before a verify instead); this one is kept because it was confirmed live.

**Identification.** Applies the verification rule to each gallery print in gallery order and reports the first print with any supporting view; scores are never compared across prints, as in Windows' [identification order](protocol-findings.md#identification-order). Prints of another format or policy are skipped. A gallery with none compatible, including an empty one, still captures and reports no match, as libfprint's host-matching drivers do; fprintd runs exactly that identify, counted as one extra enrollment stage, before every enrollment. No match is a clean result, not an error. A refused capture is a retry, as in verification. A comparison failure fails the action, as in verification. False-accept exposure grows with the gallery size, so the hardware session includes multi-finger trials.

**Lifecycle.**
- Keep samples provisional until successful completion. Drain workers and reject stale or cancelled actions before publication. Device and print publication stay on the action's main context.
- After a failure, or a cancellation that did not leave the reader idle, finish the action, use public CLOSE with a fresh or null cancellable, then fresh OPEN. Report cleanup errors and discard an instance whose close fails. Never recover by repairing pairing, resetting ownership or erasing state.
- **Sleep.** libfprint tells the driver about a system sleep only while an action runs. That action then stops waiting for a finger (`04`, `52`, as Windows does), turns the light off and parks; a touch already being read or scored is finished first, and one that needs a retry is asked for again after the resume. libfprint is told the driver is ready only when nothing runs on the reader. On resume the action replaces the whole session by the OPEN sequence (USB reset, claim, plaintext setup, TLS, calibration), keeps its accepted views and waits for a finger again, so the client's request survives. A claim that slept while idle is found at its next action: `CLOCK_BOOTTIME` minus `CLOCK_MONOTONIC` grew since the session was made. The session is always replaced, even if the reader kept it: that costs about a second and needs no guess about what the reader remembers. A replacement that fails ends the action like any other failure (new OPEN); one that is cancelled leaves the session stale, and the next action replaces it. Rejected: letting libfprint cancel the action, which fprintd reports as an unknown error and `pam_fprintd` answers by giving up.
- **Removal.** A reader that leaves ends the action with `FP_DEVICE_ERROR_REMOVED`, which fprintd reports as disconnected; a parked action is ended too. An unplug first fails the running transfer with an ordinary error, and the reader is reported gone about 0.3 s later (live 2026-12-24), so an action that ends on a failed transfer waits up to a second for that report before it ends with its own error. The action is never moved to the reader that replaces it. libfprint refuses to close a suspended device, so fprintd would keep offering a reader removed during a sleep beside the new one, and a claim released during a sleep could never be made again; `patches/libfprint-close-while-suspended.patch` corrects that (and the abort it would expose when the machine wakes during such a close) and belongs upstream. Not corrected: libfprint also drops a resume that arrives before the suspend has finished. That needs a reader that hangs past logind's limit (five seconds by default), and then fingerprint use stays refused until fprintd exits, 30 s after its last client.
- **Light.** The light shows Windows' programs (study `GAPS-CLOSED.md` G14, byte layout confirmed in its builder and, for the scan light, in a capture): scan before each capture; accepted (500 ms) after a match or a completed enrollment; refused (750 ms blink) after a no-match or a refused enrollment touch, which the next scan light waits out; off after a cancellation and before sleep. Before this the scan light stayed on after every action, up to its own three-minute limit. A retry, and an identification with no prints to compare (fprintd's check before a first enrollment), leave the scan light on. The light is only a signal: a refused light is ignored, and after an unanswered one the result stands and the session is replaced at the next action. (The scan light is part of preparing a capture, so there a refusal fails the action.) If the transfer itself fails, the reader may be gone, so the action fails and nothing is published.
- **Refused stop.** If the reader answers `04` or `52` with anything but success or `0412` (nothing to stop), its program may still be armed, and arming over it takes the reader off the bus. The session is then replaced before the next capture. Not seen on hardware.
- The [earlier hardware smoke](protocol-findings.md#isolated-registered-beta-hardware-smoke) covered an earlier two-view candidate; the [post-restart genuine miss](protocol-findings.md#post-restart-verification-miss-and-saved-print-coverage) is contrary evidence. The [private four-view pilot](protocol-findings.md#four-view-pilot-cue-ordering) is a separate build and print, not the maintained beta.

### Reusable Private Development Corpus

The corpus separates development from reserved evaluation by session and contact. The collector alone owns the stored-order 144×56 strip (8,064 bytes) and ordered normalized features. Retention requires explicit admission and atomic per-session custody; keep both out of logs and Git. Offline extraction must reproduce the ordered features on the pinned profile. The driver exposes no public raw-capture API.

The manifest fixes enrollment, queries and partitions. Keep original labels, UNKNOWN controls, failures and unrun slots. Never replace a failure, infer a label from a score or join a pair across acquisitions. A deadline cancels and drains through normal cleanup. Only development data may inform tuning. Freeze code, profile and policy before a one-use reserved evaluation against the predeclared baseline; reserved results never feed retuning. Consulting the second touch after a NO_MATCH measures an offline retry.

Contracts: `.work/reusable-corpus-20261115/contract.md` and `benchmark-contract.md`. The [interrupted study](protocol-findings.md#interrupted-reusable-corpus-collection) left 16 confirmed development captures and an uncertain empty control; a follow-up acquisition kept the original inputs in place, with its controls applying only to itself.

#### Left-index label completion

`.work/corpus-left-completion-20261115/` added two fresh left-index pairs, one per block, each with its own empty control; three uncertain earlier slots and one confirmed final touch stayed outside scored pairs. The evaluation kept the six policies and the fixed 21-row order per block. Its [reserved release](protocol-findings.md#left-index-completion-results) is spent.

### Private Experiments Closed

- **Genuine-miss diagnostic:** the original probe was discarded; the [two-probe diagnostic](protocol-findings.md#private-genuine-miss-diagnostic) tested extraction repeatability and gallery coverage on other inputs. It grants no permission to collect replacements or retune the rule.
- **Thirty-gallery pilot:** process-local acquisition override, a separate RAW print and fresh public OPEN/CLOSE per sample ([history](research-history.md#thirty-gallery-pilot-and-fixture), [audio-paced result](protocol-findings.md#audio-paced-thirty-gallery-pilot)). It enables no registered actions.
- **Same-session enrollment:** reusing TLS and complete calibration with repeated capture preparation worked. Only the [isolated beta](#isolated-registered-beta) owns registered readmission.

### Held-Contact Control

A held finger produced a second decoded frame without a new placement; the `02` classification establishes contact only, and the device reports no release ([delayed replacement](protocol-findings.md#delayed-replacement-after-rearm), [history](research-history.md#held-contact-is-not-a-new-placement)). The separating evidence is the detection time after the wait begins: about 110–160 ms for a resting finger, and 2.3 s or more for every observed fresh placement ([resting contact at arm](protocol-findings.md#resting-contact-at-arm)).

**Decision (Windows parity).** An ordinary capture reports no release, and Windows enrollment does not wait for one: it re-arms at once and captures a finger still resting on the sensor (Windows waits for finger up only before verify and identify captures) ([Windows re-arm](protocol-findings.md#windows-re-arm-and-held-contact)). So does this driver. Enrollment admission refuses a touch that scores L ≥ 36 against any retained view as the same contact, reported as an `FP_DEVICE_RETRY_REMOVE_FINGER` retry; Windows refuses near-duplicate enrollment samples the same way. On saved data, three holds scored L 44, 45 and 92, and real new touches of the same finger at most 59, 2.7% of them at or above 36 ([screen](protocol-findings.md#held-contact-similarity-screen)). A false refusal costs one extra touch. A finger captured twice without moving can agree on more points than the matcher's work budget counts (seen live on 2026-12-15). Every similarity check (the resting and overlap tests, and the support a new view needs) treats that exhausted comparison as the most similar there is; only the verify/identify match decision treats it as an error, so authentication fails closed. A capture the reader ends without an image is finished on the reader (Windows' zero-length read, then the stop pair; [resets after no-image](protocol-findings.md#reader-resets-after-no-image)) and is a no-image outcome: the parent re-arms at once in the same action, with no retry report (the finger has already left). Verification and identification refuse a no-match touch that is the same contact as the session's last scored touch as remove-finger ([held contact in verification](#held-contact-in-verification)).

**Image quality (Windows parity).** Every capture first passes Windows' row-activity test ([image-quality refusal](protocol-findings.md#windows-image-quality-refusal)). A refused image completes the capture on the reader with nothing more sent, is never extracted, and is reported as an `FP_DEVICE_RETRY_GENERAL` retry ("finger image not clear enough"). In enrollment it is neither an attempt toward the 18-attempt bound nor a rejection toward the overlap valve, as in Windows, where it never reaches the engine. The firmware's header flags (record offset 14) are honoured the same way. Bit 1 (too fast, Windows reason 5) is an `FP_DEVICE_RETRY_TOO_SHORT` retry ("finger moved too fast"), also no attempt. 0x200000 with 0x80000000 is a bad image: it is captured again with no report, and Windows' sensitivity P (100 per device; tag 26 encodes 260 − P) is lowered by 10. Below 10 the driver waits a second and starts again from 100. Live (2026-12-16), ordinary touches and quick taps all had a zero header word.

An earlier rule judged contact detected within 500 ms of arming as resting and discarded it in the acquisition ([resting contact at arm](protocol-findings.md#resting-contact-at-arm)). Live repeats showed it blinked the light on every discarded capture and failed during lifts; Windows' own held captures arrive 0.23–0.40 s after arming, so a time window is not a reliable separator. **Reopen if** a resting finger scores below 36 against the view it repeats.

### Explicit Capture Resources for Registered OPEN

Registered OPEN accepts one explicitly selected local ROM33 capture template through `VALIDITY0088_CAPTURE_TEMPLATE_FILE`. Unset or empty preserves transport-only OPEN. A nonempty selector must be an absolute path to a regular file, opened read-only without following the final symlink, read with a 1689-byte cap and accepted only at exactly 1688 bytes and SHA256 `75041968345339aebaaf6c5e067fe9062fb55f1f3c03ce70e7ef3bca870609d1`. No default path, directory search, bundled template, digest override or pairing-cache addition. Derive the qualified 56-byte static span `12+i` and scalars 333,0,400,380,50,100 in the existing capture-resource representation; existing structural validation still applies.

`validity.c` owns admission and copies the resources into its native OPEN context, sharing context construction with the explicit private preparer (which keeps its idle-action guard). Reject invalid selected inputs and a simultaneous bounded-initialization diagnostic before reset, claim or device commands. The pre-staged private context keeps its precedence. Pairing credentials load read-only through their owner, then the same OPEN/TLS/calibration state machine runs. Selected OPEN succeeds only after COMPLETE calibration; failures follow existing close and cleanup ownership. Never fall back to transport-only success after a selected-resource failure.

The selector alone enables calibrated OPEN; registered enrollment and verification also need isolated beta opt-in, and it grants no system authentication activation. Hardware qualification must exercise the registered public OPEN/CLOSE path with the reader empty, fixed inputs and preserved access/data; the private prepared caller cannot qualify it. Distribution and unattended calibration are separate gates.

### Native Cached Session Admission

The private native OPEN caller uses one explicitly supplied capture profile; the 1688-byte template stays private. A bounded stdin caller may supply it before device creation, independently of the registered selector. Template identity, generated static span and selected scalars need explicit admission on top of the builder's structural checks. None of this authorizes hardware execution or redistribution.

**OPEN modes.** Ordinary OPEN establishes a non-persistent cached session. One asynchronous parent owns USB reset/claim, plaintext setup, strict snapshot TLS, cancellation and teardown, and loads the five-file snapshot read-only before reset, claim or any command.
- Unselected OPEN success means authenticated volatile transport, not capture readiness.
- Selected registered and prepared native admission both require same-session calibration before OPEN succeeds; prepared admission consumes its snapshot and capture resources and cannot accept session-only completion.
- The bounded-initialization diagnostic is a non-persistent refusal before TLS.

**OPEN never persists.** No registered OPEN path may create, rewrite or delete pairing files, repair UUID markers, run fresh pairing, backfill, or send persistent device commands, even with the former repair/Class 4 controls set. Registered ENROLL/VERIFY refuse unless isolated beta opt-in is set. Credential creation, backfill and repair need explicit provisioning execution under the persistence classes; [explicit fresh-store provisioning](#explicit-fresh-store-provisioning) owns that. Fresh-capable synchronous TLS is never an ordinary fallback. No new cache schema, no automatic migration. Live persistent execution needs verified recovery and Windows-interoperability evidence first.

**Snapshot loading.** `validity-pairing.c` owns it behind `validity-pairing-snapshot.h`. Resolve the storage directory once and load only:

| File | Content |
| --- | --- |
| `cert-blob` | 184 bytes |
| `host-key.pem` | one unencrypted private key, at most 4096 bytes |
| `device-ecdh-pubkey.bin` | 64 bytes |
| `host-uuid`, `pair-uuid` | 16 bytes each |

- Require a valid EC P-256 private key whose coordinates match the certificate at offsets 8/76, a valid P-256 ECDH public point, and equal UUIDs. Reject absent, malformed or inconsistent inputs without creating, repairing, deleting or rewriting anything. Never consult embedded credentials, sentinels, hostPart or OSB.
- Publish a complete owned snapshot or nothing; expose only borrowed read-only views unaffected by later store changes; cleanse owned credentials on destruction.
- The driver-wide directory assumes one reader. Loading is not a cross-file transaction, so the caller keeps other store writers out.
- Strict TLS uses only the loaded objects, refuses fresh-pair negotiation, verifies the peer Finished, and never reloads or falls back. The OPEN owner keeps credentials and profile alive through its child and releases them on failure, cancellation, close or finalization.

**Strict handshake.**
- Stage the session privately; publish only after an authenticated peer Finished and a final cancellation check. On failure the destination is unchanged.
- Reuse the existing Synaptics packet and crypto owners; never wrap the synchronous legacy handshake or duplicate its cryptography. RNG, HMAC/PRF, transcript and record operations report failure; partial output never counts as success. Keep client Finished out of the peer transcript.
- The strict entry borrows its parent, the snapshot, an inactive destination session and the parent's single weak TLS-child slot (a second start is rejected). The child owns its staged session, cancellable, strict parsing and transfer completion; ROM metadata is validated on receipt and not kept. The parent owns claim tracking and failed-OPEN cleanup and waits for pending child transfers.
- Clear the weak slot and destroy operation data before advancing or failing the parent, because libfprint runs parent completion before freeing child data.

Supported cached wire domain:
- One TLS1.2 handshake record with exactly ServerHello, CertificateRequest, ServerHelloDone, in order. ServerHello is `0303 || random[32] || sid_len || sid || c005 || 00` (session ID ≤ 32 bytes, no extension field). CertificateRequest is exactly `01 40 00 00`; ServerHelloDone is empty.
- Final response: exactly `14 03 03 00 01 01` plus one fully consumed TLS1.2 encrypted Finished record.
- Refused: fresh-pair Certificate, duplicate or reordered messages, trailing data, alert retry.
- Four asynchronous transfers with existing per-transfer timeouts and receive cap. Check cancellation before each submission, at callback transitions and before publication. Reject short OUT and invalid IN extents.

**Preparation and USB lifecycle.**
- Native preflight runs before public `fp_device_open()`, which opens GUsb before driver OPEN. `validity_prepare_native_open()` in `validity.c` atomically copies validated resources into device storage and takes the snapshot only on success; a refusal leaves caller ownership unchanged. No global input, environment selector or runtime loader bridges this handoff.
- Private callers use the preparer plus public OPEN/CLOSE; there is no direct OPEN entry. Registered preflight revalidates prepared resources before reset, claim or commands.
- On failed or cancelled OPEN the parent releases a tracked claim, then closes the open GUsb handle, then reports failure; pinned libfprint does neither, and public close is unavailable after failed OPEN. After success, public close owns GUsb closure. Reset, claim and release are synchronous GUsb calls and are not cancellable. Keep the capture profile until close.

Isolated caller (explicit prototype, not an exported interface):
- Admits the exact capture input before preparing, and constructs the local driver type directly from the GUsb device; never use `FpContext` with an executable-local driver copy (competing GType registrations).
- Runs plaintext setup, strict TLS and calibration in order and publishes OPEN only with a complete same-session baseline. Failure or pre-publication cancellation discards profile, snapshot, session and calibration; finalization releases a context that never reached OPEN and performs no recovery I/O.
- Cleanup errors stay visible; a release or close failure prevents preparing that instance again.
- Public OPEN can report late cancellation after the driver succeeded. Check `fp_device_is_open()` on every exit and close an open device with a fresh or null cancellable; report a close error and do not reuse the instance. A refusal before driver dispatch leaves prepared memory for retry or finalization.

### Explicit Fresh-Store Provisioning

`validity_pairing_provision_fresh_store()` (internal, pre-TLS) may provision only an explicitly supplied destination that did not previously exist. The caller owns an opened, claimed device, keeps out concurrent store writers and namespace changes, and supplies a trusted existing parent. It is not registered OPEN, a repair path or an operator CLI. Exact Class 4 opt-in and the verified clean capsule are mandatory; live use also needs a separately verified recovery path.

**Filesystem rules.** Resolve once, open the parent, exclusively create the directory with mode 0700. Refuse every existing destination (empty, partial, file, symlink) before any USB command. Hold the directory descriptor for no-clobber creation and final validation. New files are 0600; never chmod, truncate, replace or remove existing material. No ambient storage overrides or temporary environment changes. The ordinary loader stays an ambient-path adapter to the same five-file validator.

**Ordering.**
1. Generate the host P-256 key and UUID before any USB OUT.
2. Write and fsync `host-key.pem` and `host-uuid`, then fsync the directory and parent; on failure, fail before USB. Keep the identity, since later commands can bind it to the device.
3. Run the validated pre-TLS exchange sequence. Set `device_may_have_changed` immediately before the first write attempt and keep it through all later failures, including short or failed writes. On failure, report the phase and publish no snapshot.
4. Exclusively write and fsync the returned certificate, valid peer coordinates and `pair-uuid` equal to `host-uuid`, then fsync the directory. Writing `pair-uuid` last does not mark completion.
5. Validate the five files with the canonical validator; publish an owned snapshot only after all I/O succeeds.

On failure keep partial contents (not a rollback); a second invocation refuses the existing destination without commands. The only success is LOCAL_CACHE_READY: the local credentials satisfy the snapshot contract.

The unused post-TLS ceremony and its hostPart/OSB/flash-image/marker orchestration are removed. Research crypto, gated flash-write and synchronous fresh-TLS primitives stay in offline research builds. Add no speculative backfill or retry/resume. Reopen this decision for live recovery requirements or evidence the exchange sequence is insufficient for hardware provisioning.

## Native Calibration Preparation

Prepared OPEN runs the asynchronous calibration child in `validity.c` after strict cached TLS; transport-only OPEN skips it. Enrollment and verification consume the completed state and never start calibration. OPEN owns transport ordering and resource lifetimes.

**Entry.** `validity_start_calibration_preparation(parent, resources, error)` requires an active, uncompleted OPEN; APP_DATA/cipher-active TLS; caller-established cached-pairing provenance; no cancellation, active child or published complete calibration. Synchronous refusal returns FALSE and changes nothing. Success starts a real FpiSsm child whose completion advances or fails the parent.

**Pre-write device check.**
- USB 06cb:0088, device class ff/10/ff, interface 0 / alternate 0; endpoint descriptors of kind 5 at 01/81/82, max packet 64. Check the selected ROM tuple on the 01 response.
- Pitfall: GUsb 0.4.9 `get_kind()` returns descriptor type, not transfer type, and `bmAttributes` is not exposed; the BULK role of 01/81/82 and INTERRUPT role of 83 come from the qualified descriptor layout and explicit transfer APIs. Add no libusb or sysfs path for this. GUsb's configuration string index is not the configuration value; add no configuration control exchange.

**Resources.** Copy the 1688-byte template, 56-byte static span and six typed scalars into operation memory. Before any write, a pure preflight reuses the capture builder's template admission on a local copy, without inventing S68 or a dummy command. Provenance is the caller's responsibility. Keep no profile afterward; no second loader.

**Exchange sequence.** 13 encrypted exchanges:
`1a,06(normal),5b,01,19,75,6f,1a,06(normal),5b,06(HOSTPART),02(initial),02(later)`
- Normal and HOSTPART frames are the existing 661-byte and 10501-byte frames; the record request is the fixed 9-byte request.
- Status must be zero, except 1a may return 0491. Parse 01 and 75 through their bounded owners; decode all of 6f and require both selected records.
- No 39, LED, retry, repair, flash operation or host persistence.

**02 acknowledgment and raw read.**
- Each 02 ack passes status validation and the shape guard: exactly 2 bytes, or 10–24576 bytes with LE magic 0x30000288 at offset 2 and a count at offset 6 bounded by 0x3fffffff and `(length-10)/4`; trailing bytes allowed.
- Then read 51224 raw bytes from EP82 outside TLS decoding, requiring success, no cancellation and exact requested/actual/body extents; consume borrowed bytes synchronously.
- The first raw result must yield an accepted INITIAL state before the later 02 is built; the second must yield accepted COMPLETE before publication.

**Transfers.** Every new-lane encrypted OUT must have actual = requested length (zero-length success rejected) before IN is submitted. New-lane TLS errors expose metadata only, never response hex or calibration content. Each transfer uses the 5000 ms timeout; 28 transfers allow 140 s of configured waits, not a strict wall deadline.

**Ownership and cleanup.**
- The child owns copied resources, decoded records, INITIAL, pending COMPLETE and a ref to the OPEN cancellable; the device holds only a weak child pointer and published COMPLETE.
- Cleanup checks the error, an explicit baseline-success flag and cancellation before publication; failure or cancellation publishes nothing.
- Clear the weak pointer and release operation data before child completion can advance or free the parent; the destructor must not touch parent or device. Cancel transfers and wait for callbacks; never free an in-flight child from cancellation or close.
- Clear published state at open reset, open failure, close and finalization. Keep no raw buffer and no sensitive log.

**Finger at OPEN (2026-12-16).** A finger resting on the sensor does not fail calibration: in an attended check, three OPENs with the right index held flat calibrated with the same values as the empty reader (initial score 8–9, baseline 0 bad rows, mean 60–63) (`.work/calibration-finger-20261216/`). Those OPENs took about 0.15 s longer, but so did the same slots of an aborted run in which nobody had been cued, so the finger is not shown to be the cause. So OPEN keeps its fresh calibration with no retry, and no calibration state outlives the OPEN. The earlier failure prediction (Windows study, comparison row 5.2) was static and is withdrawn. Windows saves calibration (DPAPI-protected `CalibrationData`) and restores it without device I/O ([saved Windows calibration](protocol-findings.md#saved-windows-calibration-candidate)). Deferred until proven: a host-side calibration cache. It would make OPEN write host state (Class 3), against the rule that OPEN never persists. Reopen it only if a calibration refusal at OPEN is observed, or OPEN latency proves to matter.

**Tests.** Synthetic tests run real FpiSsm transitions with fake asynchronous USB completions against the pinned isolated libfprint, covering ordering, pre-write refusal, status/shape/record failures, zero and short OUT, failed or short raw reads, stage rejection, cancellation at handoffs, complete-only publication and cleanup before parent completion. Reuse the component arithmetic proof plus pure resource and acknowledgment tests. No test resource becomes runtime configuration.

## Native Acquisition And Extraction

After native OPEN, one internal acquisition child may serve an inactive VERIFY or ENROLL parent. It requires the retained capture profile, active TLS and COMPLETE calibration; a private TLS-only session with a saved command cannot substitute. Registered actions use the isolated beta policy and typed print contract. Acquisition publishes no raw-image capability and no authentication result. The 18-byte-header 144×56 decoder belongs to `validity-protocol.c/.h` and copies wire row order unchanged; the extractor owns row reversal. The rejected correlation/template implementation and its orchestration are removed.

**One-use capability and rearm.** The child consumes a one-use capability retained by native OPEN, then runs the preparation as a real subchild before the ordinary capture command and extraction: the full eleven commands on the first capture of an OPEN, the scan setup (0x39) alone afterwards, as Windows does once its preparation cache is filled.
- Consumed immediately before the first strict preparation exchange, after pre-start admission and cancellation checks. A pre-start refusal submits nothing and keeps the capability.
- After preparation starts, any failure or cancellation (including a later ordinary-builder refusal) leaves it spent until the action completes and the session closes. Keep credentials and session alive until close; never auto-close inside an active action. The one session replaced inside an action is the one the machine slept through ([lifecycle](#isolated-registered-beta), Sleep).
- Only the isolated beta parent rearms: after each drained non-final enrollment view, accepted or refused, and at the start of an action after a clean, drained action of any kind; never after failure or cancellation. A wait interrupted for a sleep ends as `VALIDITY_ACQUISITION_INTERRUPTED` and is rearmed after the resume. A no-image outcome is re-armed in the same action without a report, in enrollment, verification and identification alike. Any other repeated capture needs an evidenced rearm, pacing and sample-contribution contract.

**Command path.** `validity.c` owns command, event and worker lifetimes.
- Reuse the ordinary ROM33 builder with retained S68/S80/baseline and prototype controls: rows 0, 100/200/40; for enrollment `argument6` = 1 and `enrollment_hold`, giving Windows' control 0x23 (0x02 otherwise).
- Share calibration's strict encrypted exchange (complete record consumption, valid transfer extents). An exchange is atomic: its bulk OUT and IN carry no cancellable (each is bounded by its USB timeout), so no reply is left unread for the next command; cancellation is honoured at state entry, before an exchange starts. One native-only eleven-state preparation owner checks the supported ROM before HOSTPART and sends the same embedded HOSTPART capsule as calibration, with no environment or cache selection. It runs as an acquisition sub-SSM whose completion advances or fails the parent.
- Keep the weak slot, OPEN resources, TLS and COMPLETE calibration through preparation, capture and extraction. Drain every submitted child or worker before clearing ownership and completing the parent.

**Finger-up wait.** A verify or identify capture that starts within 350 ms of the last verify/identify image first waits for the finger to lift, as Windows does: a control-0x13 program (argument6 = 1, `finger_up`), up to four `0x17` finger-state polls 100 ms apart, then by state: a finger present (2 or 3) waits with no deadline for the program to end (reading and dropping an image if it reports one); no finger ends the wait. Both end with `04`, `52`. A program refusal or an unknown state reboots the reader. On this reader the wait does not wait for the lift (live, 2026-12-15): the program ends by itself (reason 5, then 6, ~0.4 s after arming) with the finger still down, so a resting finger is captured again about every 1–1.6 s instead of every 0.37 s. Repeating the pass does not help: a second finger-up program no longer reports the resting finger (`0x17` reads 01 on all four polls, 19 of 19), while the ordinary capture detects it 0.27–0.49 s after arming. `0x17` under the finger-up program is therefore no lift signal here. The resting finger is handled at scoring instead ([held contact in verification](#held-contact-in-verification)).

**Capture.** Starts without finger detection. Statuses are classified by Windows' reason map (`validity_capture_event_classify`): byte 0 is the state; for state 3, bytes 2–3 are the reason. Readiness counts only after fresh detection. A terminal (no-image) event ends the capture but leaves it unfinished on the reader, and a capture program sent over it takes the reader off the bus. The acquisition finishes it as Windows does: a zero-length 0x51, then by its status a read (0, 7), repeats for up to 2 s (1, 2, 6) or nothing (4), then always `04`, `52`; any other status reboots the reader. Reason 6 (stop) and the too-fast reasons are finished the same way (reason 6 from the stop pair). Only then does it complete as `VALIDITY_ACQUISITION_NO_IMAGE` with nothing published; reply bodies are dropped unread. The wait for a finger has no deadline. From the first contact or progress status, a verify or identify capture has 2000 ms to report an image; at the deadline it sends the stop pair and ends as no image, and the action re-arms (Windows' capture loop). Enrollment has no deadline; reason 5 removes it. Image-read statuses follow Windows: 1, 2, 5, 6 and 7 repeat the read within the deadline (2 s when there is none), 4 stops, others reboot. An unexpected capture state after contact (`00`, `01`, unknown) also reboots: the acquisition sends `05 02 00` and fails with a protocol device error; the OPEN is then spent. Read-image uses mode 0x2000; the decoder copies the exact 8064 pixels from the 8082-byte record without reversal.

**Extraction worker.** Owns immutable pixels and uses the fixed mathematical profile; touches no device, SSM or FpPrint and checks its floating-point environment through the extractor. Wait for completion even on cancellation and discard cancelled output. On the main context, check operation/action identity and cancellation before moving one owned feature result into the parent's empty slot; clear the weak slot and operation data before the parent continues. An empty extraction is a successful computation, not a quality or match decision. Enrollment policy owns retention, retries and print publication.

**Tests.** The acquisition-only proof enters public VERIFY after the real native OPEN sequence; a compile-local parent consumes the features and reports NOT_SUPPORTED with no match decision, exercising action, worker and cancellation lifetimes without a production test entrypoint. Registered beta tests cover enrollment, typed print reload and verification readmission through the public lifecycle.

**Emulated reader.** `tools/test-emulated` runs the installed fprintd, unmodified, on a private bus against `tests/emulated-reader.c`, a replacement for libusb: libfprint, libgusb and the driver are the real ones, and no USB device, system bus or power state can be reached. It covers what one process and scripted transfers cannot: sleeps in every state of a capture, unplugging, faults at each OPEN command, the light, and a random soak. It reuses the capture model and TLS peer of the unit tests, with synthetic ridges, keys and template. It proves that the software recovers, not that the reader behaves as assumed. What a sleep of the whole machine does to the reader's port, what it answers without a session, and the colour of each light program are assumptions until a hardware run.

## Private Windows Replay Control

Stopped-campaign research tooling in `.work/windows-replay-control-20261020/`, separate from the driver and matcher; earlier experiment packets are immutable evidence. To restart: keep the isolated VM with read-only original disks, physical USB disabled, one host-owned QMP connection and the late Remmina launch order; sign-in and elevation consent stay human, with no SSH, guest agents or automatic consent. Deliver script bytes over the restricted HTTP forwarding via a host-pinned keyboard bootstrap that verifies payload size and hash and runs the Windows PowerShell parser first; the endpoint never exposes fingerprint inputs or matcher executables. The bootstrap sets RemoteSigned for the Process scope only and restores and verifies it in `finally`; never touch CurrentUser/LocalMachine or fall back to another mechanism. Guest process completion requires process exit, EOF on both streams and closed output files. Before another numerical replay, qualify the changed control path with a Windows parser/receipt round trip that does not run the matcher.

## Private Windows Calibration Recovery

Stopped-campaign Windows research, not a driver dependency. To restart: run on a fresh disposable child disk layer (private firmware and TPM copies) over the stopped guest, with all backing disks read-only and no USB forwarding; preparation and sensitive execution are separately admitted. A guest admin controller creates one uniquely named, create-only, own-process, demand-start service explicitly as `NT AUTHORITY\LocalService` and cleans up only its own service and files. The helper verifies LocalService without impersonation, then does one SetupAPI query, one cache read, one UI-forbidden DPAPI call and full serializer validation; no token borrowing, privilege changes, ACL repair or key extraction. Output is only the 17080-byte concatenation of S68 (56 bytes), S80 (8512 bytes) and the 8512-byte third acquisition plane (context+d8 baseline, admitted only with a nonzero data-pointer flag and full DWORD dimensions 152 and 56). Export only after the held process exits, all service handles close and the registration is verifiably gone; any failure suppresses export, and unverifiable cleanup means shutting down the VM and quarantining the run layer. Recovery evidence belongs in `docs/protocol-findings.md`.

## Completion Boundary

The driver is locally usable only when the same hardware lane proves all of:

- isolated build and driver selection;
- enrollment with multiple accepted scans;
- verification success and a representative non-match;
- close/open and unplug/replug recovery;
- suspend/resume recovery;
- Windows remains usable afterward;
- no Class 4 mutation outside its explicit gate.

Current state:
- The earlier system enrollment and unlock demonstration used a malformed image layout.
- The host's own `fprintd` is masked (checked 2026-12-24); live runs use a private one.
- Recovery on the reader (2026-12-24, `.work/reader-nap-live-20261224/`): with only the reader put into USB suspend, idle and waiting verifications went on and matched; a reader unplugged during such a sleep, and one unplugged while awake, worked again once plugged back in. The unplug while awake was first reported as an unknown error; corrected, it is reported as disconnected (`.work/unplug-live-20261224/`). A sleep of the whole machine has not been tried.
- A multi-strip correlation prototype separated the saved corpus but accepted the live right middle finger on 2 of 5 attempts; it is retired.
- Registered enrollment and verification refuse by default. The isolated beta enrolls four views and is validated at build and unit level; the earlier two-view smoke predates it.
