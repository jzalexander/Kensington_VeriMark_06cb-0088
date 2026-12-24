# VeriMark `06cb:0088` Driver Implementation Plan

Open work toward a safe libfprint driver for the attached Kensington VeriMark
Gen 1, then separately selected system integration. [Overview](overview.md)
owns the goal, [architecture](architecture.md) owns current behavior and safety
boundaries, [README](../README.md) owns procedures and
[protocol findings](protocol-findings.md) hold the evidence. This plan schedules
work; it grants no execution authority.

Host scope is Ubuntu 26.04 on Tornado, preserving the mounted Windows
installation with its pairing and enrollments, the device flash and password
recovery. Retire this plan after isolated driver verification and the explicit
decision on system authentication; promote only current behavior into its
permanent owner.

## Current direction and dependencies

The driver works end to end: USB transport, TLS, calibration, capture, feature
extraction and the native matcher. The
[registered beta](architecture.md#isolated-registered-beta) enrolls up to
twelve views within Windows' 18-attempt bound, behind a 75-record quality floor
and Windows' overlap valve, and verifies or identifies by the aligned-median
rule against every view of each print, refusing captures under 25 records.
The open problem is qualified recognition on more than one person's fingers,
and lifecycle on real hardware.

**Direction: Windows is the reference to study and check against, not a target
to copy.** A private research judge, composed from the verified Windows
references on our extractor's records (which reproduce Windows' features
exactly), scores the same touches as our matcher. Matcher and enrollment
changes are fitted on our own labelled data, with each wrong finger held out,
and then checked against the judge; no vendor weight or value enters the
driver or the docs. Where the judge shows Windows is better, we look for the
signal and fit our own rule; where our design is better (the connectivity
check below), we keep it. On the benchmark the judge already accepts fewer
genuine touches than our rule at every view count, with no wrong finger
accepted by either ([benchmark](protocol-findings.md#offline-benchmark-and-windows-scoring-signals)).

| Open boundary | Gate |
| --- | --- |
| Enrollment and verification — [P3.T2](#phase-3-driver-repair) | The hardware session (step 3). Retry and identify are built and unit-tested. |
| Private daemon reload | Re-run with a four-view print in the hardware session. The earlier two-view post-restart miss cannot be attributed, because its live query was not kept; that print covers poorly offline (3/12) ([evidence](protocol-findings.md#post-restart-verification-miss-and-saved-print-coverage)). |
| Recovery — [P4.T1](#phase-4-recovery-and-interoperability) | After P3.T2. |
| System authentication — [P5](#phase-5-optional-system-integration) | After P3.T2 and explicit user selection. No current evidence qualifies PAM. |

Work offline first. The saved corpus — 22 labeled probes (12 genuine
right-index, 10 wrong-finger) plus 2-, 4- and 30-view and held/repositioned
galleries — supports development without new scanning
([four-view replay](protocol-findings.md#offline-replay-of-the-saved-four-view-print),
[coverage screen](protocol-findings.md#four-view-coverage-screen)). It is
development data from one user, never fresh validation. Scan only in the
scheduled hardware session.

## Next steps

1. **Enrollment retry — done.** Each view is checked when captured; an
   invalid, low-quality, duplicate or inconsistent view is reported as
   `FP_DEVICE_RETRY_GENERAL` and taken again. No attempt cap: the client
   cancels, as Windows never fails enrollment for rejects
   ([rejection codes](protocol-findings.md#enrollment-rejection-codes);
   [enrollment](architecture.md#isolated-registered-beta)). Unit tests cover a
   retry at the first view and after the worker check. Offline replay on saved
   scans: wrong fingers mixed in are refused and the print still matches 12/12.
   The first view anchors the print only once a later touch corroborates it, so
   a wrong first touch costs one extra touch instead of locking the enrollment
   ([offline replay](protocol-findings.md#offline-replay-answers)).
2. **Identify — done.** The one-support rule per print, first match in gallery
   order, incompatible prints skipped
   ([identification](architecture.md#isolated-registered-beta),
   [identification order](protocol-findings.md#identification-order)). No new
   threshold. Offline replay across fingers: 12/12 right index identified, no
   wrong-finger identification, highest cross-finger L 4
   ([offline replay](protocol-findings.md#offline-replay-answers)).
   fprintd identifies before every enrollment in the same claim, so admission
   is state-based: any clean, drained action readmits any action, and a refused
   capture is a retry in every action
   ([fprintd lifecycle](protocol-findings.md#fprintd-claim-lifecycle-and-indicator-check)).
3. **Hardware session — ran 2026-12-15**
   ([results](protocol-findings.md#hardware-session-2026-12-15)). Through a
   private fprintd, after a daemon restart: 6/6 right index matched, 0/6 wrong
   fingers accepted, and a cancel was clean. Enrollment completed but captured
   a still-resting finger twice, because fprintd starts enrolling the moment
   its duplicate-check identify ends and nothing waits for a lift.
   Multi-finger identify was covered offline. The request-14 reads moved to
   P4.T1 (a new device-access boundary), and the Windows Hello comparison was
   deferred.
3a. **Placement admission — built, reader-reset check pending.** Windows
   enrollment re-arms at once and refuses near-duplicate samples (it waits for
   finger up only before verify and identify); the driver refuses a touch at
   L ≥ 36 against a retained view as a finger still resting
   ([decision](architecture.md#held-contact-control)), confirmed live. A
   capture program sent shortly after a no-image ending reset the reader three
   times; the acquisition now finishes such a capture as Windows does
   (zero-length `0x51`, read or repeat, then `04`, `52`) and enrollment uses
   Windows' control 0x23, under which no image-less ending has been seen
   ([resets](protocol-findings.md#reader-resets-after-no-image)). The reader
   model in `tests/validity-test-reader.h` covers this path offline, and a live
   tap run confirmed it (three `07` endings, no reset). The capture loop now
   follows Windows throughout: reason-map classification, the 2 s verify
   window with stop and re-arm, image-read statuses, scan setup alone after
   the first capture, `05 02 00` on unexpected errors, and the finger-up wait.
   The finger-up wait is Windows' single pass; on this reader it slows but does
   not prevent re-capture of a resting finger, and no reader signal for the
   lift has been found (a repeated pass was tried and removed).
   A resting finger in verification is now reported as remove-finger when it
   would be a no-match (same contact as the last scored touch).
   Confirmed through a private fprintd with a pam_fprintd-like client.
   A cancelled action now stops an armed capture and leaves the session
   ready (encrypted exchanges are atomic), so fprintd needs no Release+Claim
   after a cancel. Live through fprintd (2026-12-16,
   `.work/cancel-recovery-pam-20261215/`): a cancel while waiting sent the
   stop pair and completed in 4 ms, and two restarts in the same claim were
   accepted and captured. Rerun at contact (`.work/cancel-at-contact-pam-20261216/`):
   three armed stops with the finger down, all clean (status 0000, 4 ms, no
   reset). The 1/4 right-index matches seen after those stops did not
   reproduce: a diagnosis run (`.work/post-stop-diagnosis-20261216/`) matched
   10/10 across fresh OPENs, cached captures and captures after a stop. It
   showed instead that the match margin is thin: four of ten matches sat at
   exactly L = 6, the threshold, on every path (best-of-four, replayed
   offline: two at 6). Enrollment is now twelve views with Windows' 18-attempt
   bound ([margin and view count](protocol-findings.md#verification-margin-and-view-count));
   four-view prints still verify. Live enrollment (`.work/twelve-view-enroll-20261216/`)
   completed by the 18-attempt bound with 9 distinct views (8 resting refusals,
   caused by the harness's late lift cues). Replayed offline, genuine touches
   from two sessions a month apart score best L 10–49 against it (old print
   5–30, one miss), wrong fingers ≤ 4. Next: make harness cues non-blocking,
   then a short live verify against a twelve-view print. Done for cues (shared
   harness); the recheck then showed enrollment refusing fresh re-placements as
   a resting finger. Enrollment now ports Windows' valve exactly: the
   overlap refusal stops after six refusals (overlap or low quality). An offline
   benchmark (`.work/matcher-benchmark-20261216/`) now gates matcher and
   enrollment changes before any touch; a private Windows judge built on
   the verified references then showed the L ≥ 6 decision had no headroom
   against wrong fingers, so verification now uses the aligned-median rule
   (L ≥ 4 and median ≤ 4L + 12, policy `isolated-views-aligned-v3`). Live (2026-12-16,
   `.work/overlap-valve-recheck-20261216/`): six overlap refusals, then
   admitted; 11 views at the 18-attempt bound (old rule: 7); V1–V8 match,
   wrong finger best L 3. With placement guidance and the aligned rule
   (`.work/aligned-rule-live-20261216/`): 9 views at the bound (6 overlap and 3
   far-placement refusals), V1–V8 match far above the line, wrong finger
   combined 3 against 10.
   Under fprintd the finger-up program ends with reason 6 only at the lift.
4. **Matcher fit — done.** The judge's boundary weighs one fitted point at
   about 1.6 median points; ours at 4. Fitted on our data with wrong fingers
   held out, 4 gives the narrowest wrong-finger tail at four and seven views
   and ties at twelve, so the slope stays; Windows' weight widens our tail
   ([benchmark](protocol-findings.md#offline-benchmark-and-windows-scoring-signals)).
5. **Far placements — built.** A touch refused as unconnected is held (up to
   three, the oldest dropped) and joins the print once a later admitted touch
   supports it; held touches never support each other. Offline, twelve views
   are reached in 94.7% of enrollments against 80.0%, with no wrong finger
   admitted, and the judge confirms the genuine gain
   ([held touches](protocol-findings.md#held-enrollment-touches)). Live
   (`.work/restart-live-20261216/`): one touch linked two held touches and the
   print reached twelve views at attempt 15. Two touches of one wrong finger
   right after the first could anchor the print on it, so the enrollment never
   completed; while the print has fewer than four views, three consistent
   touches now restart it (2fa3be1,
   [restart](protocol-findings.md#provisional-print-restart)). The restart is
   covered by unit tests and simulation; live, the wrong touches never agreed
   with each other, so it was not triggered.
6. **More fingers.** Every recognition claim rests on one person's four
   fingers (wrong-finger rate bounded only to about 1 in 1,000). A scheduled
   session collecting the remaining fingers as wrong fingers, and other
   people's where possible, comes before any system-authentication decision.

## Borrow from Windows

| Windows behavior | Decision | Evidence and reopen condition |
| --- | --- | --- |
| Keeps collecting after a refused sample ([enrollment](protocol-findings.md#enrollment-and-collection)) | **Adopt** — step 1 | A refused sample is not appended and collection continues; Windows completes after target + 6 attempts rather than failing. |
| Separate identify path used by sign-in ([identification](protocol-findings.md#windows-verification-and-identification)) | **Adopted** — step 2 | First match in gallery order, as Windows. |
| Normal enrollment target 12, or 6 on a Windows-version branch ([enrollment](protocol-findings.md#enrollment-and-collection)) | **Adopted** — step 3a | Twelve views within Windows' 18-attempt bound; four-view verification had no margin. |
| Sample quality minimum 30 ([enrollment](protocol-findings.md#enrollment-and-collection)) | **Adopted** as a 75-record enrollment floor | Approximate: the native extractor has no per-point diagnostic byte. It never fires on saved genuine captures (238–250 records), so it guards partial contacts, not recognition. |
| Excessive-overlap rejection ([enrollment](protocol-findings.md#enrollment-and-collection)) | **Adopted** — step 3a | L ≥ 36 against a retained view, only while fewer than six refusals; the judge shows L 36 is no stricter than Windows' 150-correspondence test. |
| No connectivity check: any adequate sample is appended ([enrollment](protocol-findings.md#enrollment-and-collection)) | **Depart** | Our touch must reach L ≥ 6 against a retained view. Simulated, Windows-style admission took in a wrong finger in 400 of 400 enrollments (the print then accepted it on 19% of its touches); ours took in none. Cost: far placements are refused (3 of 18 live attempts) — step 4. |
| Agreement across the whole aligned overlap ([benchmark](protocol-findings.md#offline-benchmark-and-windows-scoring-signals)) | **Adopted, own fit** | The aligned descriptor median, our own line (L ≥ 4, median ≤ 4L + 12); the only Windows-style signal that held with wrong fingers held out. |
| Pairwise relationship graph and top-two-view score ([enrollment](protocol-findings.md#enrollment-and-collection)) | No | The judge with graph and top-two views would add 4 of 2,880 genuine accepts at four views and none at seven or twelve; a fitted second-view credit came out at zero. Reopen if hardware shows misses where a touch partly overlaps two views. |
| Initial-fit residual dx²+dy² ≤ 8 ([fit tolerance](protocol-findings.md#feature-stream-and-fit-tolerance)) | No | Replay changed no decision and added 2 genuine L ≥ 6 pairs of 650, while wrong-finger pairs at L ≥ 4 rose from 40 to 194 ([replay](protocol-findings.md#offline-replay-answers)). Reopen if hardware misses show near-threshold genuine pairs. |
| Verification probe floor, quality 10 ([sign-in threshold](protocol-findings.md#sign-in-threshold-and-comparison-mode)) | **Adopted** as a 25-record verification floor | No corpus capture falls below 238 records, so it guards partial contacts only. |
| Request 14 read at startup ([request 14](protocol-findings.md#request-14)) | **Evaluate** — P4.T1 | Zero → fresh handshake, nonzero → stop. Whether the read itself changes device state needs one hardware observation. |
| Quantum fit plus ASP second check ([ASP decision](protocol-findings.md#asp-preparation-and-image-arithmetic)) | No | The native matcher scores 12/12 and 0/10 on good coverage; learned vendor inputs stay reference-only. Reopen if hardware shows false accepts or genuine misses that coverage does not explain. |
| `0xD7` re-initialisation retry | Later | Device re-initialisation, not enrollment; consider with P4.T1. |

## Understand better

Questions whose answers would change how the driver is built. Decoding answers
what code computes; physical meaning and accuracy need experiments or
measurement.

| Question | Why it matters | How to find out |
| --- | --- | --- |
| Is there a finger-release or empty-at-arm signal? | Would let enrollment require a real reposition instead of relying on cues. Neither OS's traces show one ([interrupt inventory](protocol-findings.md#windows-interrupt-polling-between-captures)). | One bounded hardware observation: passive interrupt polling after the image read, without a new capture command. |
| What does the device report for a poor, partial, too-fast or lifted touch? | Picks the libfprint retry reason. | **Answered statically:** only too-fast and poor quality reach WinBio, and Windows 10+ drops the detail on enrollment rejects ([retry reasons](protocol-findings.md#retry-and-reject-reasons)). Physical cause per touch needs hardware. |
| How does Windows identification pick a winner? | Tie, no-winner and failure handling for step 2. | **Answered:** [identification order](protocol-findings.md#identification-order). |
| Does Windows update templates after a successful match? | Template adaptation could improve reliability but risks drift. | **Answered:** disabled in the normal configuration ([template update](protocol-findings.md#template-update)). |
| Which enrollment target does Windows use at runtime, 12 or 6? | Sets the comparison point for the view count. | Count the touches Windows Hello requests in step 3; no hook needed. |
| What does the overlap flag mean physically? | Only matters if near-duplicate enrollments hurt recognition. | Deliberate near-duplicate touches in a hardware session, if step 3 shows such failures. |
| Does the ASP check ever change a decision on real touches? | Decides whether a second check is worth building. | Only if step 3 shows false accepts. |
| Which capture and extractor resources are derivable rather than vendor literals? | Required before distribution or upstreaming. Opaque learned inputs stay reference-only. | **Answered statically:** extractor fully generated; about 565 capture literal bytes plus three opaque capsules remain ([resource derivation](protocol-findings.md#resource-derivation)). A provenance decision remains. |
| Which startup, pairing and firmware branches have persistent effects? | Required before any new startup or fresh-pairing route. | **Answered statically:** [persistent effects](protocol-findings.md#persistent-command-effects). Opcodes 06, 08, 57, 6c, 1a and request 14 have unknown device-side effect and stay excluded from new routes. |
| How does Windows handle reconnect and suspend/resume? | Informs P4.T1. | **Answered:** [power, reconnect and teardown](protocol-findings.md#power-reconnect-and-teardown). |

## Full open-question inventory

Every remaining question, however small, beyond the table above. "Static
decode" and "offline replay" need no hardware; "hardware session" and
"measurement" belong in step 3 or later sessions. "Reference only" means the
answer improves understanding but changes no driver code.

### Device protocol and firmware

| Question | Method | Feeds |
| --- | --- | --- |
| What are the firmware effects of opcode-06 resource sends, conditional `1a` cancel and the direct `6f` record read, with and without the preparation prefix? | hardware session | calibration command admission |
| What do capture control bits `0x01`/`0x02`/`0x10` (Windows sends `0x13`) mean, and which input selects them? | **answered** — [control bits](protocol-findings.md#capture-control-bits) | capture command builder |
| What does the baseline-enable bit (context `0x274`, from bit `0x02` of another input's byte `0x17`) mean? | **answered** — [context 0x274](protocol-findings.md#context-0x274-and-capture-mode) | baseline generation |
| Which baseline population branch does this reader take, and which transaction produces the baseline Windows uses? | hardware session | baseline source |
| What do request `0x14` replies mean, and does the request have side effects? | **answered** — [request 14](protocol-findings.md#request-14); device-side effect of the read needs hardware | startup route admission |
| How long and how large are the first and any continuation replies during fresh-store provisioning? | hardware session | provisioning timeouts and buffers |
| Does the selector-7 capacity 2540 hold on the live device? | hardware session | reply buffer sizing |
| What does the alternate (non-WinUSB) transport backend do, and is it ever used? | **answered** — [alternate transport](protocol-findings.md#alternate-transport-backend) | reference only |

### Capture, calibration and resources

| Question | Method | Feeds |
| --- | --- | --- |
| Does restore cursor parity hold for a nonzero `L20` in the saved calibration package (serializer `61570` vs restore `61bb0`)? | **answered** — [saved package](protocol-findings.md#saved-windows-calibration-candidate): L20 is always 0 on this build | calibration restore |
| Does the caller-owned property pointer `C108` ever carry data, and how does a present property list change the command? | **answered** — [C108](protocol-findings.md#c108-property-list) | command assembly |
| Does the generated calibration command match Windows output under the real producing state (C4c override, property list)? | hardware session | calibration command parity |
| What produces the S+80 image-descriptor pointer in ordinary capture, and what do the deeper payload helpers encode? | **answered** — [published image](protocol-findings.md#published-capture-image) | Windows-output equivalence |
| What happens inside the `1A30 -> 4BC0` copy, and what produces the response and classification maps? | **answered** — [published image](protocol-findings.md#published-capture-image) | feature fidelity |
| What is the runtime point count N in the `33 + 10N` stream, and how do template-grid units relate to image coordinates? | **answered** — [fit tolerance](protocol-findings.md#feature-stream-and-fit-tolerance) | reference only |
| What do the extraction diagnostic DWORD and byte mean? | **answered** — [fit tolerance](protocol-findings.md#feature-stream-and-fit-tolerance) | reference only |
| Which wider image domains can the native extractor admit instead of `DOMAIN_UNSUPPORTED`? | **answered** — [extractor domain](protocol-findings.md#offline-replay-answers): no refusal on 4,000 synthetic images | input admission |
| Is the detector's sixteen-neighbour suppression predicate equivalent to the source model on every input? | **answered** — [suppression](protocol-findings.md#offline-replay-answers): unreachable, so equivalent | reference only |
| What are the real allocator extents, aliasing and exceptional-path lifetimes of the ASP and auxiliary buffers? | **answered** — [ASP buffers](protocol-findings.md#asp-buffers-and-secondary-threshold) | reference only |
| Are there writes to the ASP secondary threshold beyond the four inspected bodies? | **answered** — [ASP buffers](protocol-findings.md#asp-buffers-and-secondary-threshold) | reference only |

### Windows matcher, enrollment and scoring

| Question | Method | Feeds |
| --- | --- | --- |
| Which core threshold (1200, 2251 or 2501) and comparison mode does ordinary sign-in use? | **answered** — [sign-in threshold](protocol-findings.md#sign-in-threshold-and-comparison-mode): 1100, mode 1 | threshold comparison |
| What do enrollment status 305, backend 201 and rejection field 68 mean? | **answered** — [rejection codes](protocol-findings.md#enrollment-rejection-codes) | enrollment rejection mapping |
| What resolution does Windows pass for sign-in captures? | hardware session | reference only |
| Does the full image-to-decision chain (secondary statistics, aggregation, combined Quantum+ASP) match Windows on real pairs? | offline replay | full parity; only if false accepts appear |
| Is there an accepting Quantum+ASP witness in the synthetic domain? | vendor-code oracle (needs a predeclared schedule and go-ahead) | reference only |
| What floating-point (MXCSR) state does Windows run the matcher with? | hardware session | numerical parity |
| Is the fixed-vector observer repeatable (an earlier run lost 44 rows)? | Windows guest (needs a predeclared schedule and go-ahead) | reference only |
| Why does ORB rigid fitting lose support: descriptor, transform model or parameters? | **answered** — [ORB](protocol-findings.md#offline-replay-answers): detector and descriptor | reference only |
| Why is the reference Windows enrollment baseline unreliable (about 1 in 3 to 1 in 5 sign-ins)? | measurement | reference-baseline validity |

### Windows service, storage and lifecycle

| Question | Method | Feeds |
| --- | --- | --- |
| Can the algorithm-202 update path destroy its host cache or lose an enrollment on failure? | **answered** — [template update](protocol-findings.md#template-update) | update safety |
| Is the template size/payload query read-only, and does status 0 guarantee complete output? | **answered** — [template update](protocol-findings.md#template-update) | reference only |
| What does enrollment discard preserve, and what do the SDK cleanup calls do? | **answered** — [template update](protocol-findings.md#template-update) | reference only |
| What unit is the idle-settings value `0x1388` (5000)? | **answered** — [power](protocol-findings.md#power-reconnect-and-teardown): milliseconds | reference only |
| Which identity originally protected the calibration cache, and why does a direct LocalService logon return error 5? | **answered** — [cache protection](protocol-findings.md#calibration-cache-protection) | reference only |
| What are the worker and transport teardown guarantees (callback retention, cancellation, final release)? | **answered** — [teardown](protocol-findings.md#power-reconnect-and-teardown) | reference only |
| Why do guest-replay handoffs sometimes never become ready? | measurement | replay harness reliability |

### Native driver behaviour and measurement

| Question | Method | Feeds |
| --- | --- | --- |
| What caused the earlier private fprintd verification timeout? The indicator light staying on is explained: nothing turned it off ([light](architecture.md#isolated-registered-beta)); confirm the corrected light on the reader. | hardware session | daemon and LED handling |
| What is OPEN latency, and must the reader be empty during calibration? | measurement | activation |
| How much does the comparison conflict index speed real comparisons, how often do inconclusive work-limit exits occur, and what is whole-operation latency? | measurement | matcher cost policy |
| How long are live cancellation and hardware close? | measurement | lifecycle |
| Is there a release timestamp or timing cutoff that separates a held finger from a new placement? | hardware session | placement admission |

### Recognition accuracy and evaluation

| Question | Method | Feeds |
| --- | --- | --- |
| What caused each genuine miss (post-restart miss, two-view live miss, held-gallery support gap)? | measurement | coverage and threshold decisions |
| Does each additional view contribute support, and can consistency or view selection guarantee coverage? | measurement | enrollment policy |
| How correlated are repeated touches of the same finger? | measurement | evidence weighting |
| How do the three uncertain left-index labels and the unavailable pairs affect the reusable-corpus study, and can a fresh reserved block complete it? | hardware session | corpus qualification |
| What does Windows produce per touch in a fresh-image session (touch count, outcome)? | hardware session | Windows-comparable baseline |
| How does accuracy hold beyond one user and one reader? | measurement | reference only |

## Windows parity reverse-engineering campaign

Full numerical reconstruction of Windows scoring (Quantum/ASP parity, the
image-to-decision chain) is not pursued; learned vendor inputs stay
reference-only. Its verified pieces serve instead as the private research
judge (`.work/matcher-benchmark-20261216/windows-judge/`), the standing check
for matcher and enrollment changes: compare behaviour (decisions, trade-off
rates, which signals matter), never copy values. ASP, which runs only after
core acceptance and can only reject, is not modelled. Reopen full parity only
if hardware shows false accepts, or genuine misses the judge would not make.

Also not pursued, with reopen conditions: feature-side diversity admission (no
inter-view score separates held from repositioned views); release detection from
cues, delays or extra frames (none demonstrates lift; see Understand better).
The 2026-12-15 session met the reopen condition: fprintd's identify-then-enroll
lets a resting finger become an enrollment view. That is step 3a.
Production view count, any Linux enrollment attempt cap and FAR/FRR remain open
empirical policy; the four-view count owes hardware qualification per the
[decision record](architecture.md#enrollment-view-count).

## Execution and evidence limits

Use architecture's [system boundary](architecture.md#system-boundary),
[mutation classes](architecture.md#mutation-classes),
[evidence custody](architecture.md#research-source-selection-and-retention) and
[completion boundary](architecture.md#completion-boundary).

- Preserve Windows pairing, enrollments, device flash, original evidence and
  password recovery. Never overwrite original Windows templates.
- Offline work on saved captures runs at the user's direction, with scalar
  outputs and untouched originals. Biometric artifacts stay ignored and mode 0600.
- Hardware, Windows-guest and original-vendor-code execution need a predeclared
  schedule (inputs, cases, pass criteria, cleanup) and the user's explicit
  go-ahead. Live work needs operator attendance, explicit consent to retain any
  biometric data including prints, and verified recovery. Consolidate touches
  into one attended session with spoken cues; cross-day reliability needs
  another day.
- Any new permission, provider, filesystem or device-state boundary first needs
  architecture review. Unknown-write fuzzing, repair, reset/erase and invasive
  hardware work are not admitted.
- Installation, commits and publication are outside research runs.

## Phase 3: Driver Repair

- [ ] P3.T2 Prove isolated enrollment and verification.
  - Done When: isolated enrollment accepts the required touches, verification
    matches the enrolled finger, wrong fingers fail, cancellation cleans up, and
    all host state stays under the isolated directory.
  - Verified via: the step 3 hardware session, with PASS/FAIL/BLOCKED outcomes.
  - Current boundary: the twelve-view beta under the current rule matched its
    finger on 25 of 26 touches in three sessions through a private fprintd and
    accepted none of 42 touches of other fingers (2026-12-16, one user; the
    `aligned-rule-live`, `restart-live` and `more-fingers` packets). The [isolated beta smoke](protocol-findings.md#isolated-registered-beta-hardware-smoke)
    covered the earlier two-view policy only.
  - Remaining: identification with several fingers, reliability across days,
    and capture-resource distribution. A failed action needs a fresh OPEN; a
    clean or cancelled one permits another.

## Phase 4: Recovery And Interoperability

- [ ] P4.T1 Verify reconnect, suspend/resume, and Windows interoperability.
  - Done When: each lifecycle recovers without repair, device-state reset or
    erase, Linux verification stays usable, and Windows verification still
    succeeds. The ordinary volatile USB reset owned by
    [OPEN](architecture.md#native-cached-session-admission) is permitted;
    persistent recovery operations are not.
  - Offline (2026-12-24): the driver recovers from sleep, idle or during an
    action, and from unplugging, under the real fprintd against the
    [emulated reader](architecture.md#native-acquisition-and-extraction).
  - Live (2026-12-24): USB suspend of the reader alone, power lost during it and
    an unplug all recover ([state](architecture.md#completion-boundary)). Owed: one
    sleep of the whole machine.
  - Order: reconnect with a saved print and a fresh OPEN on each device
    generation; then real idle suspend/resume with fresh verification. Suspend
    during an active action and Windows reuse are separate lanes. The live
    verifier binds one reader generation, so re-admit and verify the replacement
    node independently. System activation and password fallback stay later gates.

## Phase 5: Optional System Integration

Separate-library and service configuration was proved earlier (P5.T1); no
current evidence qualifies authentication or PAM.

- [ ] P5.T2 Evaluate PAM/login integration (separate explicit user authorization).
  - Scope: login, screen lock or sudo only as explicitly selected; only that PAM
    service changes, with the exact pre-change configuration restored on failure.
  - Done When: the selected surface works and password recovery is
    independently verified, with a user-visible authentication and rollback check.

## Known Debt & Open Questions

- Imported opaque payload provenance and device-revision scope need evidence
  before upstreaming.
- Firmware-extension semantics and pairing-command persistence remain unresolved.
- Upstream-oriented design and local submission preparation are selected;
  publication, maintainer contact and other device revisions are out of scope.
