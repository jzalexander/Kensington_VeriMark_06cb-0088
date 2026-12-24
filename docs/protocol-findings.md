# Protocol Findings

Decoded protocol, Windows-driver and matching facts for the VeriMark `06cb:0088` reader. The doc is sanitized: it holds no USB capture, biometric sample, serial, account identifier or live secret. The [implementation plan](implementation-plan.md#current-direction-and-dependencies) owns open work. [Architecture](architecture.md#research-source-selection-and-retention) owns source selection. The [research history](research-history.md) holds earlier decisions.

## Question and candidate index

| Question | Sections |
|---|---|
| Plaintext initialization order | [Plaintext initialization](#plaintext-initialization), [Windows driver evidence](#windows-driver-evidence) |
| Pairing, capture and image layout on Linux | [Live Linux pairing and capture](#live-linux-pairing-and-capture-boundary) |
| Why earlier matchers were retired | [Early matcher failures](#early-matcher-failures), [ORB](#orb-descriptor-and-rigid-fit-screens), [SIGFM](#sigfm-feasibility-and-loss-diagnostics), [history](research-history.md#matchers-tried-and-rejected) |
| Windows enrollment, scoring and ASP | [Windows enrollment, scoring and ASP structure](#windows-enrollment-scoring-and-asp-structure), [fixed-vector comparison](#fixed-vector-comparison-and-incomplete-observations), [parity decision](research-history.md#windows-scoring-parity) |
| Native feature pipeline | [Extractor composition](#source-extractor-capacity-and-composition), [gallery alignment](#gallery-alignment-consistency), [offline components](#maintained-offline-components-and-enrollment-state), [work limits](#work-limits-and-cancellation) |
| Calibration and capture commands | [Conditional capture](#conditional-ordinary-capture-command), [fresh calibration producer](#fresh-calibration-producer-boundary), [record requests](#calibration-record-request-boundary), [saved Windows candidate](#saved-windows-calibration-candidate) |
| Capture events and release | [Status and completion](#ordinary-capture-status-and-completion-boundaries), [interrupt polling](#windows-interrupt-polling-between-captures), [delayed replacement](#delayed-replacement-after-rearm), [held contact](research-history.md#held-contact-is-not-a-new-placement) |
| Resource origins | [Extractor](#selected-extractor-resource-origins), [capture](#selected-capture-resource-origins), [research priorities](#native-implementation-research-priorities) |
| Thirty-gallery pilot | [Audio-paced pilot](#audio-paced-thirty-gallery-pilot), [history](research-history.md#thirty-gallery-pilot-and-fixture) |
| Two-view enrollment policy | [Contribution control](#native-enrollment-contribution-development-control), [two-view trial](#private-two-view-public-enrollment-and-verification-trial), [genuine miss](#private-genuine-miss-diagnostic), [cross-gallery](#offline-cross-gallery-enrollment-assessment), [enrollment-only selection](#offline-enrollment-only-selection-and-contribution) |
| Reusable corpus | [Interrupted collection](#interrupted-reusable-corpus-collection), [left-index completion](#left-index-completion-results) |
| Registered beta and fprintd | [Linux boundary](#linux-implementation-boundary), [hardware smoke](#isolated-registered-beta-hardware-smoke), [claim lifecycle](#fprintd-claim-lifecycle-and-indicator-check), [pilot timeout](#private-fprintd-pilot-timeout), [post-restart miss](#post-restart-verification-miss-and-saved-print-coverage) |
| Static decode and offline replay answers | [Static decode answers](#static-decode-answers), [offline replay answers](#offline-replay-answers) |
| Four-view coverage | [Coverage screen](#four-view-coverage-screen), [pilot cue ordering](#four-view-pilot-cue-ordering), [saved-print replay](#offline-replay-of-the-saved-four-view-print), [beta checks](#offline-checks-of-the-four-view-beta) |

## Plaintext Initialization

The imported community driver sent `0x06 normal capsule -> 0x5b -> 0x01 -> 0x19 -> 0x43 0x02`. On the revision 1.54 reader, `0x43 0x02` returned LE status `0x04af`. `python-validity` 0.15 uses the order that works:

```text
0x01 -> 0x19 -> 0x43 0x02 -> 0x06 normal capsule
                                  -> 0x06 clean-slate capsule when status != 0
```

The `0x43 0x02` status does not have to be zero; a nonzero value means the clean-slate capsule follows.

## Windows Driver Evidence

- Package: Synaptics `5.5.3536.1066` for `USB\VID_06CB&PID_0088`. `synaWudfBioUsb66.dll` has separate `InitAndGetState`, `deviceInit`, `getDeviceInfo`, `ProcessPairing` and `UpdateFirmwareExtension` paths, plus an `.xpfwext` firmware-extension format.
- QEMU passthrough trace of the Windows driver loading. Lengths include the opcode, and each response combines one command's consecutive reads:

```text
normal setup:
  0x06 (661 B) -> 2 B
  0x5b         -> 26 B
  0x01         -> 38 B
  0x19         -> 68 B
  0x1a         -> 2 B

fresh-certificate setup:
  0x06 (661 B)  -> 2 B
  0x5b          -> 26 B
  0x06 (6117 B) -> 2 B
  0x4f (453 B)  -> 298 B
  0x01          -> 38 B
  0x50          -> 926 B
  0x1a          -> 2 B
  TLS ClientHello, prefixed by 0x44 0x00 0x00 0x00
```

- Every plaintext response starts with status `0x0000`. The 660-byte payload of the 661-B `0x06` equals `validity_init_msg4_payload`.
- The 6116-byte payload is static data in the signed driver. It differs from the imported 5796-byte `validity_init_msg4_clean_slate_payload` from offset 4 on, so do not use the imported clean-slate capsule.
- Loading the Windows driver alone can enter the fresh-certificate path and change the device certificate state.
- After detach, `PairingData` was empty and no host-key artifact was found. The trace lacks the host private key, so it cannot become Linux pairing material.
- TLS cipher `0xc005` matches the existing model. The host process generates an 18869-byte capture program specific to the device and model. Changing its command byte from the cached setup form to `0x02` gives the working Linux capture command.

## Live Linux Pairing And Capture Boundary

- **Maintained capture:** an attended right-index run of the native caller, with its eleven-command acquisition preparation, completed capture, extraction (250 features, boundary count 125) and a public CLOSE. Lease and ACL cleanup were verified.
- **Pitfall:** a USB reset can briefly set the kernel USB device number to zero while the USBfs major/minor stays fixed, which lost the lease. Bind permission to the registered USBfs node, its inode and its device number.
- **Fresh pairing:** a gated run with the 6116-byte capsule completed the pre-TLS certificate exchange and verified the TLS server Finished. The host identity was saved at mode 0600, and a second, ungated process reopened and closed the reader using only that identity.
- **Status words are little-endian.** Cleanup response `91 04` is `0x0491`, the cleanup no-op, and the decoder allows it only for cleanup `0x1a`.
- Interrupt sequence once the 18869-byte capture program is accepted:

```text
00 00 00 00 00  matcher armed
02 00 40 10 00  finger detected
03 40 01 00 00  scan in progress
03 41 03 00 40  scan completed
03 42 04 00 40  terminal success (recovered program, this revision)
```

  A terminal event with reason byte `0x07` is a failed scan: re-arm instead of treating it as image-ready.
- **Image record:** `0x51 00 20 00 00` returns 8082 bytes: an 18-byte header, then 8064 pixels. Header offsets 6 and 8 give 56 rows and 144 columns. The Windows quality path receives the same 8064 bytes, with no proprietary reconstruction. **Pitfall:** a 16-byte header struct read two header bytes as pixels, and the scrambled strips produced false NBIS minutiae.
- NBIS on corrected strips found no minutiae in the first sample at native size. With 2× nearest scaling and no inversion, all 12 same-finger and 24 wrong-finger comparisons scored zero.

### Early matcher failures

- **NBIS (libfprint 1.94.100):** a 30-image gallery plus one positive and two negative held-outs, joined into one `FPI_PRINT_NBIS` aggregate. `fpi_print_bz3_match` accepts if any member reaches 40 and does not fuse minutiae. At native 144×56 there were 20 of 30 gallery templates and extraction failed on the positive. At 2× nearest (288×112) there were 28 of 30 templates and the positive was rejected at 40. The negatives were rejected in both. Bozorth returns zero below `MIN_COMPUTABLE_BOZORTH_MINUTIAE` (10) points. The positive had 0 points at native size and 4 at 2×, and gallery prints had 1–6, so neither a lower threshold nor more members can help. NBIS applies the resolution argument after detection, so changing the metadata does not fix extraction.
- **SourceAFIS:** genuine and impostor scores overlap at low DPI. At 400–1000 DPI every score is zero.
- **Correlation prototype (retired):** right-index pairs scored 0.366–0.950 and index/middle pairs 0.028–0.144. Simulated 500-probe runs had no wrong-finger accepts, but a live test accepted the right middle finger 2 of 5 times. The [overview](overview.md) describes current enrollment and verification.

### Windows verification and identification

- The INF selects advanced sensor mode and installs `synaBscAdapter66.dll` as both sensor and engine adapter. `QuerySampleHint` returns 18.
- IOCTLs:
  - `0x442010` enrollment update: no input, 44-byte output.
  - `0x442008` verification: 88-byte input, ≥2096 bytes returned, HRESULT at `0x82c`, match byte at `0x825`. It may pend (`GetOverlappedResult`).
  - `0x442004` identification: no input, 2184-byte result with HRESULT at `0x50`. An alternate form returns 6288 bytes with the result at `0x1008`. Identity fields are sensitive.
- Sign-in uses identification and host matching: `CEohMohEIV` (vtable RVA `0x134100`) → `CMatchImageToTemplates::Match` (RVA `0x3a590`). A `CEocMoc` chip-matching path also exists. RVAs refer to the pinned sensor DLL, `synaWudfBioUsb66.dll`, which holds the matcher chain; the adapter DLL only forwards IOCTLs.
- In the trace, two identifications returned `0x8009801f` (no match) and a third returned `0x00000000`. Each came after IOCTL `0x442054` with a 52363-byte template list (`_EngineAdapterSendTemplateListToSensor` → `OnSetTemplateList` → `CEohMohEIV::SetTempateList`), which copies records without device transport. Each record holds four length-delimited, 4-byte-aligned blobs: an opaque enrollment token (32 bytes), a 76-byte identity object, a four-byte finger subfactor and an SDK-serialized vendor template.
- At the host decision the trace shows only image retrieval (`0x51`), with no matching command. Adaptive-update flags were zero and `0x442050` was never sent.
- `Match` → `0x4fd20` → `0x512b0` reaches the processed image (`VIMG`) and the template objects. Decoder `0xaa130` reads a tag/value container that requires tags 1 and 2. `VTML` is an internal marker. The match result holds the index at +0, the score at +4 and the decision at +8.

### Standalone enrollment reference

- An unelevated Windows helper ran algorithm 202 (init RVA `0xa3cb0`) with the reader detached, `WbioSrvc` stopped and device control blocked. It preprocessed saved images through the ASP callbacks.
- Image constructor `0xa7620` takes rows before columns (56, 144). Resolution must be nonzero: 320–400 maps to 333 and 401–550 to 500, and 500 worked.
- Corpus: 30 unfiltered gallery images from Windows sign-in captures and earlier strips, plus three excluded held-outs. The operator estimates baseline Windows reliability at about 1 in 5 instrumented attempts and 1 in 3 without hooks.
- `0xa4700` completed a template at gallery sample 23: 18 calls advanced progress, five returned status 305 (backend 201, rejection field 68), and the last returned 400 with progress 100. The positive held-out scored 1735 with ASP and combined decision 1. Both negatives scored 0 and skipped ASP. The result destructor returns 110.
- **Pitfall:** PowerShell helpers stopped during concurrent console/file operations (`\Device\ConDrv`). An x64 managed GUI helper worked.

### Feature representation and fitting

- **Core (Quantum):** `A4700 -> FED30` forces resolution 363 and copies the 144×56 image with rows reversed, without resizing or inverting. Extraction runs `1A30 -> 4BC0 -> AA00`. `AA00` covers nine overlapping clipped regions and tags each 32-byte entry at +0x09, and the count is at +8. `4BC0` always returns 1. `2210` updates the template across accepted samples.
- **ASP:** `101820 -> 1035C0 -> 102D00 -> 11D290` makes its own reversed-row copy and normalizes 363 to 333; the two copies are independent. The descriptor is D0=56, D4=144, with orientation pitch 36 and divisor 4. ASP takes its configuration from the Quantum enrollment state and keeps a separate payload. ASP extraction runs for every probe, and ASP verification runs only after core acceptance (`27C0`).
- **Peaks:** `A400 -> F250 -> D290`. `CEE0` keeps peaks strictly above their 8 neighbours and suppresses nearby weaker ones. Entry layout: +0x10 response; +0x14/+0x18 column/row in signed Q16.16; +0x08 a binary flag from two map sign tests. `D520` refines by finite differences.
- **Descriptors:** `4CB0` allocates a 250 × 8-byte pool. `58B0` serializes a `33 + 10N`-byte stream. `DE70` turns 128 decision DWORDs into 64 signed weighted sums with biases, thresholds each at zero and packs them LSB-first into 8 bytes. The point flag selects one of two `.rdata` banks of 8192 int32 coefficients plus 64 biases. The 64 spatial pairs come from 162 candidates on 2x2/3x3/4x4 layouts (29 regions; types 0/1/2 occur 4/9/16 times, widths 7/5/3), with two interleaved component comparisons per pair.
- **Component maps:** separable filters with reversed taps and zero exterior. Radius 2: smoothing `[48,0,159,0,48]`, difference `[1024,0,0,0,-1024]`. Radius 1: `[96,320,96]` and `[1024,0,-1024]`.
- **Matching:** `35F0 -> 3490` computes 2 × popcount(XOR) (lower is better). Correspondences use class partitions and best/second ambiguity checks, and at least 4 are needed. `88D0` scores 34 normalized statistics.
- **Fit:** `6D60/6E70` give a Q16.16 rotation plus translation with no scale. `73D0` keeps pairs with rounded squared residual ≤ 8 and refits, needing ≥4 supports. `81F0` refines over two rounds via `7720/7A80`.

### Windows enrollment, scoring and ASP structure

Static findings on the pinned DLL. "Matched original" means the original code agreed on synthetic inputs. Evidence root: `.work/windows-matching-research-20261005/`.

#### Enrollment and collection

- Quantum enrollment keeps serialized scan records plus a matrix of pairwise rigid transforms, with no point fusion (`2210` admit, `5790/69D0` per-sample TLV, `52C0` metadata, `2600` complete).
- **Defaults:** target/capacity 18, minimum quality 30, rejection-counter limit 6 (configuration +14). Excessive overlap means more than 150 reselected correspondences while the counter is below 6. The normal adapter `2A4CC` sets target 12 (6 on one Windows-version branch) through setter `0x30`. Public selector 6 is a wrapper count bound, not core capacity. No-override sentinel: `0x00FFFFFF`.
- **Admission:**
  - It is skipped when the retained count equals the target (an equality test).
  - Low quality increments the counter before the overlap check.
  - Overlap increments the counter even when append is refused.
  - Append needs no rejection flag, or overlap with nonzero discount mode.
  - The new ordinal is the previous retained count.
- **Quality `0x18e0`:** (count of point diagnostic bytes > 15) × 100 / 250, with a 32-bit wrap. The low byte is kept, with no feature-count normalization.
- The overlap diagnostic comes from the initial reselection, because enrollment passes argument7=1 to `0x8e60`, which skips `0x81f0` refinement.
- **Graph `BC60/B140`:** ordered newest ordinal first, with an ordinal-indexed upper triangle of relationships (byte 0 from result `0x88`). Progress is wrapped signed32 with truncating division. Discount mode 1 subtracts the excessive count.
- In the saved standalone run, re-scoring 216 of 360 pairs on retained attempts 1–8, 10–12, 16–19 and 21–23 with two-support L≥6 kept all 12 decisions. Second-highest support was 12–23 for matches and 3–4 for non-matches.

#### Core statistics and fixed-point scoring

- **Coverage (`3B00`):** fill a byte grid with 128, overwrite clipped radius-5 rectangles in input order, sort, and search backward from the second-last cell. The index is `min(K-1, N-2)`. Threshold crossings 17/33/49/65/81 and an adjacent-reset pass modify the counters, so they are not monotonic. Empty, all-128 and tiny grids are hazardous.
- **Direct statistics:** supply 11 of the 17 scorer fields; fit and refinement supply the other 6. The angle is a wrapped integer polynomial, not atan2. The distance sort does not reorder correspondence indices.
- **Score `88D0`:** views are ranked by descriptor distance, with consensus as tie-break. 17 statistics from each of the first two views (the first repeated if alone) feed a fixed-point 34-20-2 network with 742 signed weights and a nonlinear lookup. Output 0 gives the 0–3000 score. Reproduce sentinels, wrapping and lookup bounds exactly. Matched original in 412 cases.
- **Pitfall:** the view sort is unstable. Equal keys give 3/1 at 7 views, 7/1 at 8 and 17/1 at 18.

#### Fitting and refinement

- An enabled direct-fit gate can reject a sufficient fit: support is cleared, the mean set to 32767, and scoring continues.
- **Initial fit:** the comparator returns +1 on equal distances. The pair fitter keeps the earliest equal-support pair and refits in integers without reclassifying inliers. **Pitfall:** the folded mean, composite and eligible count sit at V+98/+9C/+A0.
- `4E30` uses fixed 40/16/8000/2000-byte buffers and 250 records (32-byte stride) over contiguous 8-byte payloads. Workspace stores need 72 bytes. **Pitfall:** the seventh workspace call comes after `7F30`.
- **Thresholds:** the wrapper `0xffd10` computes 1200, 2251 or 2501 from the comparison mode, then overwrites it at `0x1006a6` with core query 14, the constant 1100. Ordinary sign-in therefore accepts only when the unsigned core score is strictly above **1100** ([sign-in threshold](#sign-in-threshold-and-comparison-mode)). The 1989 cutoff picks a view for update and is not an authentication threshold. Windows scores projected 64-bit features, while the native screen uses 128-bit preprojection features, so thresholds do not transfer.

#### ASP preparation and image arithmetic

- **Decision:** in flag-2, ASP runs only after core acceptance and is ANDed with it. The secondary output is ±999999, derived from the primary comparison. Verification resets context flags to `0x80` and clears mode bits 8/9.
- **Status:** statuses are masked or ignored throughout (initialization keeps 119, and the final decision can overwrite errors). Public success must not serve as a Linux computation-success condition.
- **Resampling:** 3×3→2×2 weights 4/2/2/1 and takes `floor(28*sum/256)` (255 → 251), over whole row pairs.
- **Arithmetic:** `122660` writes only byte 127 and uses an unsigned mean-difference rule. Stages `130D40`/`130E30` write a trailing 127 region and wrap normalization instead of clamping. `12ABB0` normalizer parameters are 68000/19000/63000/5000, which are not authentication thresholds.

#### ASP features, networks and decision control

- `128200` returns the retained feature count in EAX. The schedule allows up to 689 primary and 62 secondary attempts. Descriptor counts must equal retained counts.
- Buffers are 4 × max(retained-or-attempts, primary setup count, 1024) bytes.
- **Decision control:** candidates are tried in order and the first success stops the search; an ASP veto does not try the next candidate. A successful flags1 comparison increments an in-memory candidate header even with updates disabled.
- Callback `103970` (at P+50) forwards to `103030` and copies scores only after a zero return. Sizes with 32×32 metadata: 28580-byte request, 26148-byte zero-dimension context.
- The prior (`102A10` → `103B40`) is 2720 bytes and must be fully initialized before export.

#### ASP image statistics and point production

- Inputs are unchecked: dimensions and divisors are never validated, `127900` can read past the plane, and `11D360` edits pixels without updating the descriptor. Histogram inputs must be 0..15 or 64.
- `124560` passes its fifth argument (mask G) to `1276B0` (load at `12461B`). Orientation O is a separate input. `11E8B0` maps values into 63 bins.
- **Point search (`12F960`):** acceptance raises the low bound, rejection lowers the high bound. `search_midpoint(0x80000000, 0) = 0xC0000000`. Capacity 0 publishes 1024.
- Public FAST fast9's ring matches the Windows offsets under one cyclic permutation (stride 1..10922). Allocation and nonmax suppression differ.
- `216CA0` is the stack cookie (MSVC default `0x2B992DDFA232`), checked by `104620`. Harnesses supply 0.

Original-code parity was matched on synthetic domains for every ASP component, from arithmetic helpers to native image → full ASP state (12 images). Evidence: `asp-point-original-20261011/`. **Harness pitfalls:** `12A10E`/`12A120` clear 92 bytes, not 88; align the stack-probe callback.

#### Quantum representation and wrapper integration

- Core argument 5 is the cached query and argument 6 the enrolled candidate (`target__source` means `query__candidate`). `58B0`/`57F0` transport projected descriptors, restoring angles to 15-degree representatives. Serialization round-trips all twelve originals. **Pitfall:** `5050` uses a four-byte indirect call.
- **Count/graph:** tag 0x68 is the counter, tags 3/6B supply N1/C1, and a valid tag 2 (flag 0, component 257, count 1) is required for a usable graph.
- **Restored-record screen:** 15 of 144 pairs score above 1200, none of them identity pairs.
- Under the synthetic successful-noaux profile, ASP histogram distance 0 accepts (primary 9500) and any positive distance rejects (15808). Every Quantum-positive pair had positive distance, so no pair passed both. **Pitfall:** the fetch observer must use checked fetch index 0, not FFFFFFFF.

#### Cyclic-patch family and rejection evidence

- **Cyclic-patch family:** a two-image family with matching histograms scored 0 on all four pairs (supports 25/25/19/19). AA is kept as a private rejection fixture, raw statistics `[0,0,2454,2454,2454,0,25,0,0,0,2454,2454,43,0,43,0,0]`. Histogram equality plus fit support cannot select an accepting witness.
- **Case 79:** support 5, direct count 33, mean 26, score 2825. ASP histogram distance 143 rejects it.
- **Profile:** primary shape [643,1,2], one weighted feature (ordinal 18), final weight 19000. Within it, equal normalized histograms are necessary and sufficient for acceptance.
- **Harness pitfalls:** use zero-based identity keys and the `callsite_returns.h` directory. The prerequisite is `execution-packet.json`. Use deterministic object names for `.strtab`.

#### Candidate-linked ASP metadata

Restart rules for the Windows VM observer: read-only hooks bind the matcher or clone to `103030`'s probe and candidate pointers and clear them before free. Primary setup, retained and activation counts must agree, and so must the secondary counts. Missing hooks or drops make a run inconclusive. Bound: 382 events within the 1024-event cap. Each probe uses a fresh clone. Evidence: `.work/windows-scalar-observer-20261005/asp-config-*-20261013/`.

#### Metadata runtime readiness

Restart rules for native replay:
- Use one QMP control owner and an X11-backed viewer, with separate output directories for readiness and replay. WbioSrvc stays stopped (startup type 2).
- `127DE0` fires during backend init, before any `103030` frame exists. Inner returns (`11E2E3`/`11E321`, `12A8A6`) are shared, so classify by parent ownership.
- The outer callback call at `101E7C` returns to `101E7F`. `103970` calls `103030` at `103A07`, returning to `103A0C`.

#### Image-derived ASP callback

- With prior columns 8-12, the full callback matches all twelve queries. The identity query computes 9500 and accepts; the other eleven compute 15808 and return 0x200000, with the external score slots left at their sentinels. With prior columns 8-16, only the identity accepts.
- **Pitfalls:** bind the compare descriptor to the caller's stack owner, and check DWORD arguments as DWORDs.

#### Default descriptor and aggregate state

- **Default ASP descriptor:** 677 inputs, 36 hidden units, 2 outputs and 677 normalization pairs. Weights take 97,928 bytes and activations 2,868 (the helper requests 2,872). The private weights and normalization ranges were recovered.
- **Fresh context:** feature flags 0x7FBEFFFD. 643 primary features, reaching 677 only with 34 auxiliary features, plus 62 secondary attempts.
- **`11F960` export:** only a resulting count of 1 clears the histograms. EAX holds metadata, not a status.

#### Standalone scalar replay

- **Configuration:** target 18, capacity 18, counter limit 6, overlap 4, discount 0, quality minimum 30, the same across all 23 admission pairs. **Pitfall:** `11F960` leaves metadata in EAX (34–53) and at +98F; it is not an error.
- **Positive held-out:** Quantum 1735. ASP flags 128, cutoffs 9500/0, primary 1891, secondary −999999, decision 1. The negatives scored 0 and skipped ASP.

#### Normal configuration and storage source traces

Static traces. Settings summary: `.work/windows-runtime-settings-20261005/revision-02/`.

- The configuration layers (enrollment, comparison, wrapper, core, ASP) are separate. Refresh `0x4062c` returns only the second setter's status.
- **Comparison `0x512b0`:** rejects DWORD0 == 1 and uses a 0x40-byte candidate stride. Result fields: ordinal +0, score +4, decision +8, update permission +0xc, ASP decision +0x4a, with no range guard.
- **Wrapper `0xffd10`:** stops at the first unsigned score strictly above the threshold. `0x27c0` returns 1 on success.
- **Identify** processes groups of at most three from the end of the list and adds the group base to the ordinal.
- **Saved update `0x442050`:** handler `0x36948` → slot +0x88 (`0x311c8`) hands over and clears the saved pair. Adapter `0x5450` then calls DeleteRecord, followed by AddRecord only if DeleteRecord returns exactly 0 ([storage interface](https://learn.microsoft.com/en-us/windows/win32/api/winbio_adapter/ns-winbio_adapter-winbio_storage_interface)). A failed add does not restore the deleted record.
- **EngineAdapterCommitEnrollment:** sends a size query then a payload query, both with flag 1, and calls AddRecord without DeleteRecord ([contract](https://learn.microsoft.com/en-us/windows/win32/api/winbio_adapter/nc-winbio_adapter-pibio_engine_commit_enrollment_fn)). A saved pair is copied at full length with no capacity check.
- **Size query `0x30704`:** any nonzero flag triggers serialization (`0x4f6d0`) and can replace the identity caches.
- **Serialization `0xa9e90`/`0x50550`:** ordered TLV containers (two-byte LE tags, four-byte lengths) plus a SHA-256 over three metadata descriptors. The output is wrapped by CryptProtectData (flags 0, no entropy). DPAPI is a Windows storage boundary that a Linux matcher does not reproduce.
- **Discard `0x44201c`** (→ `0x35c20` → `0x2e8a0`) ignores its cleanup results and always sets status 0. The idle helper passes 0x1388 (5000). Invalidation (`0x4ebd0` → `0x50350`) zeroes and frees four buffers.

### Matcher alternatives and native extraction

Historical research evidence. It does not authorize new operations or override current contracts.

#### ORB descriptor and rigid-fit screens

- OpenCV ORB (different detector, 256-bit descriptor) at native size, against the unchanged 30-image gallery and three held-outs. Strict mutual 2NN ratio 0.75, similarity RANSAC with a 3-pixel residual. To pass, the positive needed ≥4 distinct one-to-one rounded supports on both sides in ≥2 gallery members, and both negatives needed none.

| ORB probe | Keypoints | Max mutual matches | Max distinct geometric support | Supporting members |
|---|---:|---:|---:|---:|
| Positive | 246 | 8 | 3 | 0 |
| Negative 1 | 226 | 1 | 0 | 0 |
| Negative 2 | 246 | 1 | 0 | 0 |

- Positive fits had only 2–3 distinct correspondences, so the shortfall lies beyond feature availability.
- Rigid-fit variant (exhaustive unit-scale rigid pairs plus one least-squares refit): positive support fell to 2, negatives stayed 0. 80 seeds gave 13 refinements and 5 finite transforms, none with 4 supports.
- Neither variant was selected. The vendor component-map descriptor plus geometric fit stayed the closest working comparison.
- **Cause** ([offline replay](#offline-replay-answers)): on this 144×56 strip ORB keypoints repeat barely above chance and their descriptors are uncorrelated, so no transform model or RANSAC setting can recover support.

#### SIGFM feasibility and loss diagnostics

- Source: unchanged SIGFM from the open [libfprint MR !530](https://gitlab.freedesktop.org/libfprint/libfprint/-/merge_requests/530), commit `bed05d2926c35f6d3c38fb59d8753b5480735b16`, LGPL-2.1-or-later. OpenCV 4.12.0, default SIFT, unchanged 144×56 pixels, no preprocessing, 30 gallery templates, 3 held-outs, gallery-first order. Screen: any score ≥40 (generic wrapper value; the Elan value 24 was not used).

| SIGFM probe | Keypoints | Max score | Gallery scores ≥40 | Decision |
|---|---:|---:|---:|---|
| Positive | 265 | 10 | 0 | Reject |
| Negative 1 | 237 | 0 | 0 | Reject |
| Negative 2 | 320 | 0 | 0 | Reject |

- The score counts pairs of consistent correspondence edges, not keypoints or minutiae.
- Comparator defect: points sharing the gallery-side integer y collapse even when x differs. Fix: change the second y comparison from `<` to `==` (order by gallery y, then x). A synthetic five-point same-row case went from 0 to 45; all 33 feature records and 90 corpus scores were unchanged. Patch: `.work/sigfm-comparator-20261003/`.

| Diagnostic, 30 comparisons per probe | Positive | Negative 1 | Negative 2 |
|---|---:|---:|---:|
| Return before geometry: raw ratio minimum | 24 | 25 | 29 |
| Return before angle scoring: length-edge minimum | 5 | 5 | 1 |
| Reach final angle scoring | 1 | 0 | 0 |
| Unique candidate correspondences, maximum | 12 | 8 | 5 |
| Length edges tested / accepted | 167 / 12 | 78 / 1 | 10 / 0 |
| Accepted length edges in one comparison, maximum | 7 | 1 | 0 |
| Score upper bound from those edges, maximum | 21 | 0 | 0 |
| Observed score, maximum | 10 | 0 | 0 |

- 25 of 30 positive comparisons had <5 unique candidates; four points give at most 6 edges and 15 edge pairs, so 40 is unreachable. Score 40 needs 10 kept edges; the maximum was 7 (≤21 pairs). Only gallery member 17 reached final scoring: 21 angle pairs, 10 passing, score 10. All 8,877 KNN rows per probe had two neighbors, none nonfinite.
- Pitfall: support was lost before the angular filter, so scorer patches and threshold tuning were stopped. Neither configuration was selected. Contribution questions: [the local, unsent upstream draft](upstream-proposal.md).

#### Native feature boundary and extractor composition contract

- The private `*-native.c` helpers execute extracted vendor code; they are oracles, not an independent extractor. Some Python references load vendor-derived weights or tables.
- Default is one level and one octave; multiscale support is not required.
- Milestone: a source-implemented pipeline from a 144×56 image to ordered features and the 128 binary decisions before the projection. The two projection banks (8,192 int32 coefficients and 64 biases each) stay oracle-only.
- Composition: canonical raw strip with exactly one row reversal → nine-tile production → regional admission and tagging → capacity reduction → generated-point safety.
- Sort: 9510 is the complete routine (9500 is RET/padding). It is unstable: comparator A730 returns +1 even for exact class/strength ties, including self-comparison. Preserve this.
- Final records are partitioned by class and sorted by signed final angle within each partition, after global coordinate conversion, not by coordinates.
- All of the first 250 payload pointers, inactive slots included, are restored before descriptor production.
- Return whole-input DOMAIN_UNSUPPORTED before execution unless arithmetic and address safety are proven.

#### Source extractor capacity and composition

- A C++ candidate and an independent Python/NumPy reference agree byte-for-byte on all 273 admitted inputs (16 base fixtures, seeds 1..256, one raw125 witness), including intermediate maps, table states, exact sorting and restored-slot descriptor association. UBSan clean; 160 identity-tagged sorting cases pass.
- Capacity: 125 raw candidates per tile, a 500-slot global table, 250 retained. Seed1/tile8 reaches global500 insertion; seed25/tile8 reaches capacity, then refinement loss without backfill; seed126 finishes detection with 500 points.
- Pitfall: random seeds peaked at 87 raw points per tile and never hit raw125. A constructed lattice (product periods 4×5, zero phase, amplitude 127) was needed. In tile0 it returns 125 of 126 eligible peaks, stopping at local (10,27) before (12,27): the limit truncates in scan order.
- The 19-input suite (16 bases, seeds 1 and 25, raw125 witness) covers every mandatory lane. An asymmetric ramp distinguishes the row reversal and raw rows 54/55. DFE0 exterior samples, A730 ties and both classes occur; the 273 inputs contain 164 exact-180 angle normalizations.

#### Original-stage oracle

- The oracle calls original stages explicitly with retained per-point scratch rather than executing AA00, keeping each point's F2A0 allocations so all 128 decision DWORDs are observable.
- Pitfall, call contracts: D290 takes six arguments, with capacity and margin as 5 and 6 (the seven-argument signature was wrong). F250 inserts before refining; the refinement-only seam is D520.
- All 19 fixtures pass: 22,551 checkpoints, 916 point observations, 117,248 binary decisions, ordering and record association matching.

#### Projection reconciliation and combined image screens

- The recovered DE70 formula and the four pinned oracle banks reproduce all 916 projected 8-byte outputs (587 class-zero, 329 nonzero-class). Synthetic catalogs of 4/6/4, 29/32 and 42 records match fresh original extraction.
- Whole-core ASP host scores stay below thresholds: 29/32 records score 0/649. Pitfall: an inherited zero-class-prefix assumption earlier produced invalid 711/0 results.
- An identical 42-record image scores 0 from the original learned scorer, despite identity geometry, 25 fit supports and 42 direct correspondences at mean distance 0.
- Fixed 12×12 screen (catalogs of 29..114 records, 100-candidate cap, 144 pairs): 17 cross-image scores exceed the strict 1200 threshold; all 12 identity pairs stay below it.

#### Saved-corpus feature-support screen

- Rule: full 128-bit reciprocal associations plus rigid geometric support; continue only with ≥4 separated, axis-spread supports in two positive gallery files, each lower bound above every negative upper bound.
- All 33 native streams match the reference (8,228 records); all 90 comparisons completed. Best positive lower/upper 14/17; negatives 4/5 and 4/4; 11 positive files qualify.
- Cost: 77.287 s wall, 70.086 s CPU for 5,608,500 descriptor distances, 401,134 hypotheses, 2,147,580 residual tests and 264,221 spacing checks.

#### Gallery alignment consistency

- 30 gallery streams, 435 pairs, 4,060 two-hop/direct triples; every pair produced a transform.
- Unfiltered relationships are inconsistent: maximum four-corner disagreement median 136.389 px, p90 222.714, range 0.174–385.158 (from squared-error interval midpoints).
- Representative separated support: median 4, range 2–49 (9 pairs at 2, 201 at 3, 40 at 4, 185 at ≥5). The direct representative U differs from the independent pair upper bound in 33 pairs.

| Min representative L across triple | Triples | Median px | p90 px |
|---|---:|---:|---:|
| 3 | 3,029 | 158.655 | 231.222 |
| 4 | 180 | 60.292 | 207.317 |
| 5 | 101 | 3.478 | 8.193 |
| 6 | 55 | 2.801 | 5.724 |

- The association is not monotonic and no cutoff is selected. Run: 353.985 s wall. Do not treat all pair estimates as reliable alignment. Evidence (`support-strata.json`): `.work/gallery-alignment-20261005/`.

#### Windows verification views and native sample matching

- Windows verification: direct views can reach `88D0` without eligible stored enrollment relationships. The `81F0` refinement bypass preserves the direct result; zero augmentation from `7720` does not replace it in `7A80`. Augmentation changes seed statistics and temporary transforms but creates no fitted initial view; a sole view is repeated for scoring.
- Windows does not always compare every sample: `8E60` can suppress later direct fits depending on mode, propagated transform and earlier score, so traversal can change view membership. `80B0` checks probe seed eligibility, stored transform and component identity without rechecking stored-edge confidence bytes. A direct-fit error propagates while final scoring still runs.
- Native C++ sample matcher: full-128-bit pair semantics, ≤250 records per image, coordinates guarded to the 144×56 canvas before exact arithmetic; passes 316 synthetic pair fixtures. Research rule: MATCH needs ≥2 gallery comparisons with L≥6, all 30 complete. Saved positive MATCH, both negatives NO_MATCH; second-highest L 13, 4, 4. About 0.28–0.29 s wall per 30 comparisons.

#### Maintained offline components and enrollment state

- The native pair core has no vendor table, projection, DLL, image or filesystem dependency. It became a driver-internal C owner under the offline boundary in `docs/architecture.md`.
- The old eight-raw-frame correlation template is incompatible with the 30-separate-feature-sample decision; enrollment needs its own contract.
- Maintained C pair component: passes ordinary and UBSan tests (316 synthetic differential cases, reduced-budget failures, exact-arithmetic witnesses, allocation failures). All 360 pair outputs from the latest 12 Linux images against the 30-gallery reference match in every field.
- Maintained C extractor: complete output matches on 273 synthetic images, 160 sorting cases and the 12 saved Linux images in both builds (count, class boundary, every ordered field, all 128 descriptor bits with record association), for the pinned resource profile on x86_64 floating point.
- In-process composition (extract once, map records directly into pair inputs, 30 comparisons): all 360 results match — 6 index MATCH, 6 ring/middle NO_MATCH, second-highest support unchanged. 1.07 s CPU, 1.54 s wall.
- Independent enrollment state: extracting the 30 raw gallery images matched all 7,478 ordered records, counts and class boundaries. A separately launched verifier loading galleries only from that state reproduced all 360 pair outputs and the 12 decisions. Thirty samples is fixture policy.

#### Independent resource generation and adoption

- A standalone mathematical generator produces every extractor resource without reading historical arrays: Gaussian weights, the 360-entry trig tables, two floating scalars, 64 recurrence seeds, and the 29-region/128-pair sampling pattern. Profile: `independent-gaussian-sigma5over2-lcg1024-v1`.
- Generated weight48 is 5 (historical 0); all other values match. The sole weight lookup's circular offset guard caps the index at 38, so 48 is unreachable; revisit if the consumer changes. All 273 synthetic inputs give unchanged outputs.
- `tools/generate-feature-profile.py` regenerates the checked-in C data. `validity-feature-profile.c/.h` exposes immutable resources and the profile identity with no runtime loading or initialization. Generator tests prove ambiguous-rounding refusal and that failed checks write nothing.
- Trig: each entry is nearest-integer `65536*cos(k*pi/180)` / `65536*sin(k*pi/180)`, k 0–359. Machin π bounds and Taylor interval bounds certify unique rounding with no half ties. All 2,880 signed LE32 bytes match the pinned tables.

#### Fresh Windows images and alternative matcher scope

- 14 fresh Windows-acquired images outside the gallery, unchanged rule (420 pairs): 4 right index MATCH (second-highest L 23/31/15/37); 5 right ring NO_MATCH (L 4/3/3/4/3); 5 right middle NO_MATCH (L 3/4/3/3/4).
- SourceAFIS stock configurations gave overlapping scores at low DPI and zeros at 400–1000 DPI, so there is no supported native drop-in ([small-sensor fusion](https://sourceafis.machinezoo.com/custom), [stock tutorial](https://sourceafis.machinezoo.com/java), [implementations](https://sourceafis.machinezoo.com/)).
- The bounded preprojection pipeline was prioritized over another whole-matcher port or more SIGFM tuning. The architecture owns production matcher selection.

#### Extractor primitives (original-instruction checks)

Each stage was verified against unchanged original instructions on bounded synthetic inputs, with host substitutes for allocation and fill. Pipeline order. Receipts: `.work/descriptor-primitives-20261003/`.

- **Byte conversion and padding (9EA0, copy helper 3190):** bytes become DWORDs ×65536; outer edges padded with 128×65536, 10 pixels wide. AA00 calls A400 mode 0 (response/points), then A500 mode 1 (descriptor preparation), both using stored clipped tile geometry and outer-edge flags. 144×56 gives nine overlapping tiles, padded width 68, top/middle/bottom heights 38/38/40 (the final row keeps the remainder); not one padded whole-strip image.
- **Smoothing (10110):** the caller shifts right by 6 before and left by 6 after, so smoothing sees I×1024 for byte I. Arithmetic shifts apply per product before summation; five taps; dimensions retained. Coefficients from FE10 and a fixed table: [287,927,1666,927,287], sum 4094, signed multiply/shift and normalization order preserved. Constant-one interior gives 65024 in final caller units. Pyramid downsampling is not used by the default single level.
- **Gradient:** one level at unchanged padded dimensions, radius one, ((1126*1024 + 0x80000) >> 20). R1 adds one leaf kernel; radius two is a separate configuration. Zero exterior samples.
- **Response (CDD0, mode 0):** five gradient passes over three physical maps — A aliases level offsets +20/+30/+48, B +28/+40, C +38/+50. Final A and B hold the pure second derivatives; CDD0 overwrites the mixed derivative in C with the determinant. Each derivative is arithmetically shifted by 12 before low-32-bit multiply and subtract; signed rounding gives center-impulse 16 vs 9 for opposite signs.
- **Peaks (CEE0, 929-byte leaf):** one level, margin 10, capacity 125, thresholds 5592/168, squared suppression distance 1. On 68×38 it scans x∈[10,58), y∈[10,28); a peak needs response >5592 and a strict signed maximum over 8 neighbors. Appends follow scan order and stop at capacity without ranking. Class is 0 only when both pure second derivatives are negative. Suppression is unreachable (distinct strict maxima are ≥4 apart squared); its replacement branch would keep the last append's class. Records hold integer coordinates in 31 defined bytes; +0x0b is uninitialized padding. Unreturned records stay untouched.
- **Insertion (F250 → D290 → D520):** F250 keeps the incoming count as refinement start, calls D290, tail-calls D520 on the appended suffix. With capacity 500, D290 allocates 125 raw records (4,000 bytes) regardless of room; a full table allocates nothing. Inserts integer coordinates as Q16, copies only class, strength and the +0x0c DWORD, keeping resident payload and padding. Insertion stops at capacity before refinement; rejected refinements give no backfill. The raw init loop clears the same first QWORD repeatedly and does not zero the allocation.
- **Refinement (D520, helpers D410/D4C0):** every integer shift is kept before division, including separately shifted opposite determinant denominators; signed quotients truncate toward zero. Singular solves leave corrections unchanged; D520 initializes them once per call but rejects a failed solve even with in-range carried values. Accepted corrections lie in [-128,128] on both axes (1/128 pixel). Removal shifts class, strength, coordinates and +0x0c down while payload slots and padding stay with the destination index; D520 revisits the shifted successor at the same index. The inactive tail is not cleared.
- **Regional filter (A8B0 via A860):** a stable border filter, not duplicate suppression or ranking. A860 derives temporary global integer coordinates from local Q16, clipped tile origin and left/top padding. Admission: 3 ≤ x < width-3 and 3 ≤ y < height-3. Accepted records keep local Q16 and move as whole 32-byte records; prefix untouched, tail not cleared. Returns the retained count without writing the workspace count; AA00 adopts it and tags regions afterward.
- **Orientation (D870):** integer polynomial/quadrant arithmetic; do not substitute atan2. 109 positions in a strict radius-6 disk contribute fixed weighted vectors to 42 cyclic seven-bin windows; the first strictly strongest window wins and its vector sets direction. Exact integer shifts matter. The quality byte is a capped histogram-variance statistic: a zero map gives orientation 0 and quality 255, so it is neither confidence nor a flat-input reject. No sample-bounds check; test with interior points.
- **Pattern:** the default constructor returns 29 regions as 87 region DWORDs and 256 pair DWORDs (128 pairs).
- **Descriptor sampling (DFE0):** out-of-bounds component reads use sentinel 0x800000 before rotation (gradient filtering uses zero). The sentinel is rotated through low-32-bit products before arithmetic shifts, with original trig windows and explicit signed wrapping; zero padding or ideal floating rotation is wrong. Pitfall: test with a 23×23 grid centered at (11,11); a 21×21 grid at (10,10) misses errors that final-payload checks miss.
- **Projection (DE70):** one bank per class, modulo 2^32, strict signed-positive threshold, LSB-first packing, OR-packed into payload buffers that must start at zero.
- **F2A0 caller:** processes a signed [start,end) range, calling D870 then DFE0 per entry. Only afterward converts the angle for storage: int32→binary32→binary64, separate multiply and add with original constants, truncation; exact 180 becomes 0. Sampling consumes the original orientation, not the stored angle. Workspace count unchanged; payload buffers borrowed. Test vector: angles 66433/205887/410758 → trig indices 58/179/359, stored 29/90/0.

#### Windows metadata observer and enrollment replay

- Pitfall: Frida 17.18.0 hides its own allocations from `Process.findRangeByAddress` ([Cloak](https://frida.re/docs/javascript-api/#cloak)). Use Windows `VirtualQuery` with committed-memory, readable-protection, guard-page and region-bound checks.
- Replay: enrollment completed at sample 23. Fresh clones reproduced scores 1735/0/0 and combined decisions 1/0/0 for the positive and two negatives.
- Layout: core extraction saw rows 56, stride 144, resolution 363. Template `VTML+4` was 49180 bytes; the ASP allocation's leading DWORD was 2720 (layout values, not feature counts). Selector-7 capacity 2540 is static.

#### Windows update persistence and enrollment archive

- Verification and identification can request an updated template through IOCTL `0x442050` and persist it via the Windows storage adapter. Do not describe Windows authentication as strictly read-only.
- The saved corrected enrollment archive holds 13 capture-program requests, 13 image records and 13 responses of 2154 bytes, plus setup and LED traffic. Pitfall: its crypto hooks dropped buffers under 64 bytes, losing short commands and status replies after TLS MAC/padding.
- The historical eight-strip prototype required a fresh `0x02` finger-detected event per stage, kept finger-present status through stage completion, and paused 3 s for lift. It is not the current enrollment contract.

#### Linux capture failures and observer correction

- The collector's software `READY` comes before interrupt polling, so it does not mean the hardware armed. A SIGSEGV seen once belonged to the external timeout wrapper.
- The saved working Linux reference and the Windows trace share request order and lengths through the first capture and image read; both send the blue LED command before the capture program.
- The built-in identify payload differs from the working Windows one in 14,801 of 18,869 bytes; changing only its mode byte does not recreate it.
- Second-scan field: both requests use opcode 0x02. Program offset 1749 is the low byte of the tag 0x2e control DWORD at body+4, separate from the mode WORD at body+0. Writer 918b0 takes it from its fourth argument; 821d0 builds it from input predicates. Windows uses 0x13 (= 0x01|0x02|0x10); the Linux reference repeats 0x02. The enrollment capture sends 0x23, the finger-up wait 0x13 ([control bits](#capture-control-bits)). Request metadata: 0x51→0x39→0x02.
- Pitfall: the storage loader prefers a saved reference capture program in the pairing directory over the built-in payload. Select each program path explicitly, and record capture, cancellation and device close as separate outcomes.
- Built-in probe: dark sensor, no image. First capture request/response 18,869/2,154 bytes, status 0; the first three interrupts matched the reference. The fourth (event type 3) parsed as progress (subtype 65, state 3) where the reference reports image ready (subtype 66, state 4), so the driver kept waiting and no image read followed.
- Pitfall, observer: automatic cleanup released the floating FpPrint reference that enrollment consumes. Retain the local reference explicitly.
- Pitfall, provenance: a frame arriving before the operator cue, or a firmware finger-detected event alone, is not a fresh touch; interrupt sequence and timing do not distinguish contact from none.
- Saved-reference-program frames (8064 bytes): no-touch NO_MATCH (240 features, second-highest L3); held right index MATCH (250 features, gallery 21 at L6, gallery 23 at L7, second-highest L6 on the boundary); follow-up index NO_MATCH (L5), ring L3, middle L4.

#### Capture-program comparisons and Linux image trials

- Built-in, saved Linux reference and working Windows programs share one chunk layout under the little-endian `<HH>` parser.
- Linux reference vs Windows identify differ only in `0x34` Timeslot Table2D (144 bytes), `0x30` Line Update (7956) and `0x48` Baseline Frame (7921). The 28-byte `0x2e` Image Reconstruction chunk is identical. python-validity builds line-update data from calibration data for other sensor families.
- The unchanged Windows-derived mode-0x02 program with a held right index gave MATCH: 217 features, six qualifying galleries, second-highest L12 (reference-program trials gave L6/L5).
- Guided batch, same program, one session: 24 distinct images; all 12 index MATCH, 6 ring and 6 middle NO_MATCH (720 comparisons). 1,032 within-batch and historical consistency comparisons support the operator's finger groups. The first empty-reader control produced no image.

#### Baseline constructor and population path

- The tag0x48 constructor is RVA 0x92a00, called directly at 0x830cb inside 0x821d0. R8 is the baseline descriptor at context 0xd8; RDX is a separate output-command object. It copies dimensions from descriptor offsets 4 and 8 and the buffer at 0x10 into an aligned TLV and appends it to the output list. **It does not generate baseline sample values.** The "Baseline Frame" string belongs to a diagnostic TLV consumer.
- Static population path (same context type): 0x64e00 returns context 0x98. 0x69300 fills the source descriptor at context 0xb8 via 0x65120, then passes the baseline output at 0xd8 via 0x65500 to 0xaae40. Depending on a sensor-descriptor field, host processing copies or transforms the acquired input and writes baseline dimensions and pointer. Acquisition reaches the indirect provider call at 0xf6849 through request 0x938ae010. Context 0x274 (labelled baseline-enable here) is set to 1 when bit 0x02 of opcode 01 reply byte 0x17 is **clear**; it is 1 on this reader ([context 0x274](#context-0x274-and-capture-mode)).

#### Baseline-use runtime observations

- Scalar-only Windows hooks during ~30 s no-finger lock windows: 0x821d0 and 0x92a00 form nested entry/return pairs in one thread and context. Constructor source equals context 0xd8, baseline-enable 1, descriptor status 1, dimensions 152×56, both return 0. No population or provider hook fired, even attached before an ordinary service start.
- Pitfall: `sc.exe stop WbioSrvc` can leave the service in StopPending, and a collector waiting for Stopped overruns its budget. Report restoration as pending and continue the upload.

#### Initialization entrypoints

- Guarded route: RVA 0x273d4 → 0x1b028 → 0x46e90 → 0x613a0 → 0x6ee20 → dispatcher case 7 → 0x69300. Skipped when object field +0x150 == 1; successful initialization sets it. Nested guards condition reachability.
- Vendor diagnostic names (conditional paths): `PrepareHardware` creates a worker running `ProcessPairing`, whose state dispatch can reach `deviceCalibrate`; the idle-suspend/resume helper can call `deviceInitAndCalibrate`; `CaptureImage` error 0xd7 clears the initialized flag and retries initialization.
- `HostProcessDbgBreakOnDriverLoad` (UMDF 2.31+, including UMDF 1.x) gives a post-load attach window but needs a reboot and changes framework timeout behavior ([Microsoft's WDF debugging settings](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/registry-values-for-debugging-kmdf-drivers#hostprocessdbgbreakondriverload-driver-specific)).
- Installed identities: UMDF service `ImagePath` → driver 5.5.3536.1066; Windows build 26200/UBR 9457; WUDFHost/Platform 10.0.26100.8521; WUDFx/x02000 10.0.26100.9278; service library metadata 1.11. Per-driver delay absent; global driver-load delay DWORD 0.
- After Linux pairing, Windows still enumerates the reader with status OK, and existing Windows enrollment still recognized the right index and rejected the right ring finger.
- `ProcessPairing` calls `deviceInit` before computing its dispatch state. Uncached initialization reaches 0x1f2a8 → 0x469f0 → 0x6a3f0. Flags at device+0x143 are synthesized metadata, not a passive read of pairing state. **State 4 selects calibration both for one paired-looking flag combination and whenever bit 4 is clear, so it does not indicate an already-paired path.** Other states reach pairing, unpairing and firmware paths, and ordinary driver loading can enter fresh-certificate handling.
- A disposable VM protects guest files, not the reader's pairing or flash, so early-load hardware observation is blocked.

#### Startup transport provider and worker lifetime

- 0x28300 is a pure DWORD==1 test.
- Constructor 0xf7910: conditionally queries an interface pointer from the input's trailing pointer and a fixed software IID into context+0xc8, without checking status before 0xf90b0. Then runs 0xde3e0 (critical section) and 0xfb880 (event/thread setup) before publishing the transport; on failure calls the same cleanup family.
- Provider 0xf90b0, ordinary branch: CreateFileA plus WinUSB Initialize, QueryPipe, ResetPipe, SetPipePolicy. Queries pipe indices 0–4 tolerating failures, then requires indices 1 and 0 and checks their policy setters. Policies: 2000 ms transfer timeout on both, partial reads disabled on index 1, short-packet termination on index 0 ([WinUSB pipe-policy contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/winusb-functions-for-pipe-policy-modification)). Pipe indices are not endpoint addresses.
- Alternate branch: virtual slot 0x18 produces the handle, return unchecked. It is never selected in the shipped driver ([alternate transport](#alternate-transport-backend)). Neither branch unwinds locally; partial handle or policy state is left to the caller's cleanup.
- Events are unnamed, initially nonsignaled, auto-reset.
- Thread: entry 0x10634c with a context holding 0xfb560 and the transport. Raw creation flags 0x1 (outside documented CreateThread values). If wrapper allocation fails after creation, a NULL wrapper can be published with status 0.
- Worker 0xfb560 zeroes 7 local bytes before I/O. When pending U+0x5c == 1 and the callback is non-NULL, it reports a 7-byte buffer through a stack-owned callback record outside the critical section. One I/O branch requests a 5-byte copy; the other does not check its count.
- Shutdown wait 0x9c4 = 2500 ms; the worker's own wait is INFINITE. Cleanup 0xfb990 sets a host stop flag, ignores the wait status and helper results, and continues with releases; a NULL wrapper skips stop/signal/wait but still releases. Release is not gated on a successful wait.
- 0x10634c installs the context, or copies callback/argument fields into an existing one and releases the incoming one; the getter can allocate. On normal return 0x1062bc forwards the DWORD result to ExitThread after optional cleanup. 0x104918 is a HeapFree attempt.

#### Conditional initialization records and request 14

- Call `6B1B0` (22-byte record producer): a nonzero provider field +240 skips only this call. Request `0x938AE008` goes through generic dispatch and a branch that discards the producer's status, then reports success with length 22 unconditionally; the producer also masks failure from an optional context helper.
- Record acquisition: the global-table route requests an 18-byte device descriptor via `WinUsb_GetDescriptor` without checking the actual length. The optional HID helper writes into embedded storage at U+60, creates events and critical sections, and selects interfaces by VID/PID filters without unique-device association; enumeration is unbounded. A failed preparsed-data path can close a handle and still publish it.
- 0x7a6d0 tests a RAM descriptor field against 0xff; 0x7a8d0 receives mode 0.
- Request 0x938ae024 (0x666a0 → handler 0xf6c80): control setup `c0 14 00 00 00 00 02 00` via `WinUsb_ControlTransfer`, 2 bytes requested, only the low byte copied to the caller. Neither branch checks the transferred count, and the 2-byte local starts at zero. Historical usbmon: 3 exact submissions, each status 0 with 2 actual bytes.

#### Baseline acquisition and transaction provenance

- Request 0x938ae010 → 0xf73b0 → 0xf8200 → 0xfa270 → pipe read: queries pipe index 2, then `WinUsb_ReadPipe`. Returned count and short-read flag are separate outputs.
- Consumer selector 9289 (0x2449) uniquely selects driver descriptor table entry 41; sensor 0x190/ROM 0x33 labels alone do not.
- Base width 144 is increased by 8 in 0x957a0, giving 152×56. Decoder 0x96f30 averages rows or retained frames per the height/stride/count controls; the non-strip baseline branch then copies the decoded bytes.
- Case 7 calls `69300(H,0,1,0)`; the **fourth** argument 0 enables optional TLV42 postprocessing and quality rejection (see Fresh calibration producer boundary). `baseline-reconstruction-01/` is a conditional reconstruction.
- Old calibration commands request 57 or 169 rows at stride 152, with TLV2f scalar 56 and TLV42 length 8. The historical raw files match those lengths but cannot contain the full selected input span of ≥51072 bytes; treat them as unbound candidates.
- The Linux observer saves ordinary frames, not calibration input.

#### Calibration command production and resource binding

- 63610 selects and prepares resources, separate from the 59510 → 821d0 opcode 02 builder. Preparation can send selected resource bytes under opcode 06, a 1a cancellation sent only when the context is not fresh and failure recovery. The buffer is bound before command submission; the request 010 acquisition follows successful completion.
- Requested rows gain one when stride×rows is divisible by 64. The emitted row field is 16-bit, so a supported domain must exclude truncation and overflow.
- The calibration builder passes arg3 = 0, excluding the existing-baseline tag48 call guarded by arg3 == 4.
- ROM descriptor byte +b values 32/33 select a0c60 in the chunk30 path.
- Default kind 1 preparation and metadata lists are fixed DLL tables 165f50 and 19cf80, registered through 76d80 into the context's source owner. Each has two candidates: preparation requires ROM family 6, revision 20 (0x14) and byte 0x0a == 1, with byte 0x17 bit 0x20 distinguishing its entries; for metadata, revision match affects rank, not rejection, and ties keep the first entry.
- The historical opcode 01 reply (84490 strips the 2 status bytes before 5b4b0) selects preparation ordinal 15 (the 10500-byte program) and metadata ordinal 38. Its three fragments concatenate to a **1688-byte template with 12 TLVs**, including 2f scalar 56 and 34 length 536; tag 30 is absent. The tag34 header length 536 and the body's leading WORDs 0/0 are distinct inputs. a0c60 ROM33 helpers: a3520/a33a0/a3270. Evidence: `default-resource-binding-01/`.

#### ROM33 chunk model and full command assembly

- Family 6/revision 20 selects new-format output: 6 base records plus bounded optional row records. Compression, signed scaling with saturation, padding and serialization produce chunks 30/43 plus optional 44 (chunks, not a full opcode 02 command). Factory data, no optional rows, C294 = 1 emits 196 bytes.
- Parameters: C294 is an explicit UInt32 with wrap-around subtraction for its repeat value. C288 must exist for the selected register offsets. data-at68 is explicit bytes or the fixed factory table; data-at80 controls optional rows. Reject constant nonempty supplied data: the native zero-bit compressor requests a zero-size allocation and then reaches a byte writer.
- ABI: caller 926e0 prepares a sixth mode scalar, but a0c60 consumes only five arguments; mode 0 is caller context.
- Full opcode 02 assembly, in order (`calibration-command-assembly-01/`):
  1. Deep-copy the template and apply the prefix edits.
  2. Append tag17 and the optional properties.
  3. Translate the edited template into ROM33 chunks.
  4. Apply the later calibration edits.
  5. Serialize the ordered nodes and the command header.

  The prefix edits preserve every template value the chunk model consumes (all 514 C294/C4c cases).
- State: configuration initializes C294 to 2. Fresh ROM33 record loading copies 56 bytes into S68 after a 4-byte prefix; a missing record skips the other-product fallback. S80 is 152×56 = 8512 bytes. Restored state may have other lengths, and S68 allocation reuse keeps its prior length. C4c comes from provider metadata plus a conditional override. C108 starts NULL and stays NULL: its only setter, `0x5fd20`, has no caller. NULL emits no property node ([C108](#c108-property-list)).
- The no-finger Windows traces reached 821d0 → 92a00 in the mode 4/tag48 path, not the 59510 mode 0 calibration command.

#### Synthetic complete-command parity

- In `calibration-command-oracle-02/`, the original 821d0 composition and 83360 query/fill produced the same 1901-, 1901- and 10309-byte commands as the source model for three synthetic cases: factory data; C4c == 2; supplied nonconstant 56-byte S68 plus 8512-byte S80. Controls: rows 56, stride 152, C294 = 2. Excludes the 59510 event/send wrapper; C108 NULL.

### Conditional ordinary capture command

- Mode 4 under flags 0x430 (same ROM 0x33 template, C23c = 1, NULL properties) differs from calibration in three ways:
  - 91340/939c0 inserts a 44-byte tag26 from explicit UInt32 controls C230/C234/C238.
  - 64980/92a00 conditionally appends tag48 from the separate context+d8 descriptor.
  - 89250 attempts a final register edit; the template lacks register-table entry 8000203c, so it returns 73 without editing, and 821d0 ignores that and reports success.
- Node order: template, tag17, tag26, translated calibration chunks, optional tag48.
- Inputs: S68/S70 must be absent/zero or exactly 56 bytes/56 (a0c60 uses S70 as compression length). An enabled baseline needs an explicit descriptor and matching span; a NULL pointer gives status 6e plus list cleanup; a disabled baseline succeeds without tag48. **The baseline is not inferred from S80.**
- A full 152×56 baseline plus 8512-byte S80 gives 18845 bytes, node lengths 1688, 4, 44, 8584, 8520. Against native code (`ordinary-command-oracle-01/`): baseline-enabled C4c 0 and C4c 2 each give 18845 bytes/5 nodes; baseline-disabled C4c 0 gives 10325 bytes/4 nodes; all byte-equal. Synthetic inputs: S68 = bytes 0..55, S70 = 56; C230/C234/C238 = 10/110/25; builder/query/fill statuses 0/0x74/0.
- The saved 18869-byte Windows capture program (20 TLVs) has one 40-byte tag26 body; its DWORDs at body+0c and +10 give effective scalar 160 after subtracting 0x20000 and 0x9ffe0 (UInt32).
- Serializer 65e20 writes descriptors from context+98/b8/d8: the third plane's dimension-product bytes when its data pointer and dimensions are nonzero, then its optional row array. `baseline-scm-recovery-01/` recovered that plane: DWORD dimensions 152/56, 8512 bytes. Total 17080 bytes: S68 56, S80 8512, baseline 8512, with S68/S80 equal to the prior recovery.
- That tuple with controls 100/200/40 (effective 160): the model gives 18833 bytes/18 TLVs vs the saved 18869 bytes/20 TLVs. C4c 0 matches all 18 shared records; C4c 2 differs in three tag34 bytes. The saved command adds a 32-byte tag2e and a 4-byte empty tag47 (36 bytes); its opaque 5-byte prefix differs only at offset 3.
- tag2e/tag47 branch: after C23c == 1, any of flags bits 800/10000/80000 enables 82a30..82a74. 821d0 calls 918b0 at 82bfa, after tag26 and before translated calibration; template tag2f selects helper mode 2 at 82ad1. 918b0 emits the 32-byte tag2e, then calls 92580 at 91cea, which appends an empty tag47 at 9262c..92638. Inputs: a control DWORD from the flags and argument 6, fields of the selected 529d0 entry, and pure helper ab770. The flags also affect 898c0's earlier control input.
- Rows: 83360 reads descriptor WORD+0 at 83459 and emits it at wire bytes 3..4; 821d0 sets it from its row argument at 82394..8239c, the only use of argument 2. The zero-row branch at 830e0..83131 is restricted to selectors b3/143b, which 2449 bypasses. Other consumers do not read WORD0: 91340 reads other fields; 926e0 passes the copied template and extent to a0c60 (S68/S70, S80/S88); 8fb90 uses metadata WORD12 = 56; 92a00 uses the baseline descriptor; 918b0/92580/89250 consume the node list. **Zero header rows do not imply empty state or zero baseline geometry.** The saved schema has helper mode 2, control 2, row WORD 0.
- Reproduction (`ordinary-row0-comparison-01/`): recovered tuple, rows 0, flags 0xc30, C4c 0, argument 6 = 0, controls 100/200/40 → exactly 18869 bytes and 20 TLVs, byte-for-byte equal to the saved Windows command. Node lengths 1688, 4, 44, 32, 4, 8572, 8520; builder status 0; final register lookup 73/no-edit. Correction (Windows driver study, L5 §11): capture start really passes flags 0xc8f0 plus parameter bits and controls 160/260/100; the bytes are the same because the extra bits add nothing with this template and only the effective value 160 is emitted.
- `ordinary-explicit-inputs-01/` removes DLL resource selection: it validates the selected TLV layout, command-record offsets, required calibration spans and the missing final-register condition before building. Four synthetic outputs pass.
- The maintained `validity_capture_build_rom33()` implements that explicit-input contract and matches all four reference hashes. Tests cover every compression width, signed scaling, scalar copies, row/baseline separation, rejected inputs and output ownership. It gives no permission to redistribute vendor resources.
- Current composition is owned by [Native Cached Session Admission](architecture.md#native-cached-session-admission) and [Native Acquisition And Extraction](architecture.md#native-acquisition-and-extraction).

### Fresh calibration producer boundary

`6ee20` runs its cases in order and stops at the first error. Case 3 (zero-based; cases 0–2 are disabled by a constant) loads S68 from device record `80000003`, case 6 produces S80, and case 7 runs a separate acquisition for the final baseline. The fresh path is not equivalent to restoring the Windows cache.

**Case 6/7 controls.**
- Case 6 calls `72af0(H,10,4,160,row_indices,0,200)` with rows 4, 18, 28, 38, 51. The zero sixth argument excludes the iterative-refinement and repeated-acquisition block.
- The initial `69300(H,0,0,1)` uses processing control 1. It bypasses postprocessing and, under descriptor flag 80, disables quality rejection. Metrics still run. Case 7 `69300(H,0,1,0)` uses control 0, which enables both.
- The third argument is saved but unused. The **fourth** goes to 65120, is stored at work+28, and is tested by 957a0 and quality selection.
- Template tag42 has mode 2, offset 8, count 144. `ccce0`/`cd230` process nine 16-byte blocks per row.
- One acquisition is 51072 logical + 152 padding = **51224 bytes**.

**Acceptance.**
- S80 is copied before the terminal checks. `73420` looks up record `8000000c` and copies its 720-byte reference after a 4-byte prefix. `74fd0` compares the five selected rows with that signed reference, using scaled, clamped samples and a squared-difference score.
- **The path can fail after writing S80. A populated buffer is not accepted calibration.**
- Case 7 runs only after case 6 succeeds. If its quality check fails, the new status becomes the result, prior accepted Cd8, S80 and Sbc stay intact, no baseline is admitted, Cd8 replacement is skipped, and 69300 returns outer status d8.
- Pitfall: the frozen `fresh-calibration-model-01/` bound these controls to the third argument, which reversed the branches. The result was a 5040-byte transform difference, a false reject of an admissible initial acquisition and a false accept of a rejected baseline. Use `fresh-calibration-control-correction-01/`. Never use the old producer or its `produce()` binding.

**Kernels and resources.**
- The 16-byte transform is `(J4−2I4)⊗(J4−2I4)`, followed by an arithmetic shift and saturation. A reference shorter than the 4-byte prefix is an explicit refusal. Transport success and short=false are external preconditions.
- A generated 56-byte ramp `12+i` matches the selected static-table hash. The six copied scalar resources are 333, 0, 400, 380, 50, 100. The 1688-byte template is literal register and timeslot configuration.

**Maintained pure-C state producer.**
- Selected S68 and reference records come through the maintained decoder, and Linux raw acquisitions feed the producer. Decode, quality, transform and score use no opaque table.
- Two stages return opaque owned INITIAL/COMPLETE states. Written S80 is kept distinct from accepted S80, and the baseline requires the later acquisition.
- A missing record is refused as explicit absence and never gets an invented lookup status. A failed baseline cannot change an accepted initial state.
- Tests cover score 200/201 and quality 14/15. All 91 synthetic staged pairs match, plus 16 extent/absence guards. A saved-session replay matched every S68/S80/baseline byte and metric: initial score 8, 48 bad rows with rejection disabled, 0 bad rows in the final baseline.

**Calibration command entrypoint.** It accepts S68 alone, or S68 plus accepted S80. Stride is fixed at 152 and header rows at 337, with no ordinary configuration or baseline nodes. It shares the compression, translation and post-edit helpers without changing ordinary admission. 16 reference commands across eight compression widths match, and the ordinary goldens are unchanged. Saved inputs reproduce the 1917-byte and 10269-byte commands.

**Async child.** The prepared native OPEN parent calls it. [Native Cached Session Admission](architecture.md#native-cached-session-admission) owns the composition. The child copies the explicit resources, decodes the selected records, gates command 2 on accepted INITIAL, and publishes COMPLETE only after the baseline is accepted. Both 51224-byte raw reads use EP82. It rejects short encrypted writes and reports TLS errors as metadata only. Offline tests with fake async USB cover all 28 cancellation handoffs, cancellation before publication, transfer and stage failures, cleanup before parent completion, and close/finalization.

**Preparation.**
- DLL ordinal 15 at RVA 17b590 is byte-for-byte the 10500-byte `validity_enroll_hostpart_blob`, including the historical 85954d version. `validity_build_enroll_hostpart_command()` emits the same opcode 06 frame. Opcode 3e is a 1-byte flash-information query, not a host-part write ([persistent effects](#persistent-command-effects)).
- Selector 97640 checks flags 04000000. Under the default table/subtype 2 it picks ordinal 13's 660-byte normal capsule. This supersedes the earlier "bit20" description.
- The successful sequence is conditional 1a, the normal 661-byte opcode 06, 5b, then the 10501-byte opcode 06. This is the existing Linux capture preparation, and it serves both acquisitions in one session. The wrapper recovery/retry branches, including the host `WinUsb_ResetPipe` (not a device opcode), run only on failure.

**Calibration acquisitions.**
- Both use builder mode 0, stride 152 and 337 rows. 69900 adds one padding row to 336 logical rows before 662b0/59510/821d0 build header `02 98 00 51 01`. Command 1 has S68 and no S80. Command 2 uses accepted S80. Neither needs the baseline. Do not loosen the ordinary mode 4 builder to produce these requests.
- After the command completes, 63340 reads 51224 raw bytes through the provider, outside application TLS.
- WinUSB uses alternate setting 0 and pipe index 2 on the interface handle at U+8. The cached descriptors show interface 0/alt 0 with endpoints 01, 81, 82, 83, 84, so **82 is BULK IN with max packet 64**. [WinUsb_QueryPipe](https://learn.microsoft.com/en-us/windows/win32/api/winusb/nf-winusb-winusb_querypipe) defines the index as the zero-based endpoint position. A live adapter must recheck the descriptor shape.
- 63410 is local cleanup, not a wire cancellation.

**Opcode 02 reply.**
- The reply is status only, or auxiliary bytes after the 2-byte status. 63230/989e0 checks magic 30000288 and copies the payload. 98b30 exposes the DWORD count at offset 4 and the vector at offset 8. Native code bounds neither.
- The height-56 path in aae40 ignores the vector; only the height-1 strip branch uses it. An empty reply leaves the old host cache.
- Required check, applied before raw capture:
  - status 0, with either no auxiliary bytes or a complete 8-byte header;
  - correct magic, count ≤ 3fffffff, and at least 4*count following bytes;
  - the rest stays opaque within the 24576-byte application-reply bound.
- Record each reply's length, magic match, count and refusal category. Do not keep the body.
- Pitfall: an exact `8+4*count` check rejects real Windows replies. Modes 2 and 19 both return 2154 bytes with status 0, correct magic and count 134, while the exposed view needs only 546.

**C4c and properties.** The WINUSB provider 008 path f7c10/f9ec0 builds 22-byte metadata from the USB device descriptor and sets byte 15 to 1. `6b1b0` uses that value as C4c and overrides it to 2 only for PID 0050 or subclass 80/82. The target is PID 0088, class ff, subclass 10. It takes neither override nor the fa030 zero-class fallback, so **C4c = 1**. Empty properties are a Linux-owned absence: operation 2's NULL-owner path emits no property node and succeeds. Evidence: `calibration-transport-evidence-01/`.

**Probe adapter (`fresh-calibration-probe-02/`).** One staged producer body yields owned accepted S80 after case 6, then consumes the separate case 7 transfer. It never fakes a second acquisition or replays case 6. The C adapter takes exclusive run-directory admission before entering the device lifecycle, and it waits at the record, raw1 and raw2 boundaries. Only an accepted raw1 permits command 2. Command lengths vary with S68 compression: **1861..1957 bytes initially, 10213..10309 later.**

**Live Linux calibration.** Both 51224-byte acquisitions completed. The initial S80 and the final 8512-byte baseline passed, with score 8 and accepted quality. The commands were 1917 and 10269 bytes. Both opcode 02 replies were 2154 bytes with correct magic and count 134. All 13 command statuses were as expected. Offline reconstruction of S68 (56), S80 (8512) and the baseline (8512) matches the live session exactly.

**Ordinary command from the Linux tuple** (`linux-calibrated-capture-01/`).
- The C builder and the Python explicit-input reference produce identical 18869-byte commands for header rows 0 and 56. Profile: mode 4, flags 0xc30, C294 2, C4c 0, C23c 1, C230 100/C234 200/C238 40, argument 6 = 0. Test selection: header rows 0, effective scalar 160, non-null owned state, NULL properties, mandatory 152×56 baseline.
- C4c 0 gives the same result as C4c 1. Under flags 0xc30, bit 800 forces prefix argument 1 (8268a → 82725) and selects 918b0 at 82a54, which bypasses both C4c reads at 82714 and 82c3c.
- Argument 6 is only tested for equality to 1. Control 2 excludes 1, and 0 selects the same branch.
- The configuration triple merges into an effective 160, used only in two tag26 DWORDs. 100/200/40 and 160/160/0 give identical 44-byte nodes.
- Keep opcode 02, builder mode 4 and tag2e helper mode 2 distinct.

**Live capture with the generated row-0 command.**
- One 8064-byte frame arrived at 1.133 s, and cancel/close completed at 4.133 s. Source/native feature parity passed with 250 records. Of 30 gallery comparisons, 11 qualified, with second-highest L20. That is a MATCH under the rule of at least two galleries with L>=6.
- Guided session: 6 right-index, 3 right-ring and 3 right-middle images, plus 2 empty-reader controls. Each contact gave one 8064-byte image with clean cancel/close. The controls ended at the internal no-image timeout. All 12 images passed parity at 250 records. Of 360 comparisons, the 6 index images gave MATCH (second-highest L15–23) and the 6 wrong-finger images gave NO_MATCH (L3–4, no qualifying galleries).
- Against 24 earlier labelled Linux scans, each new image's median L was 8.5–21.5 against its own finger group and 3 against the other groups. Cross-finger maxima were 4 internal and 5 historical. A single same-index pair can be weak (L3).

### Calibration record request boundary

**Request.** The record source picked by `613a0`/`6fbc0` reaches `5a610` internal operation 2d and its fixed handler `88690`. The handler sends the nine-byte request `6f 00 0e 00 00 00 00 00 00`, the same as python-validity's `get_factory_bits(0x0e00)`, and allows up to 8200 response bytes.

**Response.** A 2-byte little-endian status, an opaque DWORD, then a DWORD record count. Each record has a 12-byte header: opaque DWORD, body-length WORD, category byte, uninterpreted byte, full DWORD lookup key. The body takes the declared length, padded to a 4-byte boundary.

**Linux admission rules.** These are deliberately stricter than the native parser:
- Accept only status 0, even though the generic Windows converter accepts nonzero aliases.
- The frame must be fully consumed, with coherent, aligned extents and a total of at most 8200 bytes.
- The selected full keys are `80000003` and `8000000c`. A missing record stays absent. A duplicate selected key is refused; the native last-match rule is not applied.
- Minimum selected body sizes are 60 and 724 bytes. They give S68 = bytes 4..59 (56 bytes) and the reference = bytes 4..723 (720 bytes).
- Opaque and padding bytes need not be zero.

**Windows preparation.** The Windows wrapper is not a standalone read-only path:
- `69070` first calls `639f0`, which can enter opcode 06 preparation.
- `5a610` can retry through `7a9c0` recovery after a send failure.
- Wider arrival code then invokes calibration dispatch.
- The wrapper can return without sending in three cases: its resource list is absent, a gate skips selection bit 1, or no resource matches.
- The 6f handler only allocates, fills and submits the query. It has no write or reset branch.
- The normal Linux capsule is distinct from the resource that the Windows wrapper selects.

**Codec.** The pure codec lives in `validity-protocol.c`. Synthetic tests cover request bytes, selection and absence, independently copied outputs, status refusal, complete framing, alignment, duplicates, undersized bodies and malformed later records. Normal driver acquisition does not call it.

**Live Linux read.**
- Preparation used the historical encrypted prefix from commit 85954d: `1a`, the normal 661-byte `06` capsule, `5b`, `01`, `19`, `75`. Current session preparation keeps that prefix and capsule payload.
- `6f` was sent once, stopping before scan setup. It returned status 0 and 922 bytes holding seven category-0e records. Each selected key occurred once, with lengths 60 and 724, and the decoder admitted both.
- The reply was byte-identical to an older saved response. Fresh S68 is nonconstant, which meets the ordinary builder's input-domain requirement.
- In cleanup, the first command returned the specifically allowed status 0491 and the remaining six returned 0.
- Evidence: private `direct-record-probe-01/`. The one-use packet must not be replayed.

**Pitfalls.**
- Public open sets up TLS but does not run the encrypted prefix.
- Internal exchange needs an active libfprint action, so an idle call after open completes does not work. Keep the real OPEN action active during the exchange, then complete open and use public close even if the read failed.

### Saved Windows calibration candidate

**Storage.** Calibration lives in the per-device named property store `Device Data`, value `CalibrationData`.
- QueryInterface at 1f264..1f290 obtains IWDFDevice3 (IID 863d943a-c9cd-4655-a8d6-c84ef411cc0d). In the WDK 10.0.26100.1 UMDF 1.11 header, vtable offset 40 is RetrieveDevicePropertyStore.
- At 265d2 the driver passes `Device Data`, `WdfPropertyStoreCreateIfMissing` (1, a flag, not a disposition result), the output store pointer and a NULL disposition.
- The store sits under the hardware key's Device Parameters tree, with the store name as a subkey. Resolve the location through SetupAPI instead of guessing an absolute registry path.
- Getter: 1b09b → 46e90 → 48b70 → 61bb0. Save: 1abc0 uses 47060 and 48d90, then writes through 257cc at 1aee0.
- Protection is DPAPI. eac40 reaches CryptProtectData/CryptUnprotectData through 11cf60/11cf66, with flags 0 and NULL entropy.
- Vendor init/restore is unsafe for read-only recovery. It enables store creation, 1b028 can call the setter at 1b283, and a successful restore can call save 1abc0 at 1b483.

**Package layout.**
- A length-prefixed 61570 state serialization, then a length-prefixed 65e20 acquisition serialization: three descriptors plus optional image planes and row arrays. The state header holds metadata and pointer values, so treat the whole package as sensitive.
- Let Q be the start of the first serialized state chunk. Its 0xc0-byte header starts at Q+0x28, and bodies start at Q+0xe8. Let Lxx be the DWORD at state-header offset xx. S68 starts at Q+0xe8+L08+L20+L30+L40+L58, with length L70. S80 follows, with length L88.
- Serializer 61570 copies L20, but the cursor in restore 61bb0 does not consume it. Use the serializer's layout. L20 (and L08) are always 0 on this build: their only producer, `0x6fd30` (from record 80000001), is called only from a case of `0x6eec0` whose enable flag is a constant 0. A nonzero L20 would pass restore's extent check and shift every later field n bytes early, so the two layouts agree only because L20 is 0.

**Strict parser.**
- Two length-prefixed payloads. Their lengths plus the two prefixes must equal the exact decrypted extent.
- Payload 1: minimum length 0xf4; starts with DWORD 0xe4, version 2, selector 0x2449; a zero padding byte at 0x27; its eight ordered body lengths plus 0xf4 must equal its length; the final 12 bytes are opaque.
- Payload 2: three 0x20 acquisition descriptors. A descriptor contributes only when its data pointer and both dimensions are nonzero: n*m bytes, plus n row bytes if its row pointer is nonzero.
- Use checked arithmetic and exact final extents, even for unselected bodies. Saved pointers serve only as null/non-null flags; never dereference or export them.
- S68 is either absent (zero length and pointer) or exactly 56 bytes with a nonzero pointer. S80 is either absent or exactly 8512 bytes. Any other shape gives no output.
- The serializer copies S80 only when its pointer is set, but its size estimate counts a stale nonzero length. Reject inconsistent shortened packages.
- Ciphertext must be REG_BINARY and exactly 26470 bytes, and the decrypted size is capped at 26470. Validate the whole state and acquisition sections before copying either span. The contract is in private `calibration-cache-extract-01/contract.md`.
- The observed guest store held `CalibrationData` as REG_BINARY (type 3), 26470 bytes, for its one registered reader.

**Recovery (stopped campaign).** To restart it, work only in a fresh disposable child VM layer. Register one own-process, demand-start LocalService service through SCM, so that SCM assigns the token and loads the profile. Accept output only after the process has actually exited and registration removal is confirmed; SERVICE_STOPPED or DeleteService success alone is not enough. Export only the 8568-byte S68‖S80 concatenation (56 + 8512 bytes) and keep it private. Pitfall: a NULL-password LocalService `LogonUserW` from the administrator context returned ERROR_ACCESS_DENIED (5). Missing or ambiguous audit evidence never justifies switching account or privilege.

**Command check with the recovered spans.** The source assembly model accepts the spans with rows 56, stride 152, C294=2, state present, C108=NULL and explicit C4c controls 0/2. Each case yields 10269 bytes. Running the original 821d0 composition plus the 83360 query/fill serialization on the same spans matched byte for byte, with node lengths 1688, 4, 8572. Evidence: private `actual-cache-command-oracle-01/`. The active boundary is in `docs/architecture.md`.

Contracts: [IWDFDevice3](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wudfddi/nn-wudfddi-iwdfdevice3), [RetrieveDevicePropertyStore](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wudfddi/nf-wudfddi-iwdfdevice-retrievedevicepropertystore), [CryptUnprotectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata), [LogonUserW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonuserw), [service accounts](https://learn.microsoft.com/en-us/windows/win32/services/service-user-accounts), [deletion semantics](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice).

### Ordinary capture status and completion boundaries

- **Status 0xD7 (215).** One producer: on a selected sensor-profile branch, a successful descriptor lookup finds the baseline descriptor's status DWORD ≠ 1, and D7 returns through the request and capture wrappers. Other callees can propagate the same number. CaptureImage then reinitializes (return ignored) and makes one more capture call. The inner code also has separate status, event and bit-mask backedges, so this is not a global retry bound.
- **Raw success is not image completion.** After some postprocessing or wait failures, 0x12630 calls 0x16618, which returns a constant 0 and overwrites the earlier status. A separate diagnostic bitfield exists. The returns from callback install and removal are ignored.
- **Notification is not image output.** Callback 0x112c8 writes a status DWORD and attempts SetEvent; it publishes no image. Registration stores the callback and context before forwarding to a deeper provider. Removal neither clears those fields nor visibly waits for callbacks. The event is auto-reset and starts nonsignaled.
- **Output fields.** 0x49460 can return 0 without writing its 16-byte output, or it can write zero dimensions plus an error mask and still return 0. That output holds dimensions and flags, not the image pointer. There are two constructed vtables: one reports a fixed 88-byte record, and the other computes a variable capacity and calls payload helpers. Both publish an 8-byte length, and the outer constructor consumes its low DWORD. The variable route can write length and header fields and then return a nonzero status.
- **Waits.** 0x15400 contains a direct INFINITE event wait, and its final reset can overwrite an earlier failure or cancellation status. 0xde840 supplies DWORD millisecond ticks. The final setters publish the stack context at outer+0x100 and write its +0xa0 control; neither produces the S+80 pointer.

**Rule:** native completion must keep a valid image extent separate from status, diagnostics and cancellation. Copying the Windows wrapper's zero result would lose that distinction.

Evidence: `.work/linux-capture-diagnosis-20261005/capture-program-provenance/`.

### Selected extractor resource origins

- **Orientation weights.** The consumer visits 109 positions inside a strict radius-six disk and uses 33 of the 49 quadrant weight entries. Of the 16 unused entries, 15 are positive and the last is zero. Rounding `65536/(2*pi*sigma^2) * exp(-(i^2+j^2)/(2*sigma^2))` with sigma=5/2 to the nearest integer reproduces all 33 consumed weights and 48 of the 49 entries. The unused (6,6) entry is 5 by the formula but 0 in the table. Keep that exception instead of fitting it away.
- **Angle scalars.** `65536*pi` and `90/(65536*pi)` reproduce the exact bits, either as once-rounded high-precision expressions or with the tested binary64 staging.
- **Descriptor seeds.** There are 64 fixed DWORD seeds, and the first six choices are overridden by their indices. The remaining 58 seeds deterministically build 29 regions and 128 ordered component comparisons; there is no runtime random generator. The recurrence `s=(214013*s+2531011) mod 2^31`, output `s>>16`, starting from state 1024, reproduces all 64 seeds. It is the only solution across all 65536 low bits of the first output state.

Runtime adoption and distribution are separate decisions. Evidence: `.work/windows-matching-research-20261005/extractor-resource-recipes-20261010/`.

### Selected capture resource origins

- The 1688-byte template comes from three fixed Windows software fragments (12 TLVs, with register-record grammar and edits).
- The 660-byte normal capsule and the 10500-byte HOSTPART capsule come from their selected descriptors, with opcode 06 framing. Cancellation 1A and setup 5B have selected host framing and conditional dispatch.
- The 56-byte static span is the 12+i ramp.
- The six ordinary-capture scalars come from fixed profile metadata: 333, 0, 400, 380, 50, 100. Control bit 0x8 passes a boolean to the helper and selects the alternate value 150. Controls 2/3 leave that bit clear. Calibration commands skip this scalar branch.
- S68, accepted S80 and the final baseline remain distinct device-derived inputs.

Evidence: `.work/linux-capture-diagnosis-20261005/capture-program-provenance/selected-capture-resource-source-20261010/`. Host grammar, transformations and emit routes are in `rom33-command-helpers-01/`, `rom33-command-model-01/` and `calibration-command-producer-01/` under the same owner.

### Native implementation research priorities

The [registered beta](architecture.md#isolated-registered-beta) implements four-view enrollment, a versioned host print, and repeat verification after a clean result. It needs explicit opt-in and a qualified local capture template. Its evidence is the [smoke test](#isolated-registered-beta-hardware-smoke) and the [post-restart miss](#post-restart-verification-miss-and-saved-print-coverage). The extractor, the full 128-bit pair matcher, the calibration math and the capture builders have synthetic and saved-input evidence. Explicit image inputs allowed isolated integration.

#### Work limits and cancellation

**Baseline timings** (one host, generated inputs, warm medians; fixture setup, encoding and release excluded): extraction about 2–4 ms; completed 250-record crowded pair 229 ms; 250-record spread pair about 456 ms; xorshift self-pair about 506 ms. The spread pair and the self-pair both returned inconclusive `WORK_LIMIT` at the spacing cap and published no result, so the extractor's own output can reach this exit.

**Bounds at 250 records per side.** Loops allow at most 62,500 descriptor distances, 62,250 directed hypotheses and 15,687,000 residual checks. The default spacing cap is 200,000,000, and the first overrun is reported at 200,000,001. Observed maxima: 62,500 distances, 44,054 hypotheses, 11,101,608 residual checks, 200,000,001 spacing ticks. The counters exclude sorting, grouping and allocation.

**Self-pair spacing.** The 200,000,000 requests split into 8,089 for anchors and 199,991,911 for greedy retention. They covered only 16,683 distinct unordered pairs. The first over-cap request came during greedy retention. The spacing predicate depends only on the two candidates' fixed coordinates.

**Decision: keep the current matcher and its logical-work contract.**
- A symmetric cache would preserve the contract only if each request were charged before lookup in the same order, and it adds memory.
- A geometry-ordered conflict index charges the exact rank of the first retained conflict. Across 95 ordinary and UBSan observations it preserved statuses, counters and outputs, including both inconclusive exits. Speedups: varying-row fixture 193.7–196.1 ms → 36.7–36.8 ms at the current cap; full-cap xorshift pair 1,898–1,903 ms → 274.8–275.7 ms. One full-cap scalar slot hit its CPU limit. The index remains available for a later bounded adoption decision.
- Requiring valid over-limit comparisons to complete would need an explicit budget-contract decision.

**Cancellation** (emulated USB, maintained acquisition worker, 15 runs, cancel submitted before extraction): 2.464–4.781 ms from submission to the action callback. The worker finishes extraction. The main context then discards the unpublished result and frees worker data before action completion. Emulated close took 20–30 µs.

Evidence: [work observations](../.work/native-work-assessment-20261108/results.jsonl), [cancellation](../.work/native-cancel-assessment-20261108/results.jsonl), [indexed-path timings](../.work/native-greedy-feasibility-20261108/results.jsonl).

#### Windows comparison and ASP phase counts

The [comparison campaign](implementation-plan.md#windows-parity-reverse-engineering-campaign) tracks projection, graph refinement, scoring, ASP acceptance and normal Windows settings. Context flags and cutoffs are separate fields from the evaluator's feature flags, gates and descriptor counts. A qualified normal comparison needs one transaction that ties the normal configuration and the selected candidate to primary/secondary descriptor identities, attempted, retained and setup counts, outputs, and unmasked statuses.

**Standalone ASP transaction (49 ordered steps).**
- Primary emission retains 677 features (643 ordinary + 34 auxiliary) and uses the default 677/36/2 descriptor.
- Secondary emission retains 62 features, but the selected descriptor, setup and activation are empty and consume 0. The caller derives the secondary input pointer as the total retained count minus the descriptor input count.
- Empty `h0/[0,0]` activation computes no output node. Setup still writes bias 1, which the caller reads before applying its signed-cutoff ±999999 policy. With context flags 128 and cutoff 9500, the caller publishes secondary −999999, a sentinel and not a network score.
- Pitfall: an observer that demanded unconditional secondary count equality rejected this valid branch. Nonempty inputs keep the count relation. The empty branch requires setup and activation `h0/[0,0]`, the source-derived end pointer, observed secondary emission, clear policy bits 8/9, and matching signed primary/cutoff publication.
- Held-out replay against reference revision 02: the positive scored 1735 with ASP and combined acceptance, and both negatives scored 0 and were rejected.

**Guest operation (stopped campaign).** Guest UTC ran about six hours ahead of the host, so query events in guest time. Guest service state can change between checks, so recheck it before relying on it. Consent prompts need an attended operator with guest console focus. A GTK viewer captured the mouse, while Remmina worked.

#### Auxiliary features and score publication

**Pointer route.** `[[matcher+0x240]+0x70] -> ASPstate+0x30 -> live C+0x28`. `FE0D0` returns it. `A4EF0` passes it through `1029B0` to the `103E90` callback, and `103030` passes the stored pointer to `11D230`. The pointer is stored without copying or freeing the pointee. Disassembly: `.work/offline-template-create-fe0d0.txt` and siblings.

**Producer.** In 1580, selector 17 installs aux+8 in QM+20. 27C0 passes it as 8E60 argument 10, which forwards it to 88D0 argument 5. That is the 136-byte raw-statistics output modeled in `fit-score-raw-correction-20261011/reference.py`. The 34 values are raw statistics, not normalized network integers. The no-support branch supplies 34 signed −2 values. Normal FED30/FFD10 paths allocate the descriptor and the count-34 buffer once, then reinstall and reuse them. FE990 frees the buffer, then the descriptor.

**Emission.** A missing pointer, or either eligibility flag clear, skips emission. An eligible count of 0 returns early after earlier writes, without publishing the final count. Positive counts emit at most 34 DWORDs, and a NULL data pointer supplies zeros. Controls are reread during iteration. The 136 bytes land unchanged at primary indices 643..676, giving counts 677/62/739.

**Helper and export.** The helper checks the first data DWORD before the count. Sentinel −2 with a positive count refuses without evaluation, and export maps that to context score 0. Eligible non-sentinel data selects divisor 3, independent of the emitter's eligibility. The fallback is 5/1.

**Default resources** (local vendor-derived research resources, not for distribution):

| Resource | Location | Contents |
| --- | --- | --- |
| Normalization | RVA 19E600..19FB28, 5416 bytes | 677 FLOAT32 mean/scale pairs, all finite, scales positive |
| Weights | RVA 19FB30..1B79B8, 97928 bytes | 24482 signed DWORD node-major coefficients and biases, split 24408/74 between layers |

**Late score adjustment.** After 11E4C0 publishes the network output and applies the empty-secondary policy, 11DB29 tests the candidate byte at +8. If it is > 4, 11DB2F..3D adds `0x4000 - U16(candidate + 0x914)` to the primary in 32-bit arithmetic. The published primary can therefore differ from the network output, and the empty-secondary cutoff check must use the signed primary from before the adjustment. Pitfall: a synthetic fixture used one value for both stages.

**Observer.** Two allocation-return taps bind the raw and normalized buffers, capturing 5428 bytes for one predeclared candidate before release.

#### Fixed-vector comparison and incomplete observations

**Result.** For one preselected candidate, using its observed raw vector, all 677 normalized DWORDs match, both network outputs match at −2978/2626, and the late adjustment yields the Windows primary 1891. Normal algorithm 202 dispatch with nonzero progress 3/4 requires both core calls; the skip branch leaves those outputs zero.

**Pitfalls: logging and harness.**
- A runner accepted the result file before stdout finished and terminated the producer, which left a truncated log (707 of 900 rows; earlier 634 of 808). Wait for the log to drain before accepting a result.
- A failure path that ends capture early makes incomplete stdout unusable as proof of a delivery defect.
- A cleanup failure (`FAIL / producer-cleanup`) can mask the first exception. Keep semantic failures separate from log and cleanup errors.
- Guest PowerShell 5.1 had effective policy Restricted, FullLanguage, so importing `host-proof.ps1` failed with `UnauthorizedAccessException / 0x80070005`. A policy setup that drained both streams and restored the settings worked.
- The VM viewer can look frozen while the guest is still progressing.

#### Enrollment inputs and gallery representations

**Candidate binding.** The candidate binds to the completed enrollment template clone and the first held-out query. Exports come from gallery samples 1–8, 10–12, 16–19 and 21–23 (18 exports). Samples 9, 13–15 and 20 are skipped, and 24–30 are not consumed.

**Prior state.** The stored prepared image and the query import use a zero seed; export uses the wrapper-counter seed. The cleanup helper is a no-op that clears the provider pointer. The initializer reaches the full-prior initializer. The finalizer serializes fixed fields and sets the format marker and length, which the evaluator decodes. Together they preserve all 2720 bytes for the initialized export domain (marker 0, extent 2720, bounded tail count; tail count 0 is preserved). Reuse the existing internal-prior math instead of writing another codec.

**Features.** The first 643 features depend on earlier helper feedback, so the comparison cannot bypass enrollment history. Fresh image preparation has no auxiliary attachment and uses the 643+62=705-feature preflight. The later 677-feature primary includes auxiliary input.

**One-image comparison.**
- A 2626-byte image-feature projection is qualified for identical geometry, selected branches, FP controls and owned-memory semantics. An exhausted-column read is value-dead but still needs readable backing.
- Held-out host run: status 0, 952 collected points, 296 final points. Service ledger rows = 790 fixed + one per final point (1086 here). The 1024-row ledger was too small; use the 1813-row layout derived from the point-domain bound. There are 65 allocation slots.
- The original invocation produced a byte-identical 1154512-byte frame, including the 2626-byte projection. The state is 14405475 bytes.
- Pitfall: persist the full state before frame packing. A packing refusal lost it once.

**Two sequential gallery images.** Both 1154512-byte image frames and both 196608-byte native export frames match. The first 2712-byte prior is exactly the second export's serialized input. SDK mode 0 with seeds 1/2 gives counts 1/2, and these branches bypass the auxiliary helper. The host prior is 2720 bytes and keeps an 8-byte tail, while the native oracle sees only the 2712-byte prefix. The third export needs same-call Quantum raw34.

**Quantum catalogs for gallery 1–3.** Inputs are the fixed extractor controls and exactly one vertical reversal. Progress 5/11/16 implies retained counts 1/2/3 within the ordinary 0..18 domain. Append builds each graph, and the third comparison restores the earlier two-node graph. Each catalog has 250 retained records, with class prefixes 129/134/125, and all 4012 frames and 250 projected features per image match byte for byte. The internal quality scalar is 98. The older 114-record representation fixture is too small; do not discard records to fit it. A fresh layout with a 2576-byte container and the full 250-record payload gives three matching 660192-byte frames.

**Graph updates.** N1 leaves the matrix unchanged. N2 can normalize both transforms to identity under the strong diagnostic predicate, but reverse-transform quantization means not every two-node update is inert. All source dependencies for the ordinary allocated N≤18 algorithm are retained, and the collection model still accepts an externally supplied post-update matrix. An additive graph calculation passes seven synthetic N1/2/3/4/18 cases (7580 matrix bytes). A payload codec handles fixed C18 and positive N1..18, reuses the exact general inverse, and preserves reserved, padding and inactive bytes.

**Pitfall: first enrollment pair** (250 records, N1/C18, enrollment branch). The run stopped at fetch-observer ledger row 73 because the harness reused an older observer whose stale candidate index had already been fixed elsewhere.

### Comparative evaluation boundary

- Every image captured, inspected, replayed or tuned on so far is development data, and so is the next reference-qualification block. Reserve validation by whole acquisition session before capture, with disjoint enrollment and probe inputs. Freeze the candidate, configuration, preprocessing, decision rules and retry rules before opening validation outcomes. If a validation result changes the candidate, that block becomes development data and the changed candidate needs fresh validation.
- **Identical-input comparison:** every implementation gets the same ordered enrollment attempts and probe images. Record the actual retained-sample association and the failures. Keep whole enrollment-policy results separate from a fixed common-subset matcher comparison.
- **Normal live Windows/Linux comparison:** preassign an alternating OS block order and use the same finger schedule, with full lifts and repositioning. Record instrumentation and VM conditions. Its outcomes include acquisition.
- **Accounting:** account for every scheduled attempt: acquisition or enrollment failure, ambiguous or duplicate touch, incomplete computation, match or nonmatch, and restoration. Image-level rates use qualified, completed common inputs. End-to-end results also keep attempts without usable images. Report missing pairs and decision disagreements. Run the fixed schedule to completion, with no favorable replacement and no outcome-driven retries. A preservation or guard failure stops the block and leaves the remaining rows UNRUN. Observer loss or an unqualified reference makes the affected comparison inconclusive.
- Treat repeated scans that share a person, finger or enrollment as clustered observations.

### Native enrollment contribution development control

This study used saved normalized features only. It had four two-sample gallery sessions (two held contacts, two lift/reposition) and six fresh probes. Both 5-second empty-reader controls returned no frame.

- Second-to-first L/U was 44/75 and 45/81 for the held contacts, and 11/17 and 16/25 for lift/reposition. Every held pair was byte-unequal, so byte-exact deduplication keeps both samples.
- Across all 56 directed pairs, held pairs scored 44 and 45 in both directions and lift/reposition pairs scored 11 and 16. Distinct-contact pairs ranged from 4 to 59, and 4 of 52 scored ≥44. The scores overlap, so no single similarity cutoff separates held samples from repositioned ones.
- At L>=6, one index probe had support from 2 held entries/2 contacts and 3 repositioned entries/3 contacts. The other had no held support and 2 repositioned entries/2 contacts. None of the four middle/ring probes had a supporting entry. Entry counts did not inflate contact counts.

### Private two-view public enrollment and verification trial

A two-touch right-index enrollment ran through the private public-API caller. Readmission started 2.002 s after the lift cue ended, and consistency was L=27. The FP3 was saved and reloaded in four fresh verification processes. Rule: both comparisons complete and at least one L>=6.

Results in order: right index MATCH (L 31/28), right middle NO_MATCH (2/3), second right index NO_MATCH (3/3), right ring NO_MATCH (3/3). The genuine miss fails the candidate. Neither genuine probe had support from the second view only. All sessions closed and were reaped cleanly. This candidate predates the [registered beta](architecture.md#isolated-registered-beta).

### Private genuine-miss diagnostic

Two new right-index probes, P1 and P2, were compared against the two-view print's views G1 and G2. Each probe had 250 records, a repeat extraction reproduced each output exactly, and matcher limits were unchanged.

| Query | Gallery | L | U |
| --- | --- | ---: | ---: |
| P1 | G1 | 22 | 28 |
| P1 | G2 | 12 | 19 |
| P2 | G1 | 10 | 14 |
| P2 | G2 | 2 | 3 |
| P1 | P2 | 46 | 67 |
| P2 | P1 | 46 | 67 |

Both probes match through G1 under the either-view rule, and neither has support from the second view only. The prespecified coverage discriminator (all four gallery U<6) was not met. These two captures rule out sparse output and an extraction-repeat anomaly.

### Offline cross-gallery enrollment assessment

Eight retained queries (4 right index, 2 middle, 2 ring) were scored against 40 enrollment views: the eight study views, the two-view print and the thirty-view print. All 320 comparisons completed under unchanged matcher limits. Policies used L>=6 with support from one or two distinct contacts, and a continuous held pair counted once.

| Gallery | Genuine matches, one contact | Genuine matches, two contacts |
| --- | ---: | ---: |
| Held study, four views / two contacts | 1/4 | 1/4 |
| Repositioned study, four views | 4/4 | 3/4 |
| All eight study views | 4/4 | 3/4 |
| Saved two-view enrollment | 4/4 | 3/4 |
| First two views of thirty-view enrollment | 4/4 | 1/4 |
| First four views of thirty-view enrollment | 4/4 | 4/4 |
| First eight, sixteen, or all thirty views | 4/4 | 4/4 |

- All four wrong-finger queries returned NO_MATCH under all 18 policies.
- Four chronological views is the smallest prespecified prefix that supports every genuine query twice. No threshold was tuned.
- For the two genuine-miss-diagnostic probes, every held-gallery upper bound was below six (max U=4 and 3), while other galleries gave positive support. One other held-gallery nonmatch reached max L=5/U=9.
- The 320 pairs took 1.081 s wall time (offline computation).

### Offline enrollment-only selection and contribution

The selection algorithm was fixed before any scoring and ran over 870 directed non-self comparisons among the thirty-view print's views. Greedy selection maximized additional enrollment-query support, capped at two, using L>=6 and chronological ties. No verification probes were used in selection.

- Selected order: E10, E08, E01, E02, E03, E04, E05, E06. Gains were 28, 27, 3, 0, 0, 0, 0, 0, for an objective of 58.
- E20 was ineligible. Its 206 records reached max L=5/U=5 against every other view in both directions.
- Under two-contact support, selected2 matched 3/4 genuine probes and chronological2 matched 1/4. Selected4 and selected8 tied their chronological counterparts at 4/4. Under one-contact support every set matched 4/4. Every set rejected all wrong-finger probes.
- Selected4's second-contact L scores were 28, 16, 12, 7, against 25, 22, 19, 21 for chronological4. Removing E10 or E02 from selected4 lost one probe's second support. Removing any single view from chronological4 or chronological30 changed no decision.
- Pitfall: E02 had zero gain on the enrollment proxy but still had value on a separate probe. Do not use this proxy as an adaptive enrollment stopping rule.
- Chronological4 remains the simpler development baseline. The run took 5.375 s wall time.

### Interrupted reusable-corpus collection

This collection kept 16 confirmed source/feature pairs: six right-index enrollment captures and ten query touches. It stopped at the first left-index attempt after an unclear voice cue.

- Pitfall: mixing TTS voices (flite slt and Piper Lessac) made a cue unclear and left the opening empty-reader control UNKNOWN. All cue assets now use the same pinned Piper model, config and pacing.
- All 16 raw strips reproduced their exact NFP1 outputs. Of the 84-pair matrix, 60 pairs completed and 24 were unavailable. The unknown control and four missing queries kept every policy from qualifying. A later empty control does not substitute for the earlier one.

The follow-up completed 26 sessions and 24 pairs. The operator reported that three of the four intended left-index touches were likely right index. The record therefore keeps 23 CONFIRMED rows and three UNKNOWN rows, and matching outcomes do not relabel them. The uncertain strips scored best L of 36 and 34 against right-index references, and 15 against each other. The [amended evaluation](architecture.md#left-index-label-completion) used fresh pairs in both blocks. The final confirmed old left-index touch remains unused reserved evidence.

### Left-index completion results

All six sessions completed, and all four left-index touches, lifts and empty conditions were confirmed. Development ran 84 comparisons and selected the first two enrollment views, with a match requiring at least one view at L≥6. The one-use reserved release then ran 56 comparisons. The selected rule and the four-view/two-support baseline both matched all four genuine first attempts and passed all four genuine pairs. Both rejected all six wrong-finger attempts across three pairs, and no genuine match needed a second touch. This supports taking the selected rule into an isolated Linux beta. The earlier two-view live miss remains part of the evidence.

### Static decode answers

Static reads of `synaWudfBioUsb66.dll` (UMDF sensor DLL) unless marked adapter (`synaBscAdapter66.dll`). Each answer states what the code computes; physical meaning still needs hardware.

#### Retry and reject reasons

- Host-path rejects reach WinBio only as `TOO_FAST` (internal status 0x194, from finger-event word 0x200) or poor quality. The mask map `0x18001063c` covers more reasons, but quality producer `0x1800bb6f0` masks with `0x89202002`, so the others never fire. The `69300`/TLV42 gate belongs to calibration only.
- Enrollment-update rejects always carry detail 10 (`MERGE_FAILURE`) set by adapter UpdateEnrollment (`0x180003770`, IOCTL `0x442010`).
- On Windows 10 and later, a version check in the IOCTL `0x442010` handler (`0x1800191cc`) skips the 68→`BAD_CAPTURE` upgrade, so an ordinary enrollment rejection (status 305) reaches WinBio as plain `I_MORE_DATA` with no reject detail. The production sample record's reject-detail field is 0 because the image pointer behind it is never set ([published image](#published-capture-image)).
- **Linux:** lifted contact → `REMOVE_FINGER`; quality or consistency → `GENERAL`, all as retries. A more specific reason is a Linux choice, not parity.

#### Enrollment rejection codes

The rejection field written by `FED30` is an enum. Wrapper `a4700` returns status 305 (non-fatal) for 68 and 69.

| Field | Cause | `FED30` return |
|---|---|---|
| 68 | More than T = (10 − clamp(cfg+0x18, 0, 5)) × 25 = 150 correspondences, tested only while counter C < 6 | 201 |
| 69 | Quality below 30, or template byte budget exceeded (`49180`, capacity 18) | 200 |
| 71 | Near-identity duplicate fit; 304 after four hits. Dormant: cfg+0x28 is 0 and its only setter writes 0 | 201 |
| 67 | Extraction failure (invalid-object or null-pointer paths only) | 200 |
| 0 | Zero image dimensions | 200 |

- C counts low-quality and overlap rejections together; at C ≥ 6 the overlap test switches off.
- Fatal codes 304, 307, 309, 602 and 111 set wrapper state 401 → `BAD_CAPTURE` plus `MERGE_FAILURE`.
- **Completion:** progress 100, or attempts ≥ target + 6 with at least selector-19 samples kept (default 1). `FED30` then returns 0 with state 400 even on a rejected call, so Windows never fails an enrollment for too many rejects. 400/401/402 are wrapper states (O+4); O+8 is progress.

#### Sign-in threshold and comparison mode

- Both identify (`0x442004`) and verify (`0x442008`) call `Match 0x3a590` with a literal comparison mode 1 (`0x3f7b0`, `0x4299a`); `0x512b0` applies it before every comparison. Config DWORD0 is the constant 2, so the DWORD0 == 1 rejection never fires.
- `0xffd10` overwrites the mode-derived threshold with 1100 (`0x1006a6`, getter `0x1730` entry 14) before the candidate loop; the accept test at `0x100bd8` is unsigned, strictly greater.
- The INF's only matcher entry (`matcherID=201`) is commented out, and no registry path feeds these fields.
- A probe with quality below 10 is rejected before matching (status 0x12f, `100519`). In native terms that is roughly 25 qualifying records.

#### Identification order

- Candidates are scanned in groups of three from the end, ascending within a group (seven records → [4,5,6], [1,2,3], [0]). The first candidate with a score strictly above the threshold wins; scores are never compared across candidates. No winner → `0x8009801f`.
- A core-match or allocation failure counts as no-match and skips the rest of its group. Decode or validation failure and ASP reject abort with `0x80098008`. An update-query failure after a match returns success with the group's first record, which may be the wrong identity.
- **Linux:** gallery order, first match wins; no-match is not an error; skip undecodable candidates, but fail the action on a comparison failure, as verification does.

#### Template update

- Disabled in the normal algorithm-202 + ASP configuration: `101D60` writes update slot 0 and `A4EF0` clears result+0xc, so adapter `0x5450` is never called. The dormant design triggers at score ≥ 1989 (`8E60`) and either appends the probe (`C5F0`) or replaces the least-cost sample on an 8-pixel grid metric (`C460`). Never adapting on Linux matches Windows.
- Loss modes exist only on that dormant path: adapter `0x5450` deletes then adds a zero-filled record when `0x442050` fails. Commit enrollment (adapter `0x3f00`) adds without deleting; a failed payload query can store the current enrollment as a zero or short record but cannot touch another.
- Template query `0x30704`: flag 0 is read-only arithmetic but omits the template section its size counted; a nonzero flag reallocates the identity and subfactor caches before any capacity check. Status 0 can mean nothing written or a partial prefix.
- Discard (`0x44201c` → `0x2e8a0`) frees the whole in-progress record (template blob zeroed first) and the cached authentication data; committed records survive and a later commit finds no stale template.

#### Context 0x274 and capture mode

- Context 0x274 = 1 on this reader: writer `0x6a71f` sets it when bit 0x02 of opcode 01 reply byte 0x17 is clear (the saved reply has 0x21). The same byte's bit 0x40, inverted, sets context 0x27c (also 1). Consumers include the tag48 append and the host image path in `49460`; the field also gates security and host-part code, so "baseline-enable" is only a label.
- Capture mode is 2 for every ordinary capture (sign-in, identify, enrollment, pre-capture). `0x170e0` recomputes it before each capture from opcode 01 family/revision (6 / 0x14 here); mode 1 needs revision 1, 3 or 6, and mode 3 is unreachable. Mode 2 → builder mode 4. Calibration callers `0x66465` and `0x96976` use builder mode 0 with no tag48.

#### Capture control bits

- Windows sends 0x02 for verify and identify and 0x23 for enrollment on this reader: control = 0x02 | 0x01 (enrollment, `argument6` = 1) | 0x20 (flag 0x200000, set for enrollment because dev+0x143 bit 0 is set here). The Linux builder takes both bits as inputs (`argument6`, `enrollment_hold`) and the acquisition sets them for enrollment; until 2026-12-15 it sent 0x02 for every capture. Live under 0x23 the reader holds `03 41 03` until the finger leaves the sensor, then reports `03 43 04 00 41`, as in the Windows trace.
- 0x13 comes only from pre-capture `15e2c`, run before verify/identify within 350 ms of the last success: it sends the 0x13 program, polls a state byte up to three times, then sends an ordinary 0x02. It is not a rearm bit.
- Other bits map from flags: 0x04/0x08/0x02 from 0x10000/0x80000/neither, 0x20 from 0x200000, 0x40 from 0x1000000, 0x80 from 0x2000000. Only 0x08 changes other command bytes (`ab770`); tag47 is independent.

#### C108 property list

The only setter, `0x5fd20`, has no reference anywhere, so C108 is always NULL. With NULL, capture (builder mode 4) and both calibration paths emit no property node; device init skips the step. A stored list would be freed by the context destructor, not left with the caller. The Linux builder's NULL matches every path.

#### Published capture image

- The S+80 image-descriptor pointer is only ever written NULL by its constructor. Production uses the fixed 88-byte encoder `0x10bec` (header-only WinBio record); the variable ANSI-381 encoder runs only in the adapter's biotest mode, so the adapter never receives pixels.
- The matcher reads a `VIMG` object (144 × 56 = 8064, 333 dpi) filled verbatim from the image record at offset 12; finalize skips reconstruction, and later stages only read pixels. The Windows matcher sees the same raw 8064 bytes Linux extracts from.
- Between `FED30` and `AA00` nothing changes the pixels: `1A30` clamps width to 255 and never reads the resolution argument (363), `4BC0` only builds the parameter block {500, 250, 10, 7, 1126, 5592, 16, 64, 1}. The listed extractor primitives are the whole preprocessing.

#### Feature stream and fit tolerance

- In `58B0`'s `33 + 10N` stream, N is the final retained count (≤ 250). The 33 bytes are an 8-byte reserved field (always zero), the N byte, a class-prefix byte, the quality low byte, and two 11-byte tables of cumulative indices at 15-degree angle-bin boundaries.
- The template grid is integer canvas pixels: `A860` floors Q16.16 coordinates, and `A8B0` keeps columns 3..140 and rows 3..52, so one-byte coordinates never clip.
- The initial fit (`73D0`) accepts dx² + dy² ≤ 8, which on integers is max(|dx|, |dy|) ≤ 2. The native matcher accepts dx² + dy² ≤ 4, so it rejects (2,1) and (2,2) offsets Windows' initial fit accepts. Later refinement checks are separate.
- Diagnostics: the extraction DWORD is quality (`18E0`: records with byte+0x0A > 15, × 100 / 250); the byte is coverage (`1920`: occupied share of a 5 × 14 grid of 10-pixel cells), which every path discards.

#### ASP buffers and secondary threshold

- The allocator is MSVC `malloc` (zero size → 1-byte block). The count-34 auxiliary descriptor and buffer are separate allocations, freed buffer-first and nulled in `FE990`. An allocation failure before publication leaks 16 + 136 bytes.
- The secondary threshold at context+0x1C04 has no store anywhere; it is 0 from the fresh-context memset or a whole-context copy.

#### Request 14

- Only zero versus nonzero is tested. As used, the byte means "the device holds an established secure session".
- Init (`0x6a3f0`): host session + nonzero → reuse; host session + zero → reset and full handshake; no host session + nonzero → 0xca, then `DeviceReset` sends `05 02 00` and init fails; no host session + zero → full handshake.
- Every command wrapper's send-failure path (`0x7a9c0`) drops the host session and reads the byte: nonzero → 0xca with no retry, zero → full handshake and one resend. Bulk-write failure (`0xfa540`) sends request 14 around a pipe reset. Close (`0x5f920`) sends `close_notify` only when the byte is nonzero. A non-0xca handshake failure returns 0xcc, which leads to pairing.
- **Linux:** an OPEN has no host session, so zero → fresh handshake and nonzero → stop and report, with no reboot.

#### Persistent command effects

- Flash erase/write and ownership commands appear only in pairing (4f, 3f erase, 41 write, reboot), unpairing (10 plus 97 zero bytes, reboot) and firmware-extension update (3f, 41, 42, reboot). Dispatcher `0x5f6f0`, ID table `0x13bbb0`, frame builder `0x89c30`.
- Init reboots with `05 02 00` on failure (`0x1f2a8`, except 0xcc/0xc9) or on flags bit 0x2 (`0x27d18`). 0xcc (sensor state 0xf, host-part check `0x94340`) hands off to pairing. Linux copies neither.
- Commands with unknown effect on init or calibration: 06, 08, 57, 6c, 1a and request 14.

#### Power, reconnect and teardown

- Idle timeout 5000 ms (`0x1388`, INF `DefaultIdleTimeout`), cannot wake from S0, D3 (D2 while enrolling). D0 entry and exit send nothing; exit joins the capture thread and clears the initialized and calibrated flags. The next request sleeps 500 ms and re-initialises on the wire, then restores calibration from the registry cache (Windows driver study, RECONCILED C17; corrects an earlier reading that no commands are sent). Whether TLS is resumed or renegotiated then is open.
- Surprise removal sends nothing and completes a pending capture with `0x80098036`; a replug starts uncached.
- The interrupt worker is separate from the capture thread. Cleanup `0xfb990` wakes it and waits 2500 ms but ignores the result, so a late callback can touch freed memory. On this reader each read blocks without a timeout for 7 bytes and is ended by data or `AbortPipe`; the 30 ms self-cancel (`f8a70`, `CancelIo`) belongs to the HID path, which this reader does not take. **Linux** keeps its stricter rule: drain every transfer before freeing.

#### Alternate transport backend

The alternate branch uses a caller-supplied COM object whose methods mirror the WinUSB calls with identical pipe policies. It is selected only when the device name contains a fixed interface GUID followed by a pointer, and the hook that would append that pointer (`0x18b1c`) is a bare `ret`, so the shipped driver always uses WinUSB.

#### Calibration cache protection

The cache is user-scope DPAPI (flags 0, NULL entropy) sealed by `WUDFHost` running as LocalService, the UMDF 1.11 default; the INF grants LocalService full access to the Validity registry hive. A NULL-password LocalService `LogonUserW` failing with error 5 from an administrator reflects Windows' privilege model, not driver code.

#### Resource derivation

The extractor resources are fully generated. Of the capture resources, the 1688-byte template is three concatenated fragments edited only by `898c0` and `8fb90`; tag33 #2 is derivable (register 0x80002064 × 144, value `((3072+col[i])<<16)|((i%16)<<12)`). About 565 literal bytes remain: 45 register writes, the 288-byte column table, about 77 bytes of timeslot records and two scalars. The three capsules (17,276 bytes) and six scalars stay opaque.

### Offline replay answers

Saved captures only, through disposable copies of the maintained code; scalar outputs.

- **Windows' initial-fit tolerance.** Changing the native inlier constant from 4 to 8 (the analogue of Windows' dx² + dy² ≤ 8) on 1,234 labelled corpus pairs and every gallery policy changed no decision: four-view galleries still score 12/12 genuine and 0/10 wrong-finger. Genuine pairs with L ≥ 6 rose only from 412 to 414 of 650, while wrong-finger pairs at L ≥ 4 rose from 40 to 194 of 584 (maximum 4 → 5). The wider tolerance spends margin for no gain; the native constant stays.
- **Verification floor.** All 40 corpus captures, including the 22 queries, retain 238–250 records, so a 25-record verification floor rejects none. Adopted as partial-contact hardening.
- **Extractor domain.** 4,000 synthetic 144×56 images (white and binary noise, flat, checkerboard, stripes, sinusoidal ridges, low-contrast noise, products) all extracted, 0–250 records, with no `DOMAIN_UNSUPPORTED` and a clean UBSan run. The refusal paths guard resources and internal arithmetic, not any input this reader can produce; wider image sizes have no consumer.
- **Detector suppression.** Equivalent to the source model on every input by construction: peaks must be strict maxima over 8 neighbours, so two peaks are at least 4 apart squared and the squared-distance-1 suppression never runs.
- **ORB.** Using the native matcher's rigid alignment of 58 genuine L ≥ 6 pairs as truth (median worst residual 1.6 px), ORB's 236 keypoints per image give a median 33.5 aligned pairs within 3 px against 25.5 for a deliberately misaligned control. Only 2.8% of aligned pairs are mutual nearest neighbours, and their median Hamming distance is 126 of 256, at chance. The descriptor and detector, not the transform model or parameters, cause the loss.
- **Identify across fingers.** These runs use the in-tree check from commit 482919e on development scans only. The gallery is [right middle, right ring, right index], with wrong-finger prints first so that first-match-wins exposes false support. All 12 right-index queries identify right index and none identifies a wrong print. Both left-index touches and all 8 right-middle/ring queries identify nothing. The highest cross-finger L is 4, and the lowest genuine best L is 7, one above the threshold of 6.
- **Enrollment retry.** Normal, repositioned and held-contact sequences complete with no refusals. The check cannot tell held contact from a new placement, so operator reposition cues stay necessary. A right-middle, right-ring or left-index touch mixed into a right-index enrollment is refused as inconsistent, and the resulting print still matches 12/12. A byte-identical repeat is refused as a duplicate.
- **Wrong first touch, fixed.** In the first version a wrong first touch became the fixed anchor, so every later genuine touch was refused and the enrollment could not complete. The anchor now needs a corroborating touch, with uncorroborated candidates held in the view slots. On the same scans, a wrong first touch costs one extra touch, three wrong touches before any genuine one also complete, and a wrong second touch costs nothing extra. Each resulting print matches 12/12.

## Linux Implementation Boundary

At the recorded checkpoint, ordinary plaintext initialization used the signed-driver order, with the disproven 5796-byte payload removed.

- Fresh pairing accepts a capsule only through `VALIDITY0088_CLEAN_CAPSULE_FILE`. It requires `VALIDITY0088_ALLOW_CLASS4_PAIRING=1` and checks the 6116-byte length and SHA-256 before any fresh-pair device write.
- The image-layout false-accept defect invalidated the earlier NBIS enrollment and `verify-match` results. The replacement correlation prototype failed live wrong-finger testing and was retired.
- At that checkpoint, registered biometric operations refused requests. A different matcher must pass new live positive and negative trials before system authentication is restored.
- Resetting the USB device on every open stops a prior encrypted session from making the next plaintext initialization fail with status `0x0315`.
- Current OPEN behavior is owned by [Native Cached Session Admission](architecture.md#native-cached-session-admission).

### Isolated registered beta hardware smoke

The isolated libfprint build enrolled a two-view right-index print. One fresh session reloaded it and matched right index, and another reloaded it and rejected right middle. Every public action closed cleanly, inputs were preserved and baseline reader access was restored. The operator said the reader light did not come on for the second enrollment placement. The software shows a successful second stage but does not record LED state.

### fprintd claim lifecycle and indicator check

The installed fprintd 1.94.5-4 resolves all relocations against the isolated libfprint beta. The Ubuntu and Debian sources agree.

- Claim opens the device, Release closes it, and VerifyStop ends the action without closing the claim. The daemon can resubmit a retryable verification within one claim. After a genuine mismatch, the packaged PAM client loops VerifyStop → VerifyStart.
- The original beta returned BUSY after a clean NO_MATCH. The [current beta](architecture.md#isolated-registered-beta) admits another verification after a clean, drained result. Generated tests cover a wrong-then-right sequence within one OPEN and cancellation in the final finger-status callback. A refused action submits zero USB transfers.
- A virtual bus test confirmed the daemon's no-match restart sequence. The [physical diagnostic](#private-fprintd-pilot-timeout) recorded NO_MATCH then MATCH under one claim. The [daemon-restart miss](#post-restart-verification-miss-and-saved-print-coverage) is a separate qualification issue.
- Both enrollment acquisitions send the blue-ready scan setup before the public finger-needed report.
- Once the driver supports identify, fprintd 1.94.5 reports `num-enroll-stages` as the driver's count plus one and identifies across all stored prints before every enrollment, within the same claim (`device.c` `on_nr_enroll_stages_changed`, `enroll_identify_cb`). A first enrollment passes an empty gallery. It also maps a cancelled verification to `verify-no-match`. The 2026-12-15 session harness stopped on the 5-stage count before any touch; that exposed that the beta refused an empty identify and admitted no enrollment after an identify. Both are fixed by state-based admission.

### Private fprintd pilot timeout

A physical pilot enrolled a print, then timed out waiting for a Verify event. It ended INCOMPLETE, with inputs preserved and access restored.

- Pitfall: the runner set its aggregate result only after all actions finished, so the receipt could not show which verification stalled.
- The kernel journal showed the enrollment OPEN reset, the print write and the verification claim reset, with no third reset before cleanup. Native OPEN resets on every fresh claim, so the stall was in the first daemon and the post-restart verification was never reached.
- Indicator symptom: the light came on for the first placement, blinked during the lift cue and stayed off for the second placement. The same happened in the direct libfprint run, which still completed. The driver starts its 2-second rearm timer when it reports stage-one progress, and both clients answer that progress with a 2.960-second lift clip. So the second scan-setup command comes before the second finger-needed signal and can overlap the end of the lift cue.
- A private observer records monotonic timestamps for cue playback, finger status, acquisition states, scan-setup command and response, and per-action results. It survives a daemon restart.
- Pitfall: the observer filtered on `libfprint-ssm`, but libfprint emits `libfprint-SSM`, so it saw no acquisition-state events. With the case fixed, it accepted 296 events across all six states.
- A later two-touch verification gave NO_MATCH then MATCH under one claim, with a response to every scan-setup. The timeout did not recur.
- A later enrollment-only trace saw the second scan-setup at 15.793 s. That falls between the lift cue's start (13.785 s) and finish (16.856 s), 3.066 s before the second placement cue. The wait state began at 15.951 s, and the image read came after placement. The operator corrected the report to "light worked as expected." The same overlap happened with normal indication, so the overlap alone does not explain the earlier symptom.

### Hardware session 2026-12-15

This was an attended run of the isolated build through a private fprintd
1.94.5, with a daemon restart between enrollment and verification.

- **Verification:** 6/6 right-index touches matched and 0/6 wrong-finger
  touches were accepted (3 right middle, 3 right ring). Each action took
  exactly one capture, 2.3–4.5 s after its cue.
- **Cancellation:** a verification cancelled before any touch stopped in 2 ms
  and reported `verify-no-match`, fprintd's mapping for a cancel. Release and
  claim then opened cleanly.
- **Enrollment completed from 3 placements.** fprintd's duplicate-check
  identify ended at 9.64 s, and fprintd started enrolling at once. Its first
  acquisition captured the still-resting finger 0.34 s later. After the next
  touch, the 2-second rearm captured the resting finger again. The print holds
  touch 1 held, touch 2, touch 2 held and touch 3; admission accepted the held
  views, as the coverage screen predicted for held contact.
- **Indicator:** the operator saw no light for the last two cued placements.
  No acquisition was running: the harness had fallen behind and cued from
  stale events. Every real acquisition sent its scan setup.
- **Attempt 1** stopped before any touch at the harness stage-count check:
  with identify supported, fprintd reports the driver's 4 stages plus 1. That
  exposed the admission defect fixed by state-based admission.
- **Pitfall:** a harness that plays cues synchronously must still drain daemon
  events and cue only for a live acquisition.

### Post-restart verification miss and saved-print coverage

A new private daemon loaded the saved two-view enrollment, completed acquisition and reported NO_MATCH for a confirmed right index. The live query was not kept.

- Offline, against eight confirmed right-index development queries, this print matched 3/8 and the earlier private-daemon print matched 6/8. Both had 250 records per view, with consistency scores of 36 and 61.
- In the six-view development gallery, 8 of 15 enrollment-ordered pairs cleared the consistency threshold. Those pairs matched 5–8 of the 8 genuine queries and rejected all six wrong-finger attempts. The pair with the strongest consistency matched 7/8. Consistency does not guarantee coverage.

### Four-view coverage screen

This fixed development screen compared 22 queries with 18 saved views, including both real private-daemon enrollments. The rule was unchanged: one-support L≥6.

- The earlier and reload two-view prints matched 9/12 and 3/12 genuine queries.
- The first two and first three chronological views each matched 11/12, and the first four matched 12/12.
- All 15 four-view subsets matched 11–12/12, against 6–12/12 across the two-view subsets. Four repositioned views matched 12/12, and four held-contact views matched 9/12.
- Every one-support policy rejected all ten wrong-finger probes.

The private four-view candidate keeps the threshold and requires four instructed placements. Each later view must pass consistency against the first view and must differ from every retained view. Counterfactual admission passed the first-four chronological and four-repositioned examples, but it also accepted held samples, so operator reposition cues remain necessary. The candidate has its own print format, and refusal of the old format is tested.

### Four-view pilot cue ordering

In the first run, the fourth image read came at 32.277 s. That was during the lift instruction (31.479–34.536 s) and before the fourth placement announcement (36.538 s). The 2-second driver rearm timer ran independently of the blocking audio and the post-lift pause. That print was excluded from validation.

- Fix: a private acknowledgment channel delays rearm until lift playback and its pause finish. The driver requires the expected stage ordinal and stops on cancellation, timeout or invalid input. The runner requires an image-read transition after each placement announcement.
- On hardware, all three rearms followed lift playback and pause, and all four reads followed their announcements (fourth read at 39.178 s, announcement at 37.159 s). The restarted daemon loaded the print, then rejected right middle and matched right index on the same claim.
- Pitfall: the runner stopped because its input map lacked right-ring and left-index audio. It now checks every required audio entry before authentication.
- Pitfall: the access launcher treated only `STARTING` as pending, but the helper journals `GRANTING` before it grants access. The launcher now waits up to 10 s through `STARTING`, `GRANTING` and `WAITING`, and still rejects terminal states.
- A continuation on a new claim with the same saved print rejected right ring and left index and matched all three right-index attempts. Every read followed its cue.

Combined result: four first-attempt genuine matches and three wrong-finger rejections across two claims. The saved print was unchanged and no images were kept. This qualifies the private pilot for this user and reader. Standard enrollment needs a demonstrated lift or empty-at-arm boundary that works without the pilot cue channel. The native interrupt classifier reports contact and capture completion but has no release outcome, and the earlier continuous-hold control produced a second frame. See [Windows interrupt polling](#windows-interrupt-polling-between-captures).

### Offline replay of the saved four-view print

The exact pilot print decoder and decision function replayed 22 captures.

- At the existing threshold, the four-view print matched 10/12 genuine queries and rejected all 10 wrong-finger queries.
- Its first two views alone matched 7/12. Dropping the fourth view gave 8/12, and dropping any other single view kept 10/12.
- The older two-view prints matched 9/12 and 3/12. The weaker one recognized one of the four-view print's two misses, and the stronger one recognized neither.

The extra views added recognition, and coverage varied by enrollment. The reserved block was not used.

### Offline checks of the four-view beta

Three checks ran on the same saved corpus of 22 probes (12 genuine right-index, 10 wrong-finger). They used the coverage screen's frozen loader and pins, printed scalars only and left the originals untouched.

- **Registered code path.** A harness built a four-view print from the real `D-first4` views with the registered encoder, reloaded it through the registered decoder and scored it with the registered verify decision. The round-trip was byte-identical, every per-view L equalled the frozen pair table, and the result equalled the coverage screen: 12/12 genuine, 0/10 wrong-finger. The registered decoder refuses the earlier private four-view pilot print, as its policy version intends.
- **Quality floors.** Windows scores a sample as the points with diagnostic byte above 15, ×100 ÷ 250, and requires 30 to enroll and 10 to verify: 75 and 25 retained records on the shared 250-record scale. Every corpus capture keeps 238–250 records, so neither floor fires or changes recognition. The native extractor has no per-point diagnostic byte.
- **Relationship graph.** One rule accepts a touch when two views linked by L≥6 both partly match it, their alignments agree within 2–4 px RMS, and together they give six distinct spread points. It recovered 2 of the 17 one-support misses across nine galleries (one on each of the two-view live prints), with no wrong-finger accept at any tolerance. Held-four, with all six view pairs linked, recovered none. The remaining misses are regions that no enrolled view covers. The one-support baseline recomputed from the same pair runs reproduced the frozen coverage screen for every gallery.

### Offline benchmark and Windows scoring signals

Offline, no reader or vendor binary (`.work/matcher-benchmark-20261216/`). 84
labelled images (62 right index, 22 other fingers; the 1115b left-index rows
whose labels are UNKNOWN excluded) were re-extracted with the repo extractor and
all 6,972 ordered pairs scored with the repo matcher plus alignment statistics
computed independently. Wrong fingers reach at most L 5. Twelve-view Linux
prints accept 99.95% of genuine probes (genuine 5th percentile L 14).

A sensitivity probe of the parity-verified reference of Windows' core score,
run on synthetic inputs, ranks what Windows weighs. The largest effects are
overlap coverage, the initial fit, and projections landing on empty sensor area
(more lowers the score). Descriptor distance under the alignment and
correspondence count follow; orientation statistics matter least. Windows thus
judges agreement across the whole aligned overlap, not only the fit's support.
No weights or normalization values are recorded here.

On our data the strongest added signal is the descriptor distance median under
the alignment. Impostor pairs at L 4–5 have a median of at least 52 (random
descriptors sit near 64), while genuine L-5 pairs have a median of 39. A trained
logistic scorer and the simple rule "L ≥ 6, or L ≥ 4 with median ≤ 44" both raise
zero-impostor genuine pair acceptance from 44% to about 52–54%. Per print, the
gain is 97.5→98.7% at 4 views, 99.45→99.76% at 7 and 99.95→100% at 12. The
matcher is unchanged so far; see the judge below.

**Windows judge.** The verified arithmetic references (projection, fit,
statistics, refinement, score) were re-composed on our extractor's records as a
private research judge; no vendor binary runs. It reproduces Windows' recorded
standalone result: the right-index held-out scores 1602 (Windows 1735), and
both right-ring held-outs score 0 (Windows 0). On Linux 12-view prints it
accepts 99.74% of genuine probes, against our 99.95%, and no wrong finger.
Windows never accepts a probe we reject. Margin is the difference: Windows'
highest wrong-finger score is 273 against its pass mark of 1100, while 6.3% of
our wrong-finger probes reach L 5 against our pass mark of 6. The L ≥ 6 decision rested on a single count with no headroom (about 1 in 600
wrong-finger attempts by tail extrapolation).

**Aligned-median decision (adopted).** Among Windows-style statistics,
cross-validated with each wrong finger held out of fitting, only the descriptor
median across the aligned overlap generalised. Agreement counts and overlap
terms overfit finger-specific detail and widened the wrong-finger tail. The
fixed rule is: a view supports when L ≥ 4 and the median is at most 4L + 12,
that is L + (52 − median)/4 ≥ 10. The lowest line keeping genuine acceptance
is 9; the extra point is margin. Linux genuine acceptance against the L ≥ 6
rule: twelve views 99.95% (99.97), seven 99.13% (99.17), four 96.91% (97.27);
Windows' judge on comparable random prints accepts 99.74, 98.69 and 95.28%.
Wrong fingers peak at 4.8 against the line at 10, where L alone left them one
point short. At seven and twelve views this beats the judge on both genuine
acceptance and margin; Windows' wider margin comes mostly from its stricter
line. A Windows-style credit for the second-best view, weighted by
leave-one-finger-out fitting, came out at zero and is not used. Our
extractor already reproduces Windows' features, and Windows-style admission
(no connectivity check) admitted a spliced wrong finger in all 400 simulated
enrollments, against none for ours. Wrong-finger descriptor agreement is far above chance (about
1 in 110 at Hamming ≤ 32), so no first-principles tail exists; the margin
claim is empirical. The driver's matcher reproduces the benchmark's support,
median and pair count on all 6,972 pairs. Earlier
synthetic "inverted" scores (identity 0) were outside the scorer's trained
domain, not a defect. Data: one person, four fingers; 3,034 impostor pairs
bound FAR only to about 1 in 1,000. The relationship graph is assumed; ASP is
not modeled.

<a id="windows-image-quality-refusal"></a>**Windows image-quality refusal (ported 2026-12-16).** Windows' only live capture-quality test on this reader (study L6 §2.5 f, `d0e40`) measures ridge activity on the 28 even rows, in wire order: v = Σ_{i=3}^{135} |(p[4+i] >> 2) − (p[4+i−3] >> 2)|. It refuses the capture (reject reason 7) when fewer than 14 rows have v > 304. The image never reaches the engine and nothing more is sent to the reader. Offline, none of the 84 labelled images or of the real saved frames would be refused; only synthetic fixtures and constant placeholder files are. The refusal has not yet been seen live (`.work/image-quality-20261216/results.md`); seven live touches, deliberate edge touches included, all had 28 of 28 rows active (`.work/image-quality-edge-20261216/`). Windows also merges the firmware's header flags (record offset 14, LE32; L6 §2.7): bit 1 is reason 5 (too fast), and 0x200000 with 0x80000000 is a bad image. Windows captures that again with no stop, lowering P by 10, or below 10 it waits 1 s and resets P to 100 (L2 §4.2). Live, every header word was 0, normal touches and quick taps alike (`.work/image-header-20261216/results.md`).

### Verification margin and view count

Live four-view verification (2026-12-16, ten right-index touches through a private fprintd, each touch's records saved locally and replayed offline with the driver's matcher) matched 10/10, but best-of-four L was 6, at the threshold, on two touches (others 11–19). The print held only three distinct views: two scored L 92 against each other (one resting touch captured twice, enrolled before the resting refusal existed). Touches that drifted into an area one view covers scored L 3–5 on the other views.

On the coverage screen's pair matrix (8 genuine right-index queries, 6 wrong-finger queries, 18 right-index views, 400 random galleries per size):

| Views | genuine L ≥ 6 | genuine best-L p10 / median | wrong-finger best-L max |
| --- | --- | --- | --- |
| 3 | 92.9% | 6 / 13 | 4 |
| 4 | 96.5% | 8 / 16 | 4 |
| 8 | 100% | 9 / 24 | 4 |
| 12 | 100% | 10 / 26 | 4 |

The views span several sessions, more varied than one enrollment, so the rates are optimistic. Six wrong-finger queries from one user bound nothing about false accepts in general. One comparison costs about 14 ms. Windows 10/11 enrolls a target of 12 samples, capacity 18, attempt bound 18 (study L7 §3.3). Evidence: `.work/margin-replay-20261216/`, `.work/post-stop-diagnosis-20261216/`.

After the change to twelve views, a live enrollment ended by the 18-attempt bound with nine distinct views (pairwise L 3–35). Replayed against it, the same ten touches score best L 14–34 (were 6–19), the eight corpus genuine touches from a month earlier 10–49 (were 5–30, one miss), and the six wrong-finger touches stay at ≤ 4 (`.work/twelve-view-enroll-20261216/`).

### Held enrollment touches

A live enrollment under the aligned-median rule (2026-12-16) ended at the 18-attempt bound with nine views: six touches were refused as overlap (the Windows valve) and three as unsupported, at L 3–4 against every view (far placements of the right finger). Windows admits without any consistency check. Offline, Windows-style admission took a spliced wrong-finger touch into the print in 400 of 400 simulated enrollments, and the print then accepted that finger on 815 of 4,400 touches; ours took in none. So the driver keeps the support test, and instead of spending an unsupported touch, holds it until a later accepted touch supports it (`.work/aligned-rule-live-20261216/`, `windows-judge/admission.py`).

The simulation replayed the benchmark's 62 right-index images in 600 random orders through a model of the admission rule (`.work/pending-views-sim-20261216/`):

| Held touches | views at the end | twelve views reached | attempts | held-out genuine accept |
| --- | --- | --- | --- | --- |
| 0 | 11.48 | 80.0% | 15.8 | 93.58% |
| 1 | 11.71 | 88.5% | 15.1 | 94.99% |
| 2 | 11.82 | 92.2% | 14.7 | 95.95% |
| 3 | 11.89 | 94.7% | 14.5 | 96.18% |
| 18 | 11.96 | 97.0% | 14.3 | 96.32% |

Three held touches capture most of the gain. With one wrong touch, or two touches of one wrong finger, spliced into each order, no wrong touch was admitted in 600 enrollments, with or without held touches. The final prints accepted none of 3,928 and 3,810 wrong-finger probes. Against the Windows judge on 100 orders, held-out genuine acceptance rose from 91.08% to 93.81%, and no wrong-finger probe of 2,200 was accepted. Linking in either comparison direction gave the same numbers as the touch-to-held direction the driver uses. Letting a held touch link through a view that was itself held (a cascade) added 0.12 points and is not used.

The benchmark images are independent captures, so far placements are more common than when a user moves a little between touches, and the live gain will be smaller: live, 3 of 18 attempts were unsupported. Low-quality refusals and resting re-captures are not modelled. Live (2026-12-16, two enrollments, `.work/restart-live-20261216/`): in one, four touches were held and a later accepted touch linked two of them (six views to nine), reaching twelve views at attempt 15; the other ended at the 18-attempt bound with ten views after six overlap refusals. The prints matched 16 of 16 right-index touches and rejected all four right-middle touches.

### Provisional print restart

Two touches of one wrong finger right after the first touch used to lock enrollment. While one view is held, both wrong touches become candidate first views, one corroborates the other, and the print anchors on the wrong finger, so no genuine touch connects after that. With the two wrong touches back to back, 284 of 600 simulated enrollments never completed; with three, 536 of 600 (15 of 600 when the second wrong touch came up to four touches later). No false accept results, since such a print never reaches four views, but the user must cancel.

A print with fewer than four views is therefore provisional. An unsupported touch that supports two held touches (L ≥ 6 to each) restarts the print from those three, and the old views are discarded. This is the only place held touches count together. The same model as above, three held touches, 600 orders per row (`.work/pending-views-sim-20261216/restart.py`):

| Wrong touches | never completed, before → after | twelve views reached, before → after |
| --- | --- | --- |
| none | 0 → 0 | 94.7% → 95.0% |
| two, after the first touch | 284 → 0 | 45.2% → 73.3% |
| two, at the start | 284 → 0 | 45.2% → 79.5% |
| three, after the first touch | 536 → 0 | 7.8% → 52.2% |

With no wrong touch, the restart fires in 66 of 600 enrollments and replaces a two- or three-view genuine print with another genuine cluster. No wrong finger stayed in a finished print, and the finished prints accepted none of 3,928 wrong-finger probes. Genuine acceptance stays at 93.6–96.2%. Trade-off: three wrong touches while the print has fewer than four views restart it onto the wrong finger, and three more genuine touches restart it back. A print never completes below four views, so the finger placed most wins. Not yet seen live: in the live check, the two right-middle touches that were both candidate first views scored L 3 against each other and never anchored the print (`.work/restart-live-20261216/`).

### Resting contact at arm

The time from the start of the interrupt wait to finger detection separates a
finger already on the sensor from a new placement. Every wait still begins
with a WAIT status, so the first status alone does not.

| Case | Wait start to detection (or image) |
| --- | --- |
| Held control (2026-11-15) | 108 ms to detection |
| Two held captures in the 2026-12-15 session | 161 and 164 ms to image-ready |
| Every fresh placement observed (lift-and-replace control, 15 placements on 2026-12-15) | 2.3 s or more |

Superseded: a 500 ms rule built on this blinked the light and failed during
lifts, and Windows' held captures arrive 0.23–0.40 s after arming
([Windows re-arm](#windows-re-arm-and-held-contact)). The driver now refuses
held contact by similarity ([decision](architecture.md#held-contact-control)).

### Reader resets after no-image

Three of six attended enrollment repeats (2026-12-15) ended with the reader
dropping off USB and re-enumerating (kernel `USB disconnect`). In all three the
reader first ended a capture without an image (`03 xx 07`, about 360 ms after
the wait began: contact `02 00 40` at +110 ms, then no scan progress while the
finger lifted), and the driver then sent the next capture program, 2 ms later
(scan setup alone, run 6) or about 115 ms later (full preparation including two
`0x1a` cancels, runs 3 and 4). Every reset came about 49 ms into that capture
command, whatever the gap since the `07`; the eleven other commands sent after a
`07` were answered normally. Run 1, which sent nothing after its `07`, did not
reset. So the trigger is a capture program sent shortly after a no-image
ending. It recovered for the next run each time.

Time alone does not finish the capture: a 2 s silent wait after the `07` was
followed by the same reset ~49 ms into the next capture program
(`.work/no-image-settle-20261215/`). Windows never sends a capture program over
an image-less capture. It sends a zero-length `51 00 00 00 00` and acts on the
status: 0 or 7 → read `51 00 20 00 00`; 1, 2 or 6 → repeat for up to 2 s, then
`04`, `52`; 4 → `04`, `52`; anything else → reboot `05 02 00` (Windows driver
study, RECONCILED §2.7). The acquisition now does the same, except that it
always ends with `04`, `52` and fails the action on an unknown status. The test
reader model (`tests/validity-test-reader.h`) reproduces the reset against the
old settle window and shows this sequence leaves the reader on the bus whatever
the zero-length reply is. Live on the Phase 1 driver (2026-12-15, 25
identifications, three `03 20 07 00 00` endings): the zero-length `51`
answered 7, the read returned status 0 with a full 8082-byte record (not
opened), `04` answered `0412` and `52` answered 0; no reset, and every next
capture went normally (`.work/tap-phase1-20261215/`). Replies other than 7 have
not occurred. Bytes 3–4 of the `07` were 0.

Enrollment no longer meets a `07` at all: with Windows' enrollment control
(0x23, [control bits](#capture-control-bits)) the reader holds `03 41 03` until the
finger leaves and reports `03 43 04 00 41`: contact to image followed the
operator's lift, 0.6–4.9 s when cued to lift at the image and 403–564 ms when
cued at contact (`.work/overlap-valve-recheck-20261216/`). In 15 live enrollment captures there was
no image-less ending and no reset (`.work/noimage-probe-20261215/`,
`.work/noimage-verify-probe-20261215/`). Verification and identification
(control 0x02) can still end in a `07`.

### Delayed replacement after rearm

This run used the same two-acquisition caller as the continuous-hold control. The operator confirmed a full lift, an empty interval and replacement of the same right index on the second cue.

- Held control: contact was detected 111 ms after the second interrupt wait began.
- Delayed replacement: the first WAIT arrived after 0.9 ms, and the second placement cue started 1.003 s later. Contact came 2.014 s after the cue, and the second frame about 75 ms after contact.

Polling began after the lift. The run was marked INCOMPLETE because of a 148-byte stderr diagnostic, which was discarded.

### Windows interrupt polling between captures

The saved Windows host trace (`verimark-windows-live-all.pcapng`) has 79 paired submissions and five-byte completions on interrupt endpoint `0x83`, ending in 16 image-ready events.

- Each cycle is a zero status before contact, then one or two progress statuses, then image-ready.
- In all 15 visible transitions to the next cycle, the image read and the next bulk capture setup came before the next interrupt submission, with no polling in that gap.
- Linux also starts polling after capture setup and stops when image-ready moves acquisition to the image read. The software finger-status reset that follows is an action transition.

### Windows re-arm and held contact

The saved Windows host trace and the plaintext command capture, read for
timing, lengths and status words only (`.work/windows-lift-study-20261215/`):

- **Re-arm.** Windows runs the full preparation once per action. Every later capture is re-armed 10–80 ms after the image read with one `0x39` scan setup (13 of 13 byte-identical) and the capture program. Linux now does the same after the first capture of an OPEN (2026-12-15).
- **Finger-up wait, live (2026-12-15).** The control-0x13 program is accepted. `0x17` replies are 7 bytes (status 0, state in byte 2): 01 then 02 with a finger resting, 01 after a lift. With the finger resting, the program reports `03 50 05 00 00`, then `03 58 06 00 50` within 0.1–0.2 s; Windows' loop then stops and captures, so the resting finger is re-captured about every second instead of every 0.37 s (`.work/tap-phase1-full-20261215/`). A second pass right after does not see the resting finger: its four `0x17` polls read 01, then the ordinary capture reports contact 274–494 ms after arming, in steps of about 56 ms (19 of 19, `.work/tap-fingerup-loop-20261215/`).
- **Statuses.** Five-byte statuses are `00` idle, `02 00 40 10 00` contact, `03 40 01` and `03 41 03` progress, `03 42 04` / `03 43 04` image ready. Nothing in an ordinary capture marks release.
- **Finger-up wait, outside enrollment.** The UMDF (`CaptureImage`, RVA `0x12630`) calls `CCaptureImage::forceFingerUp` (`0x15e2c`) before a verify or identify capture that starts within 350 ms of the previous capture: it starts a separate SDK capture (mode 8) and polls its finger state every 50 ms until the finger is up. The SDK carries a configurable finger-up detection table (poll time, debounce). Enrollment purposes skip it, which matches this enrollment trace having no such command. On the wire it is the ordinary capture program with control byte `0x13`, then polls of one-byte opcode `0x17` every 50 ms (5-byte reply, byte 0 the finger state; 2 or 3 means still present), then the stop sequence: opcode `0x04` and, on family 6 revision ≥ 0x14 (this reader), `0x52`. None of `0x17`, `0x04` or `0x52` has been sent by this driver; `0x04` is the SDK's general stop: every decoded path that ends a capture before a normal image (finger-up done, wait abort, image retry 0x75, client done) sends it before the next capture program, while this driver sends a new capture program straight after a `07`. Windows' handling of state 7 itself was not located (`.work/windows-lift-study-20261215/results.md`).
- **Held contact is captured.** The trace ends with 11 captures 0.50–0.98 s apart, contact 0.23–0.40 s after each arm. A detection-time window does not separate held from fresh contact reliably.
- **Session and light.** The trace was most likely an enrollment: a screenshot six minutes later shows Settings › Sign-in options open, and its 16 captures exceed the lock-screen retry limit. Opcode `0x39` is the blue light command (`glow_start_scan`), the only light command in the preparation; Windows sends it before every capture, held repeats included, so a resting finger relights the Windows LED at each re-capture as well.
- **Light programs** (Windows driver study, GAPS-CLOSED G14; rebuilt from the frame builder `0x88df0`). Opcode `0x39` is one 125-byte frame: a duration DWORD, then six 20-byte steps, of which only the first carries channel bytes. Windows has five in use: scan (180000 ms, steady, channel 2), enrollment success and match (500 ms, steady, channel 2), failure and no match (750 ms, 75 ms on and 75 ms off, channel 0), and off (duration 1, all else zero). It sends off after a cancel or abort. The driver sends the same bytes. That channel 2 is blue is seen; that channel 0 is red is inferred, and only the scan program has been seen on the reader.
- **Filtering is by similarity.** Enrollment rejection 68 refuses a sample with more than 150 correspondences to the enrollment so far, while the sample counter is below 6 ([rejection codes](#enrollment-rejection-codes)); the sensor is then re-armed.

### Held-contact similarity screen

40 saved feature frames (development block D, the R35/R39 lanes and the four
views of the 2026-12-15 print), 1560 ordered pairs, native matcher
(`.work/held-similarity-screen-20261215/`):

| Pair class | Pairs | L | U |
| --- | --- | --- | --- |
| Same contact (finger held) | 6 (3 holds) | 44, 45, 92 | 75, 81, 179 |
| Same finger, new touch | 890 | ≤ 59 (90% ≤ 25) | ≤ 118 |
| Different finger | 664 | ≤ 4 | ≤ 4 |

New touches refused at L≥30/36/40/44: 5.6/2.7/2.0/1.1%. U separates no
better. The driver uses L≥36. Residual: three holds, one user, one reader.

### Audio-paced thirty-gallery pilot

This earlier private pilot used its own thirty-view print and its own caller, which applied a process-local acquisition override. It is independent of the interrupt inventory. It ran 30 enrollment touches and 15 verification touches. Fresh verifier processes loaded the saved `FpPrint` and completed all 450 pair comparisons. All five right-index probes matched, and all ten negatives returned NO_MATCH with no inconclusive results. One slot scheduled as right ring may have been right middle; neither finger is enrolled. All 45 sessions closed and every process was reaped. It predates the [registered beta](architecture.md#isolated-registered-beta).
