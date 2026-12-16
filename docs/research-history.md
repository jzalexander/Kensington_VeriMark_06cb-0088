# Research decisions

Decisions from earlier research that a future change could otherwise repeat:
what was decided, what it rules out and what would reopen it. Observations live
in [protocol findings](protocol-findings.md#question-and-candidate-index), open
work in the [plan](implementation-plan.md), current behavior in
[architecture](architecture.md). Nothing here authorizes running anything.

## Matchers tried and rejected

The driver uses the native 128-bit pair matcher with one support at L ≥ 6
([isolated beta](architecture.md#isolated-registered-beta)).

- **NBIS/Bozorth3:** an image-layout error allowed false accepts. Its results,
  including the September lock-screen unlock, are invalid.
- **Correlation matcher:** accepted a wrong finger in two of five live trials;
  retired.
- **ORB and SIGFM:** did not justify adoption on this corpus, including after the
  corrected gallery-coordinate ordering.

Reopen only with a measured failure of the native matcher on fresh data.

## Enrollment view count

Two views under-covered later placements (two-view prints matched 9/12 and 3/12
offline; four views 10–12/12), so the registered beta enrolls four. The decision,
alternatives and reopen condition are in
[architecture](architecture.md#native-driver-integration-direction).

<a id="r34-2"></a><a id="r32-1"></a>

## Held contact is not a new placement

A second acquisition in one session can return a frame from contact that was
never lifted. A WAIT observed before later contact gave no release time, because
polling began after lift. Cues, delays, duplicate refusal and extra frames do not
demonstrate lift, and neither OS's traces carry a release indicator
([delayed replacement](protocol-findings.md#delayed-replacement-after-rearm),
[interrupt inventory](protocol-findings.md#windows-interrupt-polling-between-captures)).
Session reuse and fresh placement therefore need separate qualification.
Reopen with an observed release or empty-at-arm signal.

<a id="thirty-gallery-pilot"></a><a id="r30-2"></a><a id="p3-t2ef"></a><a id="p3-t2bg"></a>

## Thirty-gallery pilot and fixture

A private audio-paced pilot with its own print and caller matched five genuine
probes and rejected ten negatives, with uncertain negative-finger assignments
([result](protocol-findings.md#audio-paced-thirty-gallery-pilot)). An earlier
pilot was acquisition-incomplete and unscored. Thirty ordered samples with a
two-support rule is a regression fixture, not an enrollment policy. Neither
pilot qualifies the registered policy.

## Matching work limits

The scalar timing comparison reached its fixed CPU stop before completing, so
it gives no basis to relax the matcher's work limits or change matching policy.
Reopen with a completed timing comparison.

<a id="r33-2"></a>

## Explicit capture template

Registered calibrated OPEN/CLOSE was qualified with an explicit local capture
template and an empty reader, with access restored; it performed no biometric
action ([conditional capture command](protocol-findings.md#conditional-ordinary-capture-command),
[saved calibration candidate](protocol-findings.md#saved-windows-calibration-candidate)).

<a id="from-saved-comparisons-to-maintained-acquisition"></a><a id="p3-t2fc"></a>

## Maintained acquisition

Saved-command comparisons, the fresh calibration producer and endpoint geometry
corrections led to strict preparation in the maintained acquisition owner. One
attended maintained-driver capture and extraction then completed with a clean
close and restored access
([calibration producer](protocol-findings.md#fresh-calibration-producer-boundary),
[capture record](protocol-findings.md#live-linux-pairing-and-capture-boundary)).
Offline coverage of a writer gives no evidence of device recovery, and
malformed-image diagnostics must keep biometric bytes out of logs.

## Private daemon reload

The original same-claim timeout is unexplained; a corrected diagnostic saw
NO_MATCH followed by MATCH. A later post-restart genuine miss cannot be
attributed, because its live query was not kept
([finding](protocol-findings.md#post-restart-verification-miss-and-saved-print-coverage)).
Reload qualification stays open; re-run it with a four-view print.

<a id="p3-re5-28-87"></a><a id="p3-re5-28-90"></a><a id="p3-re5-28-91"></a>
<a id="p3-re5-28-101"></a><a id="p3-re5-28-103"></a><a id="p3-re5-28-104"></a>

## Windows scoring parity

Component arithmetic, fitting, refinement and scoring matched Windows on fixed
inputs, and image-to-ASP output matched on twelve fixed synthetic images. A
144-pair screen found no combined accepting witness under its fixed policy.
Full first-pair and image-to-decision parity were not reached, and the campaign
is stopped ([plan](implementation-plan.md#windows-parity-reverse-engineering-campaign)).
Direct extractor output cannot stand in for the Windows wrapper's
representation in such comparisons
([Windows findings](protocol-findings.md#windows-enrollment-scoring-and-asp-structure)).

## Resource origins

Extractor and capture resources have different distribution implications
([extractor origins](protocol-findings.md#selected-extractor-resource-origins),
[capture origins](protocol-findings.md#selected-capture-resource-origins)).
Opaque learned vendor inputs stay reference-only unless a separate provenance
decision changes that.
