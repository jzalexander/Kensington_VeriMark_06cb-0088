# VeriMark Gen 1: proposed native libfprint support

Historical local discussion draft, not sent. The text below records research
status as of 2026-10-04; its proposed next experiment is no longer the current
work item. Use the [current plan](implementation-plan.md) and
[architecture](architecture.md) for current status and source selection.
This remains contribution preparation, not a submission-ready driver or an
upstream decision.

We are developing native support for the Kensington VeriMark Gen 1 USB reader
(`06cb:0088`). The goal is ordinary libfprint enrollment and verification on a
consumer USB reader, preserving Windows interoperability and avoiding a
proprietary matcher dependency. Protocol support remains device-specific;
support for this reader would not establish compatibility with other Synaptics
devices or revisions.

An isolated driver build and device initialization/capture have been exercised.
The principal algorithmic blocker is matching the small 144×56 grayscale images
at their observed 363 DPI. Our corrected saved positive image yields fewer
minutiae than Bozorth requires in the two tested NBIS configurations. A previous
correlation prototype also failed live wrong-finger testing. Neither is a usable
authentication path.

We evaluated the unchanged SIGFM implementation from
[libfprint MR !530](https://gitlab.freedesktop.org/libfprint/libfprint/-/merge_requests/530),
commit `bed05d2926c35f6d3c38fb59d8753b5480735b16`, with OpenCV 4.12.0.
Retrieved primary metadata lists the merge request as open; this does not
establish maintainer approval or inclusion in libfprint. The selected files have
LGPL-2.1-or-later headers. SIGFM provides a native SIFT-based extraction and
matching implementation that can be evaluated without completing a separate
reverse-engineered matcher.

The frozen offline experiment completed all 33 extractions and 90 comparisons
against an existing 30-image gallery and three held-out images: one genuine
and two impostor examples. The genuine probe's maximum score was 10 and both
impostor maxima were 0. All were rejected at the predeclared generic threshold
of 40, so this configuration failed its feasibility screen. The source and
threshold were not tuned after seeing results. The images remain private;
this small, previously used corpus cannot establish authentication accuracy.

The selected source's correspondence-set comparator also collapses distinct
points sharing the gallery-side integer y coordinate. A private one-operator
correction restores ordering by y then x, with synthetic proof that distinct
same-row points survive while identical gallery coordinates still collapse.
A separately frozen evaluation of that correction reproduced all 33 feature
metadata records and all 90 baseline scores exactly. It did not improve this
corpus result and has not been adopted in the driver. The correction could be
reviewed separately from device support using nonbiometric synthetic tests.

A subsequent scalar-only diagnostic reproduced every baseline score and
located the support loss. Twenty-five of 30 genuine-probe comparisons had fewer
than five unique candidate correspondences. After length filtering, no comparison
retained more than seven edges, whose theoretical maximum score is 21. Only one
comparison reached final angle scoring and returned 10. No nonfinite geometry
values were observed. Candidate correspondences are not independently labeled
true matches, so this identifies filter losses without establishing their cause.

We are stopping local SIGFM scorer patches and threshold tuning. The selected
next experiment is a source-implemented image-to-feature pipeline for the
observed one-level configuration, ending at 128 binary decisions before the
vendor's opaque projection. Original instructions and projection banks stay in
a separate private oracle. Other vendor-derived tables and constants remain
explicit research dependencies until independently derived and validated or
otherwise cleared for the intended distribution boundary.

This is a private extraction experiment, not an upstream-ready matcher. Its
finite composition contract passed independent static-readiness review. A
complete source extractor agrees with an independent mathematical reference on
273 synthetic inputs, including a targeted per-tile capacity fixture. Sanitizer
and sorting checks pass, and a 19-input original-code comparison packet has
passed readiness review. After correcting insertion/refinement calls in the
private harness, all 19 original-stage comparisons pass. Independent review
confirms 22,551 checkpoints, 916 points and all 117,248 preprojection decisions.
This is finite synthetic fidelity under declared host orchestration, not
biometric performance. The independently reviewed saved-scan screen now passes:
all 33 inputs pass admission and source/reference agreement, and all 90
comparisons complete. Eleven positive gallery files qualify, with strongest
positive support lower bound 14 versus maximum negative upper bound 5. This
justifies further research, not an authentication threshold or accuracy claim.
Further static tracing shows that Quantum retains separate scan templates and
pairwise geometric relationships rather than fusing their point arrays in the
inspected enrollment path. Its final score uses a fixed-point 34→20→2 network,
and a separate template-dependent ASP stage gates normal acceptance. A frozen
412-case synthetic comparison matches the original score routines within the
selected small-view domain; larger-gallery sorting and biometric accuracy remain
unproved. These findings guide private research; neither the embedded model's
provenance nor its calibration transfers automatically to the preprojection
representation.
Enrollment behavior, full Quantum-plus-ASP equivalence and production dependency
selection remain open. [SourceAFIS](https://sourceafis.machinezoo.com/custom) was considered, but
its supported managed implementations and additional small-sensor fusion work
do not establish a cheaper native path for
this reader. It has not been evaluated on this corpus.

Our proposed contribution direction is a device driver using an openly
maintained native matcher, with reusable matcher support placed in a shared
libfprint owner if maintainers support that direction. We would keep device
transport, image layout and lifecycle handling in the driver, and propose
matcher and device changes separately where practical. This fits the
[upstream contribution policy](https://gitlab.freedesktop.org/libfprint/libfprint/-/blob/master/HACKING.md),
which excludes proprietary-driver integration. The Windows implementation is
used locally as a research reference; it is not proposed as a runtime component.

Before preparing a driver submission, we would like to resolve:

1. Is MR !530 still the preferred place to develop shared support for sensors
   whose images do not supply enough minutiae for the existing matcher? What
   design or dependency objections should this work address first?
2. If this direction is viable, what ownership and build boundaries are wanted
   for C++/OpenCV, driver selection of a matcher, and persisted templates?
   The current research trial uses only in-memory templates; it does not settle
   format validation, versioning or migration.
3. What reproducible, distributable test evidence would help review this device
   and matcher while keeping personal biometric material private? We can prepare
   synthetic fixtures and sanitized protocol evidence, but the present corpus
   is too small to establish false-accept or false-reject rates.

Remaining work includes a demonstrated matcher, reliable Linux capture arming,
isolated live enrollment/verification and negative tests, cancellation and
recovery, unplug/replug and suspend/resume, and renewed Windows interoperability
checks. Source attribution, dependency compatibility and the provenance of any
protocol constants or initialization material also need submission review.
No system authentication integration is proposed before those boundaries pass.
