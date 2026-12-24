# VeriMark Linux Driver Overview

## What & Who

This project aims to make the Kensington VeriMark Gen 1 fingerprint reader
(`06cb:0088`) usable through Linux's standard fingerprint stack. It is for the
owner of the physical reader and for driver contributors who can test changes
against that hardware.

The intended long-term destination is upstream libfprint support, so ordinary
operation should use an openly maintained native driver and matcher. Vendor
Windows code remains a private research reference. Local experiments and
submission preparation do not authorize publishing sensitive evidence or
contacting maintainers.

Success means the reader can enroll and verify fingerprints through libfprint
without damaging its Windows operation or weakening password-based recovery.
The acceptance target is Windows-comparable or better recognition and rejection,
including acquisition failures, retries, latency and ordinary driver lifecycle
behavior. Establish that with a qualified Windows baseline and frozen comparative
tests; source parity and the existing small same-user corpus do not establish
equivalent accuracy. The current native matcher is a candidate, not a settled
production choice. Numerical operating points and comparison margins belong to
the evaluation protocol and must be fixed before validation outcomes are used.

Protocol, pairing, and image capture work on the attached reader. The earlier
NBIS-based enrollment and verification result is invalid because a record
layout bug caused false accepts. A replacement multi-strip prototype passed
saved-corpus and augmented simulation tests but then accepted the live right
middle finger on 2 of 5 attempts. That correlation implementation has been
retired. The native matcher replaced it.

The isolated beta uses the registered enrollment, verification and
identification actions, with explicit opt-in and prepared resources. It enrolls
twelve views, as Windows does, and accepts a touch when it aligns with one of
them closely enough ([contract](architecture.md#isolated-registered-beta)). On
the physical reader, through a private `fprintd`, the enrolled finger matched on
25 of 26 touches in three sessions on 2026-12-16, and none of 42 touches of
other fingers was accepted. These are bounded results from one user and one
reader, not system authentication or Windows-comparable accuracy evidence.
Recovery from unplugging, and from a sleep of the reader alone, worked on the
physical reader on 2026-12-24. A sleep of the whole computer has only been run
against an [emulated reader](architecture.md#native-acquisition-and-extraction).
Registered OPEN can require complete calibration when supplied an explicit
local capture template. The [R33.2 candidate](research-history.md#r33-2)
passed one attended empty-reader OPEN/CLOSE hardware check on 2026-11-15
with preserved inputs and restored access. An upstream
warning about the unchanged kernel USB persist setting remains a host
power-management limitation; unattended operation is unqualified.

## Core Concepts

- **Isolated driver build:** development uses a local libfprint build. The
  proven system integration loads it from a separate `/usr/local` directory
  and does not replace Ubuntu's packaged library.
- **Protocol evidence:** behavior is derived from the device, controlled Linux
  probes, and the working Windows driver. A claim is not accepted only because
  it appears in decompiled code or an old trace.
- **Device state:** pairing material, enrolled fingerprints, and flash contents
  may outlive a process or operating-system boot. Discovery must preserve that
  state.
- **Evidence levels:** offline tests prove parsing and state transitions;
  enumeration proves driver selection; live capture proves sensor operation;
  enrollment and verification prove the user workflow.

## Configuration

Ordinary build and offline analysis need no device-mutation setting. Commands
that open the device must state whether they can alter host pairing state,
device pairing state, fingerprint storage, or flash.

Ordinary OPEN establishes a cached volatile session without modifying host
credentials or device pairing state. Explicitly prepared native sessions also
require calibration; OPEN alone does not qualify authentication or capture.
Registered enrollment and verification refuse by default and require explicit
isolated beta opt-in and a qualified local capture template. A clean action of
any kind, including a non-match, and a cancelled one permit another on the same
OPEN. An admitted failure requires action completion, close and a fresh OPEN.
Report close failure and discard that instance; never repair or
erase user state to retry. Prompts and delays do not prove physical finger lift.
Missing or inconsistent cached credentials
fail before device setup. OPEN never repairs them.
Persistent provisioning is separate research work. Fresh pairing requires the
explicit `VALIDITY0088_ALLOW_CLASS4_PAIRING=1` gate and a locally extracted,
hash-verified clean capsule; setting these controls does not enable it through OPEN.
The internal fresh-store owner preserves partial state on failure and reports only
local five-file cache readiness on success. It has no registered caller or operator
command.

## Command / Interface Reference

The available canonical commands and lane limitations are documented in
[`README.md`](../README.md):

- repository checks;
- isolated libfprint build;
- the driver under the installed `fprintd` against an emulated reader;
- offline trace analysis;
- non-persistent device probe.

The completed hardware pilot used a private capture caller and an isolated
host print. The isolated beta smoke exercised the registered
libfprint actions directly on its recorded candidate. See [Protocol Findings](protocol-findings.md#linux-implementation-boundary).

System installation remains a separately reversible operation. The tested
Ubuntu integration did not change PAM.

## Lifecycle

1. Build the driver in an isolated worktree.
2. Prove driver selection without opening a fingerprint session.
3. Capture and sanitize the working Windows protocol sequence.
4. Reproduce the first incorrect Linux transition.
5. Repair and prove the protocol state machine offline.
6. Exercise live capture, enrollment, and verification in isolated state.
7. Integrate reversibly with `fprintd` and exercise the existing desktop path.
8. Check reboot, suspend/resume, and Windows fingerprint interoperability.

Each stage stops on an unexpected state response rather than trying a broader
reset, repair, erase, or firmware-write sequence.

## Operational Behavior & Safety

The reader remains optional authentication. A working password or PIN is the
recovery path. Driver development must not change PAM or make fingerprint
authentication mandatory.

Raw captures and biometric material stay local. Sanitized protocol fixtures
may be retained only when they contain no biometric sample, account identifier,
device identifier, or live cryptographic secret.

## Example User Journey

1. The operator builds the experimental driver locally and sees a successful
   isolated build.
2. A safe probe reports `06cb:0088` and the selected driver without changing
   pairing or fingerprint state.
3. The operator starts an isolated enrollment session and receives explicit
   scan prompts.
4. A separately started verification session recognizes the enrolled finger.
5. The operator keeps password authentication available while completing the
   still-open reboot, suspend/resume, and Windows interoperability checks.

## Questions & Gaps

- The Windows initialization sequence is captured and sanitized. Its
  6116-byte clean payload does not match the imported 5796-byte variant. The
  driver accepts only the locally extracted payload after length and digest
  verification; the artifact is not redistributed.
- The device-side persistence effects of each pairing and flash command still
  need to be classified.
- The correlation matcher is rejected and its implementation has been retired.
  Its simulation result did not predict live wrong-finger behavior. Native
  acquisition remains available through the private prepared-session route;
  registered biometric operations require the explicit isolated beta selector.
  Former matcher and repair controls remain inert.
- The system `fprintd` is masked (checked 2026-12-24). Broader live qualification of the registered beta remains open.
  Reject old NBIS and correlation
  templates explicitly and preserve them unless the operator selects removal.
  A qualified replacement will require fresh enrollment.
- Windows sign-in recognized the enrolled right index and rejected the tested
  unregistered right ring finger on 2026-10-01 UTC. The observed Windows path
  matches in its host driver. See `docs/protocol-findings.md` for evidence.
- A sleep of the whole computer is not observed: whether it cuts the reader's
  power still owes a hardware run. Reboot
  recovery remains open.
