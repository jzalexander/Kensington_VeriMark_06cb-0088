# Kensington VeriMark (06cb:0088) Linux Driver

An experimental `libfprint` driver for the Kensington VeriMark fingerprint
key. This working repository imports the initial community implementation and
is being developed against a physical revision 1.54 reader.

## Current status

Ubuntu detects the reader on USB, but upstream libfprint does not support
`06cb:0088`. Historical work on the attached revision 1.54 reader completed
fresh pairing, TLS, and real image capture. A record-layout bug in the earlier
prototype scrambled each 144×56 sensor strip into a 56×144 image, causing NBIS
to extract false minutiae and accept unregistered fingers. That path was
removed. A replacement correlation prototype stored eight correctly parsed
angle views, but a live test accepted the unregistered right middle finger on
2 of 5 attempts. It is not an authentication solution.

The current driver shares one asynchronous OPEN lifecycle for read-only cached
session admission, explicitly selected capture resources, and privately prepared
native sessions. By default, registered OPEN establishes authenticated volatile
transport. With a selected capture template, OPEN also requires complete
calibration. Registered calibrated OPEN/CLOSE passed offline tests and an attended
empty-reader check; the upstream USB persist warning remains a separate host
power-management limitation described below.
Registered ENROLL and VERIFY are available in the explicitly selected
[isolated two-view beta](docs/architecture.md#isolated-registered-beta).
The former experimental matcher flag has no effect. The rejected correlation
implementation, raw-template handling and obsolete enrollment/verification
loops have been removed. Existing stored prints are preserved.

The recorded host status has system `fprintd` masked while qualification
continues; this is historical evidence, not a fresh host inspection. The
historical reversible service override loaded the custom library from a
separate directory; Ubuntu's packaged library remains untouched. PAM was not
changed. See
[`docs/overview.md`](docs/overview.md),
[`docs/architecture.md`](docs/architecture.md), and
[`docs/protocol-findings.md`](docs/protocol-findings.md).

## Research workspace

Start with the [open research plan](docs/implementation-plan.md) and
[research source selection](docs/architecture.md#research-source-selection-and-retention).
The private `.work/` tree contains both accepted components and failed or
superseded experiments. An old experiment's presence is not a recommendation
to reuse its implementation. Preserve evidence referenced by checksums; keep
current source selection in the linked architecture section.

## Development commands

Install the [Ubuntu build prerequisites](#prerequisites) once.

Build the driver against the repository-pinned upstream libfprint revision and
run its synthetic pairing ceremony, native OPEN, calibration, cached-credential and TLS tests
in ordinary and UBSan builds:

```bash
tools/build-driver
```

Run the canonical repository check, which includes the isolated build:

```bash
tools/check
```

These commands do not open the fingerprint reader, install the built library,
or modify fprintd, PAM, Windows, pairing state, fingerprints, or device flash.
The lifecycle tests use real libfprint state machines with fake USB completions.
The native OPEN test uses an emulated GUsb device and the pinned public
open/close implementation; only physical sysfs wakeup setup is suppressed.
It exercises registered cached OPEN with a generated on-disk store, strict TLS,
preservation under former repair controls, and close/reopen. It also exercises
registered calibrated OPEN with a generated template and test-only identity
substitution, including refusal of invalid template inputs before reset, claim,
or commands. The tests check complete calibration, failure cleanup, cancellation,
retained inputs and retry on the same device object.
With a test-only VERIFY callback, it also exercises one acquisition, strict eleven-command
preparation with fixed HOSTPART and supported-ROM checks, fresh detection, exact
image decoding and worker extraction against a complete synthetic feature oracle.
Malformed image lengths are rejected with metadata-only diagnostics before any
worker or result publication, and the tests check drain and close. That test
deliberately reports NOT_SUPPORTED instead of a match decision.
It checks the overall finger-wait deadline, worker cancellation and the
private acquisition's one-use limit. Separate registered beta tests exercise
two-view enrollment, compatible print reload, clean verification readmission,
and refusal after admitted failure, cancellation or enrollment.
The credential tests generate temporary stores and keys; they do not read the
real pairing cache. They check admission, preservation and snapshot lifetime.
The crypto tests use generated inputs, independent expected outputs and injected
native-library failures to check error propagation without USB or Windows.
The strict TLS tests use an independent generated peer to verify the complete
exchange, cancellation and cleanup, after deleting the temporary source store.
The pairing suite exercises explicit fresh-store provisioning with generated
credentials and fake transport: actual five-file snapshot admission, complete/split
responses, status/certificate/peer refusal, pre-command identity durability,
exclusive destinations and injected storage failures. It also checks exact flash
opt-in, fresh-file modes and refusal of existing destinations.
It performs no live pairing or flash write. Transport-only OPEN uses the
five-file cache to establish an authenticated volatile session. Default ENROLL
and VERIFY refuse requests; the isolated beta explicitly enables the registered
actions. Former experimental matcher controls remain inert.
These synthetic tests do not establish live-reader compatibility.

For the offline protocol, feature and capture-builder tests without rebuilding
libfprint, run `tools/test-protocol`. The protocol decoder, feature extractor,
feature-pair matcher and staged calibration components have ordinary and UBSan
synthetic tests. Prepared native acquisition uses the decoder and extractor;
the feature-pair matcher supplies the isolated beta comparisons under its
[explicit policy](docs/architecture.md#isolated-registered-beta).
Capture-builder tests generate synthetic inputs and check complete command
hashes; these tests need no Windows DLL or private capture files.

The extractor's fixed mathematical profile is checked in as generated C data.
`tools/test-protocol` verifies reproducible generation and complete extractor
outputs for public synthetic inputs. To check the data alone, run
`tools/generate-feature-profile.py --check`; only an explicit `--write`
regenerates the header. The generator uses the Python standard library and
requires no private resource files. This profile supplies extraction resources,
not capture programs or enrollment settings. Native acquisition uses it for
extraction, including the isolated beta.

Select the intended mode explicitly, including when a shell inherits beta or
capture settings. `B` means `VALIDITY0088_ISOLATED_BETA`, `I` means
`VALIDITY0088_BOUNDED_INIT`, and `T` means `VALIDITY0088_CAPTURE_TEMPLATE_FILE`.
Only the exact value `1` enables either boolean selector. Beta is frozen at
device construction; the template and diagnostic selectors are read at OPEN.

| Mode | Explicit selectors | Result and limit |
|---|---|---|
| Descriptor discovery | `B=0 I=0 T=` | Context enumeration selects the driver; no device OPEN or TLS. |
| Bounded initialization | `B=0 I=1 T=` | Volatile reset/claim and bounded plaintext commands, then intentional pre-TLS refusal. |
| Cached transport OPEN | `B=0 I=0 T=` | Read-only cache admission and authenticated volatile transport; biometric actions refuse. |
| Calibrated OPEN | `B=0 I=0 T=<qualified absolute path>` | Transport plus COMPLETE calibration; biometric actions still refuse. |
| Registered two-view beta | `B=1 I=0 T=<qualified absolute path>` | Calibrated OPEN and registered enrollment/verification under the [beta contract](docs/architecture.md#isolated-registered-beta). |
| Private four-view pilot | Separate private candidate and cue handoff | Evidence only; no maintained selector enables it. |
| System authentication | Unqualified | No system service or PAM activation follows from a probe or beta result. |

Set `VALIDITY0088_LIVE_OPEN=1` only for the separately admitted OPEN/CLOSE
probe; leave it `0` for discovery and the bounded diagnostic. Select the
intended existing cache with `VALIDITY0088_STORAGE_DIR` for transport,
calibrated or beta OPEN; the bounded diagnostic does not load credentials.
These are mode selectors, not hardware authorization.

Run descriptor-only discovery, which does not open the reader:

```bash
VALIDITY0088_ISOLATED_BETA=0 VALIDITY0088_BOUNDED_INIT=0 \
VALIDITY0088_CAPTURE_TEMPLATE_FILE= VALIDITY0088_LIVE_OPEN=0 \
  tools/probe-enumeration
```

Build the explicit cached OPEN/CLOSE probe without opening the reader:

```bash
tools/build-open-probe &&
  probe_library_dir="$(cat .work/probe-library-path)"
```

Read the library path only after this build succeeds. Build and run probes
sequentially. Both builders update the same path file, and each rebuild replaces
its own binary at `.work/probe-open` or `.work/probe-initialization`. Execution
requires USB write access and a separately selected Class 2 task
with a bounded command transcript and recovery step, as described in
[Mutation Classes](docs/architecture.md#mutation-classes). After that admission,
run:

```bash
LD_LIBRARY_PATH="$probe_library_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
VALIDITY0088_LIVE_OPEN=1 VALIDITY0088_ISOLATED_BETA=0 \
VALIDITY0088_BOUNDED_INIT=0 \
VALIDITY0088_CAPTURE_TEMPLATE_FILE= \
  .work/probe-open
```

The library path selects the isolated libfprint produced by this build.
The explicit zero values and empty template choose transport-only OPEN
regardless of inherited settings. Registered OPEN validates its existing five-file
cache read-only before USB reset, interface claim or commands. After admission
it performs volatile reset/claim, plaintext setup and cached TLS; CLOSE tears
down that session and releases the interface. It does not create or change host
pairing files, perform fresh device pairing, enroll or store fingerprints, or
write flash. `VALIDITY0088_STORAGE_DIR` can select an existing admitted cache.
For a separately admitted calibrated OPEN/CLOSE run with the reader empty, set
`VALIDITY0088_CAPTURE_TEMPLATE_FILE` to the absolute path of the local ROM33
template and keep both `VALIDITY0088_ISOLATED_BETA=0` and
`VALIDITY0088_BOUNDED_INIT=0`. OPEN requires the
[qualified template identity](docs/architecture.md#explicit-capture-resources-for-registered-open)
and completes calibration before returning success. An invalid template or
simultaneous bounded initialization causes OPEN to fail before reset, interface
claim or device commands.
The [R33.2 explicit-template candidate](docs/research-history.md#r33-2)
passed one attended empty-reader calibrated OPEN/CLOSE check on this reader
on 2026-11-15. This is historical evidence, not a hardware retest of the current
tree. Its ordinary
user could not change the root-owned kernel USB `power/persist` setting, so
upstream libfprint emitted a construction-time warning. The setting was left
unchanged. This bounded OPEN/CLOSE finding does not qualify suspend/resume or
power-management integration; do not broaden permissions merely to silence it.
The separately built bounded-initialization diagnostic deliberately stops before
TLS and has the effects described below.

The bounded initialization harness is intentionally separate. Build it without
opening the reader, then read its selected library path only on success:

```bash
tools/build-initialization-probe &&
  probe_library_dir="$(cat .work/probe-library-path)"
```

After separate Class 2 admission and USB write permission, execute only its
bounded diagnostic mode:

```bash
LD_LIBRARY_PATH="$probe_library_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
VALIDITY0088_LIVE_OPEN=0 VALIDITY0088_ISOLATED_BETA=0 \
VALIDITY0088_BOUNDED_INIT=1 VALIDITY0088_CAPTURE_TEMPLATE_FILE= \
  .work/probe-initialization
```

The diagnostic constructs an `FpContext` and enumerates before checking its
execution gate; enumeration alone does not run initialization. Driver OPEN
resets USB and claims the interface before its bounded plaintext branch.
The expected terminal message is
`bounded-init: STOPPED: bounded reordered plaintext initialization completed; full open intentionally stopped`.
It establishes neither TLS nor usable OPEN. The harness also prints `STOPPED`
and returns zero for earlier OPEN errors, so check the full message: a cache,
permission, selector, transport or command error is not successful bounded
initialization. This path stops before pairing, host persistence, capture,
enrollment and flash.

The [registered two-view smoke](docs/protocol-findings.md#isolated-registered-beta-hardware-smoke)
is bounded single-user/reader evidence; the [post-restart genuine miss](docs/protocol-findings.md#post-restart-verification-miss-and-saved-print-coverage)
remains unresolved. The [private four-view pilot](docs/protocol-findings.md#four-view-pilot-cue-ordering)
uses a distinct print and cue channel and does not qualify maintained enrollment.
See the [acquisition history](docs/research-history.md#from-saved-comparisons-to-maintained-acquisition) and
[generated-command results](docs/protocol-findings.md#fresh-calibration-producer-boundary)
for earlier capture candidates and their limits. Persistent research remains
subject to the [mutation and recovery requirements](docs/architecture.md#mutation-classes).

## 1. Device Information

This driver targets the **Kensington VeriMark Gen 1 USB-A Fingerprint Key** (USB ID `06cb:0088`), Kensington model K67977 (or K67977WW worldwide).

The VeriMark is a small USB-A dongle with a tap (capacitive area) fingerprint sensor, built around a Synaptics / Validity pre-Prometheus chip. It speaks a Synaptics-modified TLS 1.2 protocol over USB bulk transfers. This repository contains a clean-room Linux implementation of that protocol as a `libfprint` driver, packaged for drop-in integration with the upstream `libfprint` source tree.

The driver is intended for `fprintd` and the existing GNOME fingerprint
configuration, but system authentication must remain disabled until a future
candidate closes isolated qualification and the separate recovery and
interoperability lanes; the bounded beta smoke alone is insufficient.

## 2. Compile the Driver

The isolated build produces `libfprint-2.so.2`. The system keeps using its
existing library until a separate installation step is explicitly selected.

### Prerequisites

| Tool / library    | Notes                                           |
|-------------------|-------------------------------------------------|
| `meson` >= 0.59   | Build system                                    |
| `ninja`           | Backend used by meson                           |
| `gcc` or `clang`  | C compiler                                      |
| `glib2` (dev)     | GLib / GObject runtime + headers                |
| `gusb` (dev)      | USB transport used by libfprint                 |
| `gudev` (dev)     | udev integration                                |
| `nss` (dev)       | Required by the upstream libfprint build        |
| `openssl` >= 3 (dev) | Used by this driver for AES, HMAC, ECDH      |
| `pixman` (dev)    | Image scaling used by libfprint                 |
| `pkg-config`      | Build introspection                             |

On Arch / CachyOS:

```bash
sudo pacman -S meson ninja base-devel glib2 libgusb libgudev nss openssl pixman pkgconf
```

On Debian / Ubuntu:

```bash
sudo apt-get install python3 meson ninja-build build-essential libglib2.0-dev \
    libgusb-dev libgudev-1.0-dev libnss3-dev libssl-dev \
    libpixman-1-dev pkg-config libgirepository1.0-dev libcairo2-dev
```

### Build steps

From this repository, run `tools/build-driver`. It selects the pinned upstream
revision, applies the patches in [`patches/`](patches) (the build integration,
and a libfprint fix for a reader removed during a sleep), copies the current driver sources, and builds in a source-hash-specific directory
under `.work/`. It prints the resulting `worktree=` and `library=` paths.
Before refreshing tests or running Meson, it verifies the copied driver and the
patched files against the pinned originals with the patches applied. A mismatch is reported and the prepared tree is left unchanged for
inspection. This validates only those selected build inputs, not unrelated
upstream files, the compiler or toolchain, build options, or the final binary's
identity. Test sources refresh before first setup and on accepted reuse.
The patch registers the ordinary and UBSan cases only when VeriMark is selected.
The builder selects their common `validity-0088` suite tag. Individual case and
suite names remain available. `tools/check` also runs this build after the
repository and offline tests, then `tools/test-emulated LIBRARY`: the installed
`fprintd` with that library on a private bus, against an emulated reader. It
needs `fprintd`, `dbus-daemon`, `libusb-1.0-0-dev` and Python's GObject
bindings, takes about a minute, and reaches no real reader. Add
`--soak 100 --seed 7` for a longer random run.

The maintained build selects VeriMark alone. Its qualified `-fno-fast-math`
and `-ffp-contract=off` options also apply to co-selected drivers. Confine those
options and prove mixed and unselected builds when a mixed-driver configuration
or upstream integration is first selected.

The script and patch are the build authorities; there is no separate manual
Meson recipe to keep in sync. Building does not install a library or udev rule,
open the reader, or enroll fingerprints. Use `tools/probe-enumeration` for
USB discovery without a fingerprint session. The isolated beta uses registered
ENROLL, VERIFY and IDENTIFY with explicit process opt-in and the calibrated OPEN
inputs above. Any clean, drained action, including a non-match or a retry,
allows another action of any kind on the same OPEN. A print rejected as incompatible before acquisition leaves
admission unchanged. A cancelled action also leaves the OPEN usable. After an
admitted failure, complete the action, close with a fresh or null cancellable, and start a fresh OPEN; report
close errors and do not reuse that instance. Do not repair or erase state to
retry. A beta enrollment takes twelve accepted placements with a lift and reposition between them; a
refused placement is reported as a retry and taken again. A verification or identification uses one
placement against the saved host prints. A separately selected attended
hardware test needs temporary reader access and a private print destination.

Machine-specific reader-access rules and launchers remain local. Their
installation does not follow from these build or probe instructions.

### Per-device data

An absent or incoherent five-file pairing cache fails ordinary cached
`open()` before reset, interface claim or commands. The ordinary library omits
fresh provisioning and flash writers. The offline ceremony suite includes
the research code for synthetic tests. The clean capsule must be exactly
6116 bytes with SHA-256
`08fc25cdd49873274425387a725d551ffae3f0a567fb4e00c07f42b8c33ec611`.
The repository does not redistribute this signed-driver artifact.

The internal `validity_pairing_provision_fresh_store()` operation accepts an exact,
previously absent destination under a trusted existing parent. Its caller must own
an opened/claimed device and exclude concurrent writers and namespace changes.
It retains the generated host key and UUID durably before its first USB OUT;
failures preserve partial contents, report their phase and device mutation
uncertainty, and publish no snapshot. Existing destinations always refuse, so a
partial store cannot be retried or resumed. Success means `LOCAL_CACHE_READY`
from the actual five-file validator. There is no registered
caller or operator CLI; live use still requires separately verified recovery.

For Synaptics package version `5.5.3536.1066`, extract and verify the local
artifact without adding it to Git:

```bash
mkdir -p -m 700 .state/windows-driver
tools/extract-clean-capsule /path/to/synaWudfBioUsb66.dll \
  .state/windows-driver/clean-capsule-6116.bin
```

### Environment variables

| Environment variable | Effect |
|---|---|
| `VALIDITY0088_LIVE_OPEN=1` | Admit execution of `.work/probe-open`; without it the tool refuses before enumeration. This enables only the documented cached OPEN/CLOSE probe and does not admit persistent operations. |
| `VALIDITY0088_BOUNDED_INIT=1` | Select the bounded plaintext diagnostic at OPEN; use beta `0` and an empty capture template. Expected completion is an intentional pre-TLS stop, not OPEN success. |
| `VALIDITY0088_CAPTURE_TEMPLATE_FILE=<path>` | Select calibrated registered OPEN using an absolute path to the qualified 1688-byte ROM33 template in a regular file. OPEN uses read-only access and refuses a symlink at the final path component. Unset or empty selects transport-only OPEN when beta is disabled. |
| `VALIDITY0088_ISOLATED_BETA=1` | Select the isolated two-view libfprint beta at device construction. Requires the qualified local capture template. The process presents two enrollment stages and allows repeated verification after clean completion. |
| `VALIDITY0088_ENABLE_EXPERIMENTAL_MATCHER` | Retired and ignored for every value; cannot enable the beta. |
| `VALIDITY0088_FORCE_REPAIR` | Retired and ignored by OPEN for every value. Cached session admission never deletes, creates or rewrites pairing files. |
| `VALIDITY0088_STORAGE_DIR=<path>` | Override the pairing-storage directory entirely (testing / non-systemd hosts). |

The ordinary library ignores the research controls
`VALIDITY0088_ALLOW_CLASS4_PAIRING`, `VALIDITY0088_CLEAN_CAPSULE_FILE`,
`VALIDITY0088_FLASH_LIVE`, `VALIDITY0088_FLASH_DRY_RUN` and
`VALIDITY0088_FLASH_SIGNATURE_HEX`. No environment setting compiles those
operations into the driver or authorizes live use.

## 3. Experimental system integration

There is no supported one-command installer yet. The tested Ubuntu setup kept
the distro library in place and copied the custom build to a separate
root-owned directory outside `/home`, because the packaged `fprintd` service
uses `ProtectHome=yes`. Its systemd drop-in supplied the library path:

```ini
[Service]
Environment=LD_LIBRARY_PATH=/usr/local/lib/fprint-validity-0088
```

The capture program and pairing material are sensitive local artifacts. Keep
them out of this repository, make them readable only by the service, and do not
publish them. The exact installation and rollback commands are intentionally
not automated until payload recovery and first-run pairing can be made safe and
reproducible for another machine.

The historical capture-program environment override is retired; prepared native
acquisition takes explicit resources through its private interface.

That historical setup exposed `Synaptics/Validity (pre-Prometheus)` through
fprintd and used an eight-view prototype. It is not the current enrollment
procedure: the prototype produced live false accepts. The explicit registered
two-view beta now has bounded isolated evidence; system integration and
lifecycle qualification remain separate gates. Earlier
NBIS and correlation templates are incompatible with the native feature path; preserve them
as existing user state until a separately selected migration defines disposal.
Former matcher controls cannot enable biometric operations.

Do not copy generic PAM snippets from this repository. On the tested Ubuntu
GNOME system, its existing GDM/fingerprint PAM configuration worked without
modification. Follow your distribution's current documentation for login,
lock-screen, or `sudo` integration, and preserve a tested password recovery
path.

## 4. Copyright

This project is published under the GNU Lesser General Public License version 2.1 or later (LGPL-2.1-or-later), matching upstream `libfprint`. See the `LICENSE` file for the full text.

**Disclaimer of affiliation.** This is an independent, open-source community project. The maintainers of this repository have no affiliation with, endorsement from, or sponsorship by Kensington Computer Products Group, ACCO Brands Corporation, Synaptics Incorporated, or any other company whose hardware or software is referenced in this work. "Kensington" and "VeriMark" are trademarks of their respective owners; all references to those marks in this repository are descriptive nominative use only, used solely to identify the hardware device this driver supports. Any other product or company names mentioned may be trademarks of their respective owners.

**No warranty.** This driver is provided "as is", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement. In no event shall the contributors be liable for any claim, damages, or other liability arising from the use of this software. See the LICENSE file for the full warranty disclaimer.

**Security note.** Fingerprint authentication on a consumer USB device is convenient but not equivalent to a hardware-isolated secure enclave. Treat it as a convenience layer on top of (not a replacement for) strong password authentication and full-disk encryption.
