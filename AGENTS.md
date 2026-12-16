# VeriMark Linux Driver Agent Guide

This is a private compatibility and reverse-engineering repository for the
Kensington VeriMark Gen 1 fingerprint reader with USB ID `06cb:0088`.
`main` is the only working branch.

## Authority

1. `docs/overview.md` owns operator-visible goals and safety expectations.
2. `docs/architecture.md` owns protocol boundaries, state ownership, evidence
   custody, and the allowed device-mutation path.
3. `README.md` owns setup, build, execution, and recovery instructions.
4. `drivers/validity-0088/` owns the libfprint driver implementation.
5. Tests and hardware evidence prove those contracts.

`agent_docs/` is a machine-local, untracked, and intentionally unignored
symlink to `/home/zhenya/projects/agent-workflows/agent_docs`. Keep it visible
so agents and repository tools can discover the shared guidance, but exclude
it explicitly from broad staging operations and never commit it. The shared
`Agent_Router.md` owns universal task routing; this file is the compact project
overlay and owns the repository-specific authority and guardrails below.

## Task Routing

- For an observed defect, start with `agent_docs/workflows/debug.md`, then use
  `agent_docs/guides/Coding_Guidelines.md` for the implementation.
- Use `agent_docs/guides/Coding_Guidelines.md` for every code change. When tests
  or executable proof are involved, also apply the relevant sections of
  `agent_docs/guides/Test_Guidelines.md`.
- Use `agent_docs/guides/Documentation_Standards.md` for durable documentation
  edits. Product intent belongs in `docs/overview.md`, protocol and ownership
  boundaries in `docs/architecture.md`, and operator procedures in `README.md`.
- Use `agent_docs/guides/Architecture_Decision_Guide.md` before changing a
  materially unsettled protocol, device-state, provider, permission, or
  filesystem boundary.
- Use `agent_docs/guides/Implementation_Plan_Guide.md` only when the work is
  large enough to need durable sequencing; otherwise keep bounded work direct.
- Before browser work or an operation that may require elevated operating-system
  privileges, use the corresponding shared Browser Access or Privileged
  Operations guide.

## Project Mode And Preservation

- Mode: compatibility research moving toward a production-capable libfprint
  driver.
- Preserve the upstream LGPL-2.1-or-later license and source attribution.
- Preserve compatibility with libfprint's driver interface unless an explicit
  upstream-version boundary is recorded.
- There are no public users or released compatibility promises from this
  repository yet.
- Windows pairing, enrolled fingerprints, and device flash are user data.
  Never mutate them during discovery or ordinary build/probe work.

## Safety Boundaries

- Raw USB captures, fingerprint images/templates, device serial numbers,
  pairing keys, certificates, Windows account identifiers, and unredacted
  traces are local sensitive evidence. Never add them to Git.
- Default development commands must be non-persistent and must not install a
  system library, change PAM, replace distro packages, reset ownership, erase
  flash, enroll a fingerprint, or write a device partition.
- Any command capable of persistent device mutation must fail closed without
  a separately documented, explicit opt-in and a verified rollback or recovery
  path.
- Test the driver through an isolated libfprint build before exposing it to
  `fprintd`. Test `fprintd` before considering PAM integration.
- Never claim verification from enumeration alone. Enrollment, verification,
  unplug/replug, suspend/resume, and Windows interoperability are separate
  evidence lanes.

## Validation

Use the canonical commands documented in `README.md`. Before any commit, run
the repository checks, the isolated build, and only the hardware lane explicitly
authorized for that change. Never commit or push without the user's explicit
request.
