# AGENTS.md — SigmaOS-timeout

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- Single `main` branch; feature branches only for work needing tests.
- Tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  tool where applicable.

## Component notes

- timeout(1)-compatible utility — faithful port of GNU coreutils 9.4
  `timeout.c` (614 lines): POSIX-order getopt `+k:s:v`, dtotimespec/xstrtod
  duration parsing (s/m/h/d suffixes, 0 disables), fork/execvp child in its
  own process group (unless --foreground), SIGALRM timer + SIGCHLD-driven
  waitpid loop, cleanup-signal forwarding, kill-after escalation to SIGKILL,
  preserve-status (forced on timed-out SIGKILL → self-SIGKILL → 137),
  exit codes 124/125/126/127. Differential-verified vs GNU 9.4 (built from
  source): ~150-case matrix + permutation/signal fuzz, zero diffs.
  argv[0]-verbatim error prefixes (gnulib program_name semantics).

## Repository Skill

- Read `.agents/skills/sigmaos-timeout-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
