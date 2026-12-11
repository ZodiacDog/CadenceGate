# Security Policy

CadenceGate is defensive security software, so we take reports about it seriously.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |

## Reporting a vulnerability

Please report vulnerabilities **privately** by email to
**ml.innovations.research.lab@gmail.com** with the subject line `CadenceGate security`.
Please do not open a public GitHub issue for an unfixed vulnerability.

Helpful details:

- the affected component (Python gate, Rust gate, wire protocol, SCRAWL policy, demo);
- the version or commit, your OS, and your Python/Rust version;
- steps to reproduce, or a minimal proof of concept that runs on loopback;
- the impact you expect (bypass of the token or PoW check, replay, resource exhaustion of the defender, etc.).

We aim to acknowledge reports within 7 days. We will agree a disclosure date with you once a fix is ready,
and credit you in the release notes unless you prefer otherwise.

## Scope notes

- Known v1 limits are listed in the README and in `docs/TECHNICAL_GUIDE.md` (for example, GPU-class PoW
  solvers and volumetric L3/L4 floods are out of scope by design). Reports that extend those limits in an
  unexpected way are still welcome.
- Only test against systems you own. The demo in `demo/` runs entirely on loopback.

Maintainer: Michael L. McKnight (ML), ML Innovations Research Lab · https://github.com/ZodiacDog
