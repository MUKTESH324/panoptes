# Security Policy

## Scope

This policy covers vulnerabilities in **Panoptes itself** (the scanner code),
not findings you produce *with* Panoptes against third-party targets.

## Reporting a vulnerability

Please report security issues privately rather than opening a public issue:

- Use GitHub's **private vulnerability reporting** (Security → "Report a
  vulnerability") on this repository, or
- Open a minimal issue asking for a private channel, without disclosing details.

Please include a description, affected version/commit, and reproduction steps.
We aim to acknowledge reports within a few days.

## Responsible use

Panoptes is for **authorized** security testing only. Running it against systems
you do not own or have explicit permission to test may be illegal. The
`--i-am-authorized` gate exists to make that an explicit, deliberate choice —
not a formality. You are responsible for your use of this tool.

## Supported versions

Panoptes is pre-1.0; only the latest release/`main` receives fixes.
