# Security policy

## Reporting a problem

Please report suspected security problems in this kit privately by email to
[sanghyun@nimadflow.com](mailto:sanghyun@nimadflow.com). Do not open a public issue for a
suspected vulnerability.

A useful report includes:

- the commit or version you tested,
- the file, vector, or check involved,
- steps to reproduce, or a small input that shows the problem,
- what you expected and what happened.

You should receive an acknowledgement within a few business days. Please allow time for a fix
before publishing details.

## Scope

In scope:

- the reference harness and reference gates in this repository,
- the published test vectors, their reference verifiers, and the checksum files,
- the self-check script (`scripts/self_check.py`) and the CI workflow template.

Out of scope:

- weaknesses that exist only in a deliberately weakened comparison model that a vector
  documents as weak,
- results from running the kit against a third-party system; those belong to that system's
  owner.

## What a passing run means

The kit contains a small reference harness written from public principles. It is not
NimadFlow's system. Passing the checks is a necessary check of the published reference
material. It is not a measurement or a certification of any deployed assistant or gate.

## Supported versions

Fixes are made on the `main` branch.
