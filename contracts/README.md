# On-chain contracts

Aiken validators for the three shared services CIP-0201 specifies: the node
registry, the topic registry and the parameter output. Sources in `lib/` define
the shared datum/redeemer types; `validators/` define the three spending
validators.

## Status

**Scaffolded, not yet buildable in this environment.** The validator and type
sources are written against the Aiken stdlib v4.0.0 API (`Credential`,
`Transaction.extra_signatories`, the `spend` signature), but the installed
Aiken compiler (v1.1.21) crashes silently during `aiken build` — including on
the pristine `aiken new` scaffold, so the failure is the toolchain in this
environment, not these sources. Compile-verification is pending a working Aiken
installation.

The semantics the sources encode follow the pinned decisions:

- ADR 0045 — the parameter output is either immutable or spent by an authorised
  credential (`Authority.Immutable` / `Authority.Authorised`).
- ADR 0046 — the node deposit is a reclaimable bond; `Claim` returns it, with the
  per-epoch fee draw applied (ADR 0047).
- ADR 0047 — the participation fee is per-topic, per-epoch, drawn lazily from the
  deposit; `NodeRegistration.registered_epoch` anchors the arithmetic.
- ADR 0048 — the dissemination epoch is expressed as a slot schedule derived from
  the parameter output's `origin` and effective epoch length.

## Deliberately deferred (guard: reject, never permit)

A validator whose rule is not yet implemented returns `False` for that path, so
an unfinished rule can never authorise a spend:

- `node_registry` `claim_allowed` — withdrawal delay + fee accounting.
- `parameter` pending-change state machine (announce / cancel / promote).
- `authorisation.signed_by` for a script credential (a script credential must
  prove authorisation through the script inputs it spends; a verification-key
  credential uses `extra_signatories`, which is implemented).

## Building (once a working compiler is available)

```sh
aiken build
```

produces `plutus.json` with one entry per validator.