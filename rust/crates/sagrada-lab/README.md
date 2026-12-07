# Sagrada lab scientific extension

This crate reuses the actual `sagrada-core` native operations, supplied-record
chain/continuity verification, Merkle history reconstruction and provenance
graph. It adds a separately versioned
generic dependent-claim reassessment function. The same library is intended for
the daemon's private candidate preparation and an independent command-line client.

There is no database, network, provider, financial or activation authority here.
The initial native-history profile starts at the empty native genesis and accepts
at most4,096 records. It does not import arbitrary snapshots or pretend that a
native explicit revision is equivalent to generic reassessment. Bounded Buto Horn
repair is not implemented by this profile and is rejected when requested.

## Public boundary

- `evaluate_change(history_bytes, request)` computes a candidate through native
  `KnowledgeState::apply` and verifies it before returning.
- `verify_change(history_bytes, request, change_bytes)` verifies the retained
  candidate occurrence, exact source prefix, request/context, reconstructed full
  state, chain and provenance. It does not regenerate a replacement candidate.
- `provenance(history_bytes)` verifies the history before producing its graph.
- `reassessment(request)` reports transitive dependent claims requiring review,
  retaining mechanical/declared/inferred/unknown dependency types and one
  deterministic shortest predecessor per changed root. It does not mark false,
  retract, activate or modify inputs.

Use the `encode_*` and `decode_*` helpers for exact artifacts. The new scientific
codec accepts finite f64 numbers, sorts object keys, preserves Unicode and native
fields, rejects duplicate/unknown fields, and is bounded to16MiB and depth64.
It is separate from the daemon's integer-only command codec and does not change
native historical hashes. Canonical scientific bytes deliberately omit trailing
newlines; arbitrary external JSON is not silently normalized as admitted evidence.

All computational paths verify the supplied native record chain before replay.
Replay alone regenerates operation justifications and cannot establish that a
supplied justification was unchanged. Recomputing an outer artifact hash does
not substitute for this supplied-record verification.

Explicit operation timestamps are mandatory. Native Sagrada still generates a
fresh record occurrence UUID; the extension retains it unchanged. Two evaluations
with identical admitted inputs can have equal semantic state/chain identities
and different full artifact hashes. These functions are computationally isolated,
but are not advertised as byte-deterministic pure functions in the presence of
native UUID generation. Historical IDs and timestamps are never rewritten.

The full-state artifact hash covers native serialized fields in addition to the
native scientific state hash. This matters for provenance metadata that native
semantic hashing may not include. Hashes establish identity/integrity, not truth
or authenticity of external evidence.

Candidate activation still requires current source versions, grants, ownership
and atomic commit in the authoritative daemon. A verified candidate sets
`activation_authorized: false`. Live workflow, permission revocation, operational
obligation preservation and scientific capability require later integration
evidence; these functions alone do not establish them.
