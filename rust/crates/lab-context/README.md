# Fresh original context compiler

`lab-context` is a pure byte compiler. It accepts already-admitted UTF-8 originals
and metadata, constructs one fresh provider request, and returns that request plus
an inspectable manifest. It has no database, filesystem, credentials, network,
provider call, grant, tool, continuation or dispatch capability.

## Public API

`compile(Input) -> Result<Prepared>` returns:

- `request_bytes: Vec<u8>` and `request_sha256: String`
- `manifest_bytes: Vec<u8>` and `manifest_sha256: String`

`Input`, `SourceMessage`, `Material` and `Group` are public versioned serde types.
Unknown fields are rejected. `Input` contains the context ID, one established
route, bounds, owner messages, declared inventory, ordering/pinning/exclusions,
and trusted store bindings. The store must establish current authorization,
custody, source/head/message identities and exact grant versions before supplying
these values, then recheck them before a commit. Passing metadata here does not
authenticate it.

Context and message IDs follow `lab-core` identifiers. Material IDs permit
1–200 ASCII letters/digits plus `_`, `-` and `:`. The reserved `scientific_head`
item uses `prior_work`; `grant:` items use `evidence`. Other declared IDs may use
any of the five groups: `intent_constraints`, `evidence`, `prior_work`,
`assumptions`, and `open_questions`.

## Exact selection

At least one and at most sixteen nonempty, uniquely identified owner messages
are included. There may be zero to 65 inventory items and zero selected items.
Selected materials appear in explicit `ordered_ids` order. Pins must be selected;
exclusions must be omitted. Unknown or duplicated policy IDs are rejected.

Each selected material must have a supplied body whose exact UTF-8 size and
SHA-256 match its declaration. Every omitted body must be `None`, including an
explicitly excluded body. The compiler does not retrieve, summarize, truncate,
normalize or parse original content. Scientific JSON containing finite floats is
retained as a string, preserving original spacing, Unicode and number spelling.

The request has one user-message content string containing a sorted JSON envelope:

```json
{"materials":[{"content":"original bytes as UTF-8","group":"evidence","id":"grant:g1","sha256":"..."}],"owner_messages":[{"message_id":"m1","text":"exact owner text"}]}
```

Each input owner message and selected material occupies one declared location in
that envelope. Identical text in separately identified sources is not silently
deduplicated. The stable system instruction describes evidence as data and states
scientific limitations and the absence of execution authority.

## Routes and existing adapter conformance

The compiled shapes match `research_lab.providers.ProviderAdapter.prepare`:

- `anthropic_direct` / `claude-fable-5-1`: top-level system string, one user message.
- `openrouter_inferencenet` / `moonshotai/kimi-k3`: system message at index 0,
  user message at index 1, and exact routing restriction
  `only:["InferenceNet"]`, `allow_fallbacks:false`,
  `require_parameters:true`, `data_collection:"deny"`.

Both use `max_tokens` and `stream:false`. Neither request includes tools or private
continuation. Unsupported routes are rejected without substitution. This is a
fresh-request profile, not a transfer of hidden state, a live route qualification,
a delivery receipt or permission to send the request.

The expected request fixtures were generated with the existing Python adapter's
pure `prepare`, using a transport that raises if called. Their provenance records
the adapter/contracts source hashes and fixture hashes. Cargo tests compare Rust
bytes with those exact fixtures; `tests/test_provider_conformance.py` separately
checks the fixtures against the existing adapter without a send or catalogue call.

## Bounds and manifest meanings

- Maximum selected original plus owner-message text: 1 MiB, with an explicit
  per-request `max_source_bytes` no higher than that limit.
- Output bound: 1–65,536 tokens; it is an adapter parameter, not a prediction.
- Request and manifest each have a 4 MiB encoded JSON limit. Encoding is bounded
  while writing. Escaping overhead can reject a request below the source limit.
- Bindings must be an object accepted by the integer-only `lab-core` record
  codec, and at most 64 KiB when canonically encoded. They appear only in the
  manifest, never in the provider payload.

The manifest binds route/model/format, compiler version, exact request digest and
byte length, original source byte total, policy, bindings, message identities and
every inventory item. Selected items have a single occurrence with the actual
provider `message_index` and a path within the decoded content envelope. Omitted
items have no occurrences and an explicit `explicitly_excluded` or `not_selected`
reason.

`encoded_value_bytes` counts the UTF-8 JSON string literal **inside the content
envelope**, including its quotes and escapes. It differs from the original UTF-8
source size. It is not an outer HTTP byte range: the provider payload escapes the
whole envelope once more. The exact outer size and hash are recorded separately.

`available:true` means membership in the caller's declared inventory. It does
not claim an independent availability probe or whole-corpus coverage.
`content_supplied` distinguishes selected loaded bodies from omitted metadata.
Coverage explicitly says declared scope only, fresh originals, no complete-lab
inventory claim, and no hidden-state access or continuation transfer. Every
manifest records `prepared:true`, `delivered:false`, `dispatch_authorized:false`
and `live_qualified:false`.

These tests qualify a pure component and exact preparation shapes. Store grants,
transactional commitment, later delivery, provider behavior and the full research
loop require their own evidence.
