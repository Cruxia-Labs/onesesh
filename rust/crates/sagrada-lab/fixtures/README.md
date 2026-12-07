# Shared generated fixtures

These are new disposable examples, not imported scientific evidence or real
experimental findings. The concept text is a proposed hypothesis only.

- `empty-history.json`: fixed empty native genesis.
- `assert-request.json`: one native Assert with a fixed concept UUID, explicit
  UTC time and finite confidence; binds the exact empty-history bytes.
- `reassessment-request.json`: premise → declared conclusion → inferred
  decision, plus an independent record. It exercises notification dependencies,
  not logical entailment.

Files deliberately have no trailing newline: the scientific artifact codec
requires exact canonical bytes. New assertion occurrences retain native UUIDs.
Derive later history/request hashes from the actual retained assertion output;
do not predict or overwrite its occurrence identity.
