# Independent Sagrada scientific client

This small client uses the same `sagrada-lab` implementation as the lab's
scientific adapter. It has no 1sesh UI, lab database, credentials, provider
connection, dispatch mechanism or financial authority.

Build the `sagrada-lab-cli` workspace package. The executable is named
`sagrada-lab` and accepts these four forms:

```text
sagrada-lab evaluate --history history.json --request request.json --out change.json
sagrada-lab verify --history history.json --request request.json --change change.json --out verification.json
sagrada-lab provenance --history history.json --out provenance.json
sagrada-lab reassess --request reassessment.json --out reassessment-report.json
```

Every filename is explicit. No directory scan, recursive ingestion, stdin
inference or network lookup occurs. Inputs must be regular files, with a limit
of 16 MiB each; final-component symbolic links are rejected. Scientific parsing,
schema/profile checks, native verification and typed reassessment all belong to
the shared library. Native floating-point fields use its separate scientific
artifact codec, not the daemon's integer-only command codec.

Outputs are written privately to a temporary file in the destination directory,
synced and published without replacing an existing directory entry. No output
file is overwritten, including through a symbolic link. Success is reported
only after file and directory synchronization. A durability error can leave a
complete output that requires inspection; the client does not delete or retry it.
The caller must control the destination directory. This is not a hostile-host
filesystem isolation mechanism.

Standard output contains a compact receipt with operation, SHA-256 and size.
Errors contain a fixed category, never the scientific input or native exception
text. Each receipt explicitly says `activation_authorized: false`.

## Meaning of results

`evaluate` performs a real native Sagrada transition and verifies the candidate
artifact. It does not activate that state in the lab. The native engine assigns
a fresh occurrence UUID; equal semantic state/chain results do not imply
byte-identical artifacts from separate evaluations.

`verify` checks an existing candidate against the supplied source history and
request. `provenance` uses verified reconstruction. `reassess` follows separately
typed claim dependencies and reports review obligations; it does not declare
dependent claims false or transform them into logical `DerivesFrom` edges.

The daemon must still check current grants and versions before activating any
scientific change. This CLI's successful computation does not establish that
activation, complete 1sesh integration, cloud qualification or scientific
advantage.

## Tests

`cargo test -p sagrada-lab-cli` runs the actual compiled executable against
disposable generated inputs. It tests native assertion/refinement/revision,
exact verification and provenance reports, typed reassessment, unchanged source
bytes, no-overwrite behavior, malformed input and artifact tampering. Shared
fixtures live in the sibling `sagrada-lab/fixtures` directory; they are generated
test hypotheses, not findings from historical research.
