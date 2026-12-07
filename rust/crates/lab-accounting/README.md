# Pure accounting contract

This crate preserves the financial calculation semantics in the existing lab's
Python runtime. It has no database, clocks, providers, credentials or external
effects. Constructors validate metadata; they do not install spending authority.

An execution and each attempt retain separate identities. Each attempt's cost
is the highest cumulative cost reported for that attempt. Different attempts
add. The original observations must remain in the coordinator's immutable
history; the high-water value is only a summary.

An execution's effective hold is the greater of its nominal hold and:

1. The sum of each unsettled attempt's greater reservation or known cost;
2. Plus any settled-attempt known cost exceeding the execution's settled debit.

Available funds are `min(ceiling, released) - settled debit - effective holds`.
Overruns produce negative availability. They are retained, not rejected to make
the balance appear valid. Individual stored amounts use the existing Python
bound of nine quintillion nano-USD. Aggregates use checked `i128` and serialize
as canonical decimal strings, preserving exact totals beyond signed-64 range.

`execution_totals` and `budget_totals` are explicit calculation/audit primitives.
The latter scans supplied records; it is not intended for routine status or
claim processing over the complete historical store. A future indexed projection
must be checked against these calculations and updated in the same transaction
as its source event.

The settlement and recovery helpers are pure projections with necessary
accounting checks. They are **not** proof of final billing, result verification,
current permissions, accepted plan, concurrency availability or an authorization
to retry. There is no `verified=true` shortcut and no send permit in their output.
The caller must use fresh authoritative records and independently verify all
those conditions before a durable change. No lease expiry can classify an
unknown outcome as unsent. Unknown work retains capacity and holds.

Conflicting late facts preserve the accepted-result identity, restore at least
the original nominal hold and mark reconciliation as required. There is no
generic helper to clear that condition. New evidence and a separately qualified
reconciliation command are required.

Ported scenarios cover late costs, old-attempt corrections, recovery aggregation,
overruns, negative availability, prior-debit preservation and unknown outcomes.
They do not establish live provider/billing or full-alpha qualification.
