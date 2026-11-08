# Explicit source-support precision correction

Component `0.1.2-rc1`, baseline `B2-D107/1`; wire `1.1.0-rc1` and all
schemas, canonical bytes, identities, grants, budgets and finalization unchanged.
`semantic` and `semantic_revision1` are retained byte-for-byte.

Only an explicit import selects this validator. A complete static source-support
path is not a concrete-value assertion: for initialized, finite-reference,
zero-field-depth parameter/read/assign/return steps, constant Top with its exact
`constant_value_unknown` reason may coexist with an independently closed source
chain. The parameter root, source membership in every step, original-byte and
scope identity, actual dependency edges and absence of gaps/losses are required.

Unknown effects/callees/sources, Top aliases/targets, missing premises, partial
steps, ambiguous fields and uninitialized data remain rejected. This change does
not permit runtime traces, security confirmation, partial-result staging or a
production commit. Original strict validators remain separately callable.
