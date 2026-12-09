# DeepResolve source-posting navigation

Development preview extension. The existing canonical artifact authority and
cause verification execute first. A separate source-derived lexical channel
then looks up terms from redacted attested finding evidence in the scan-pinned
sealed catalog. It checks active projection membership, tenant/repository,
revision, producer, tree bounds and chunk metadata. It does not read source
bytes, clone a repository, invoke a model, or modify the verdict or a patch.
Results are always explicitly partial navigation candidates.

Bounds: eight query terms, 16 logical rows per term, 32 candidate paths,
20 returned locations, 192 query calls, SQLite VM budget and a best-effort
one-second SQL search deadline. PostgreSQL statement timeout behavior remains
to be qualified. Historical rows may consume the bounded candidate budget.
The lexical scoring uses saturating term frequency, not full-source BM25.

Local isolated tests use a SQLite fixture with corresponding index model
columns, not the full application. 79 isolated tests passed, including nine
new catalog tests. API/frontend integration and PostgreSQL execution require
CI. No production gate is changed.

Outstanding: precise interprocedural dependence slicing, broader independently
verified cause rules, real repository comparative accuracy and end-to-end
zero-model qualification. This is not a production-ready general reasoner.
