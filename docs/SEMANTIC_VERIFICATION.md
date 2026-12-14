# DeepResolve semantic verification checkpoint

This unpublished working tree is based on main at `40c544b46084821fa61d470fd8d784d7bad56e04`.
The [earlier coverage work](BOUNDED_INVESTIGATION_QUALIFICATION.md) remains in place.
No frozen benchmark was run. The release decision remains blocked.

## Demonstrated application change

Python's [AST documentation](https://docs.python.org/3/library/ast.html#ast.parse)
warns that parsing alone misses compiler checks. The previous investigation
treated bodies in uncompilable modules as executable. The new check finds
a repeated explicit name within a single signature or keyword list. Separate
calls, unpacking, positional values, and possible runtime collisions do not
prove this violation.

The existing source attestation checks the revision format, file extent,
projection, SHA-256 and Git blob hash. The caller owns the sealed snapshot
and revision binding. The verifier reconstructs the AST and requires a
separate CPython compilation diagnostic on the original UTF-8 text, with
the matching error type, name, line and byte column. No submitted code
object is invoked. Compilation runs only after the existing AST bound and
a 64 KiB source cap. The certificate records the interpreter and version,
source identity, both lines, obligation and module compilation assumption.
It establishes a compilation failure on that interpreter, including in a
dead branch. It cannot establish that an application imports the file,
the severity of an incident or a correct edit. Unverified duplicate
candidates halt body reasoning for that module. Only the first candidate
is checked. Encoding declarations are conservatively unsupported.

## Exposed historical development corpus

[Revision and blob manifest](python-binding-development.json). Selection used
public histories for two related Python compiler diagnostics. This is a
deliberately enriched development set with no blind holdout. Each source
blob was processed separately. The analyzer received neither its pair nor
expected outcomes. The direct run used the upstream identity. For indexed
replay, each exact blob occupied its original path in an otherwise empty
disposable Git tree. The replay used its own commit, persistent index,
sealed pin, normal repository investigation and answer composer. These
replays do not cover full upstream trees.

| Source and subsequent revision | CPython 3.14.10 observation | Direct / indexed |
|---|---|---|
| [macdetect parent](https://github.com/airballking/macdetect/blob/e74d3dec1828011ea87eb775e2bee8528e34ae62/pymacdetect/scripts/setup.py#L41-L51) · [later](https://github.com/airballking/macdetect/blob/1c03e1e5f5be1e0d37314828db7b79e9a7fa8da2/pymacdetect/scripts/setup.py) | Repeated keyword, lines 41 and 51 | Verified / verified |
| [pybotics parent](https://github.com/engnadeau/pybotics/blob/9a9d68c60e03cbd2626f797872100667feedc4e6/clean_readme.py#L4) · [later](https://github.com/engnadeau/pybotics/blob/7a61c9beef3c8a72060a0a4d2bdc54eda3d32ba7/clean_readme.py) | Repeated parameter, line 4 | Verified / verified |
| [half-car parent](https://github.com/nrsyed/half-car/blob/438bd160c8d937c13769e296e14a6c3146d3389a/halfcar/car.py#L14) · [later](https://github.com/nrsyed/half-car/blob/9fdf629af45bac28e4522344210150630df735e3/halfcar/car.py) | Repeated constructor parameter, line 14 | Verified / verified |
| [Ivy parent](https://github.com/unifyai/ivy/blob/7cb2d6de3dd15d1d7e335e46282f9830e9168e33/ivy_tests/test_ivy/test_functional/test_experimental/test_core/test_creation.py#L49-L51) · [later](https://github.com/unifyai/ivy/blob/bd4a4ce3b9ec51e533ddbf023d51f29b6f26200a/ivy_tests/test_ivy/test_functional/test_experimental/test_core/test_creation.py) | Repeated keyword, lines 49 and 51 | Verified / no dispatch for this test file |
| [Ambari parent](https://github.com/timmyraynor/ansible-ambari-config-module/blob/f274a20e7eb6e27fe50b0e99a5e836d7d43721e6/ambari_cluster_config.py#L114) · [later](https://github.com/timmyraynor/ansible-ambari-config-module/blob/5be55be6529ce900a3d9887117f400e0466466cd/ambari_cluster_config.py#L114) | Both revisions repeat a keyword at line 114 | Both abstain at the encoding declaration guard |

The first four subsequent files compile. The fifth still fails and is
excluded from clean controls. Before the change none of the ten direct
analyses confirmed a defect. Afterward, across six failing files and four
compiling controls, direct analysis confirmed 4/6 and indexed replay 3/6.
Observed precision was 4/4 and 3/3 respectively, with zero false confirmations
and no conditional matches. Six direct and seven indexed results abstained.
Counting unique parent defects alone gives 4/5 and 3/5. The line and blob
matched in every confirmation. The compiler is also the validation oracle,
so these ratios measure integration on this narrow construct. They do not
estimate general functional accuracy. No repair was verified. Direct hashes
matched 10/10. Indexed verification covered 8/10, with both Ivy files
undispatched. Instrumented inference entry points recorded zero calls.

Local evidence under `artifacts/architecture-check/` includes
`language-before.json` and `extra.json` (baseline), `language.json`,
`replay.json`, `binding-summary.json`, and `semantic-chat.png`.
The browser exercised a separate synthetic two-line duplicate parameter,
local sign-in, selection, question, follow-up, evidence expansion and
reopening after reload. The service used SQLite, a disposable checkout,
local snapshot substitution and the real dispatcher. Redis was unavailable.
With preview disabled chat reviewed saved findings. The investigation
path requires a non-production environment and an enabled preview flag.

## Research decisions

* [Design by Contract](https://www.eiffel.org/doc/eiffel/Design_by_Contract_and_Assertions),
  [Hoare logic](https://ora.ox.ac.uk/objects/uuid%3Afd8af012-6a80-49e1-957d-f440a0029c43),
  [Dafny](https://dafny.org/dafny/OnlineTutorial/guide),
  [Why3](https://www.why3.org/doc/vcgen.html), [Boogie](https://boogie-docs.readthedocs.io/)
  and [Frama-C WP](https://www.frama-c.com/fc-plugins/wp.html) distinguish
  entry assumptions, path conditions and checked outcomes. The new proof
  has an explicit language obligation at module compilation. For a runtime
  claim the path to the operation must also satisfy the entry precondition.
  A test assertion or documented result can constrain an exact call only
  when bound to the same definition, revision, state and input.
* [Python typing](https://docs.python.org/3/library/typing.html),
  [LiquidHaskell](https://ucsd-progsys.github.io/liquidhaskell/) and
  [Daikon](https://plse.cs.washington.edu/daikon/) motivate separating
  enforced refinements from annotations and inferred invariants. Caller
  expectations, SQL constraints and class or protocol invariants require
  explicit linkage to the active API, schema and state. No such linkage
  was proved for the LCM zero input.
* [Abstract interpretation](https://www.di.ens.fr/~cousot/COUSOTpapers/POPL77.shtml),
  [octagons](https://mine.perso.lip6.fr/publi/article-mine-HOSC06.pdf),
  [predicate refinement](https://www.cs.cmu.edu/~modelcheck/onr/pubs/abstraction03clarke.pdf)
  and [Z3](https://z3prover.github.io/papers/programmingz3.html) can bound
  indices and correlated differences. A pivot proof also needs row alias
  identity, simultaneous updates, loop state and a valid input matrix.
  Numeric ranges alone cannot validate it. No general matrix or loop
  proof was added. [CrossHair](https://crosshair.readthedocs.io/en/latest/how_does_it_work.html)
  and [KLEE](https://klee-se.org/docs/coreutils-experiments/) have execution
  requirements outside this passive-source boundary.
* [Infer](https://fbinfer.com/docs/infer-workflow/) and
  [CodeQL](https://codeql.github.com/docs/writing-codeql-queries/about-data-flow-analysis/)
  motivate reusing scoped dependency relations. On oversized inventories
  the scheduler now prioritizes up to four recorded incoming paths from
  the endpoints of both language queues, replacing a fixed lexical hint.
  It still samples the remaining inventory. Dependency hints never admit
  findings. A durable frontier and incremental semantic summaries would
  need invalidation on revision, policy, interpreter and dependent fact
  changes. They are not implemented. The 101-file regression still
  dispatches 72 and explicitly reports the limit.
* [Fault localization](https://ink.library.smu.edu.sg/sis_research/2020/)
  and [Angelix](https://github.com/msv-lab/angelix) separate ranking a site
  from validating a repair. No failing and passing target execution spectra
  were collected. [BugsInPy](https://github.com/soarsmu/BugsInPy) offers
  historical Python subjects. [Defects4J](https://github.com/rjust/defects4j)
  supplies useful pairing methodology but targets Java. Neither framework
  was installed or run.

## Verification policy

[OSV output semantics](https://google.github.io/osv-scanner/output/) assign
exit 128 to missing package inventory. It may reflect unsupported discovery.
The adapter now reports `NO_PACKAGES_FOUND` separately from an unexpected
process error. The required check still fails and conveys that reason.
Successful parse with no findings, successful parse with findings,
invalid output, unavailable tooling, incomplete coverage and failed
execution are distinct. A validated non-applicability policy would require
independent inventory evidence. No such waiver was added. Check 9 still
requires detector replay or human review when only snippet removal is
known. The separate host lifecycle rerun rejected the patch at check 10
with the new reason, after sandbox acquisition failed.

## Qualification evidence

The active branch is main. The SHA-256 of the sorted local source-hash
map is `42887d431416fa61aea455d74a539f5485ca2b0dfdf1cd433cf62d4c33544b7b`.
It covers 965 Python, TypeScript, JavaScript and CSS files in backend
application/tests and frontend source/tests. It is a reproducibility aid,
not a CI overlay or release identity. The map is stored locally in
`artifacts/architecture-check/semantic-source-hashes.json`.

The first eight new binding checks went from three failures to eight
passes. The focused set including dependency scheduling, no-inventory
reporting and the 101-file case passed 11. The disposable PostgreSQL
selection passed 45 including mixed-storage tests. No native Linux job
or hosted Windows candidate was dispatched.

The first full host run (`semantic-full.xml`) had 3,709 passes, 25 failures
and 57 skips. Restoring the legacy unexpected-exit diagnostic while keeping
the new reason corrected an adapter compatibility regression. The Git
fixture ignored a failed initialization (exit 128) when run after adapter
tests. Isolated Git environment and checked subprocess calls fixed setup.
The same ordered selection passed 154 with two skips (`semantic-fixed.xml`).
The production preflight returned exit 2, PRODUCTION_CONFIGURATION_REQUIRED.

The deterministic runtime still has development compatibility adapters.
Settings, the router, admission, embedding adapters, specialist verifier,
patch workflow and retrieval have deterministic branches. The measured
inference count covers instrumented paths only. The live preview, adapter
inventory and local tests cannot certify every production entry point.
PostgreSQL persists the graph and index. Optional vector adapters remain
for compatibility. The deterministic retrieval path requires no pgvector.

The final complete host run (`semantic-final.xml`) took 1,045.51 seconds.
**3,714 passed, 20 failed, 57 skipped.** The failing module and test name
pairs match all 20 previously outstanding cases. These comprise 15 phase 5
security workflow tests, three phase 5 delivery release tests and two
end-to-end patch tests. No adapter or branch metadata failure recurred.
The opt-in host lifecycle test (`binding-host.xml`) is separate.
No qualification or deployment approval follows from this result.
