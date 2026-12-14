# Receiver replay and durable investigation

Local development evidence on unpublished main based on `40c544b46084821fa61d470fd8d784d7bad56e04`.
The [previous runtime investigation](RUNTIME_INVESTIGATION.md) is the baseline.
The five pairs are exposed development inputs. The frozen nine-case release
benchmark remains separate. No production deployment or hosted qualification.

## What changed in the five development pairs

Each side used an independently indexed, single-file Git snapshot made from
the corresponding upstream blob. The bytes were checked against the Git
object ID before pinning. The temporary commits differ from upstream commits.
The analysis consumed one snapshot at a time. No target module was imported.

| Earlier / later revision | Before | Earlier revision now | Remaining boundary |
| --- | --- | --- | --- |
| Maximum Fenwick tree 0465a5f / 875082a | Unknown, method scope | Verified static output violation | The primitive path engine still rejects individual method anchors. Receiver replay supplies the separate proof. |
| Combinations 4151a13 / 050b2a6 | Unknown, function entry | Unknown | Five arguments, annotated mutable lists, append, slice and pop. The earlier docstring itself specifies recursion failure for negative input. A depth limit cannot contradict it. |
| Boyer–Moore 351805c / 681929d | Unknown, method scope | Unknown | String receivers, derived lengths and evolving search positions lack an admitted call sequence in this verifier. |
| LCM d9027b0 / 4aca14b | Conditional | Conditional | A replayable path alone does not establish a supported input domain and the helper binding. |
| Polynomial interpolation 7a924bb / 4419a02 | Unknown, suffix binding | Unknown | Isolating comprehension variables removed the suffix blocker. Four global-binding rejections and seven skipped anchors remain. Two guard proofs cover individual operations. |

All five later revisions returned unknown. Across the ten snapshots there
was one confirmation, one conditional and eight unknowns. Ten files verified,
zero observed attempts at the instrumented inference entry points, 1.053 s
total measured investigation time excluding fixture construction. No
inference about unseen accuracy follows from these results.

## Reproducible evidence

The [earlier class examples and constructor](https://github.com/TheAlgorithms/Python/blob/0465a5f6e47a1b6e743e4ef61283bb2159d5c892/data_structures/binary_tree/maximum_fenwick_tree.py#L29-L51)
provide the size and value. The [point update and half-open query](https://github.com/TheAlgorithms/Python/blob/0465a5f6e47a1b6e743e4ef61283bb2159d5c892/data_structures/binary_tree/maximum_fenwick_tree.py#L67-L108)
specify the operation. Construct size 6, set each index from 0 through 5
to 1, query [0, 6). Overwriting the entire domain makes the expected
maximum 1 independent of initial contents. Line 84 includes the index in a
maximum and writes 5 at index 5. Line 103 reads 5 and line 108 returns it.
The [later source](https://github.com/TheAlgorithms/Python/blob/875082adbcc8a197fe98e948df57194ee8a78e6d/data_structures/binary_tree/maximum_fenwick_tree.py#L101-L147)
returns 1 on the same sequence. Replay used 734 and 549 steps respectively,
both at peak call depth 2. The later source supplied no inputs to the earlier
investigation. This is a public method contract counterexample. Incident
occurrence, severity and a verified generated patch remain unestablished.

The detector supplies a syntactic hint. Admission reparses the attested
bytes, checks that Python can compile them without executing the code,
derives the contracts and inputs again, and compares a plain array oracle
with a fresh replay. The oracle is independent of the implementation's
arithmetic. Discovery and validation share the small execution kernel.
There is no second independent Python interpreter. Trusted fixture comparisons
check aliases, separate objects, recursion, frame restoration and exceptions.
The limited documentation grammar can neither interpret all prose nor
guarantee detection of every contradictory specification.

The implementation borrows environment and store separation from
[Abstracting Abstract Machines](https://arxiv.org/abs/1007.4446), matched
returns from [pushdown analysis](https://arxiv.org/abs/1007.4268), and
explicit storage identity from [Clang RegionStore](https://clang.llvm.org/docs/analyzer/developer-docs/RegionStore.html).
It uses concrete bounded calls, with at most 12 frames, 4,096 steps per
trial, 128 while iterations, three comprehension generators and eight
distinct documented seeds. Depth exhaustion, unsupported calls, dynamic
classes and ambiguous dispatch provide no proof. General fixed points and
persistent interprocedural summaries remain outside this capability.

## Job and chat behavior

An explicit whole-repository critical review in development preview
requests automatic continuation. The worker submits a linked job while
committing a successful batch. Requests retain their owner, chat, turn,
revision and frontier. A maximum of 34 jobs, 72 files per batch and the
existing 2,400-entry inventory limit apply. An interrupted active batch
can require replay. Only successful batches persist the cursor. Cancellation,
policy refusal, changed inventory and lack of progress can leave work pending.
The projection deduplicates supported hypotheses and shows bounded evidence.
Dependency and disproof summaries merge across batches within the existing
display limits. Individual jobs retain the underlying records.
No per-file exactly-once guarantee or automatic cross-revision reuse.

The 101-file case dispatched 72 then 29 files after a single turn. A
follow-up no longer repeats the last batch. Manual continuation still works.
The historical API test used a local authenticated test client, PostgreSQL,
a substituted checkout provider, persistent index, durable dispatcher,
real interpretation and five chat turns per revision. The explanation
identifies the observed last write and read. It does not assert that
every observed read causes the output. Production remains disabled.

## Offline scanner prerequisites

The two FastAPI fixtures now include their resolved direct package version.
The positive storage fixture uses a real path validator and the authentication
fixture contains a hash verifier. Both record the packages they use.
The fixtures exercise review and delivery logic against a mock remote.
Passing scanner checks does not certify these examples as production implementations.
An absent inventory or database still prevents verification.

For a fresh operator-controlled cache use a new empty destination name.
The example chooses a 24-hour age limit for this local experiment.

```powershell
backend\.venv\Scripts\python.exe scripts/osv_cache.py artifacts/osv-current --download --max-age-hours 24
backend\.venv\Scripts\python.exe scripts/osv_cache.py artifacts/osv-current --max-age-hours 24
$env:OSV_OFFLINE_CACHE_DIR = (Resolve-Path artifacts/osv-current).Path
$env:SCANNER_OFFLINE = 'true'
```

Provisioning verifies the HTTPS response length and storage checksum,
then records SHA-256, object generation, date and ZIP entry count. Offline
validation checks freshness, CRC and the recorded digest. Keep the manifest
under separate trusted custody for independent provenance. These checks
alone do not constitute a signed advisory feed or enforce production policy.

## Inference call-site inventory

These are the 33 entries in the earlier syntax inventory under `backend/app`.
The table distinguishes direct guards, indirect protection and non-runtime
calls. It is a source review, with dynamic evidence limited to exercised paths.

| Locations | Entries | Deterministic behavior |
| --- | ---: | --- |
| agents/architecture.py 214 | 1 | Cloud-required admission is restricted in llm/admission.py 162–168. |
| agents/bug.py 294, security.py 232, investigator.py 347, verifier.py 1099 | 4 | Earlier deterministic branches at 75, 39, 225 and 915 supply results or abstain. |
| agents/revision.py 242 | 1 | Revision requires material targets. The router refuses inference. No independent local revision generator is established here. |
| analysis/chainbrain_explanations.py 108, reviewer.py 400 | 2 | Mode checks at 57 and 341 choose deterministic behavior. |
| cli/adaptive_runtime_benchmark.py 160–162, whole_engine_benchmark.py 1057–1059 | 6 | Ed25519 test key generation. No inference call. |
| context/runtime.py 336 | 2 | One physical call counted twice through nested scopes. Provider cleared at 264. |
| retrieval/service.py 290, 550 | 2 | Provider and reranker disabled at 118 and 144. |
| llm/cache.py 270 | 1 | Semantic caching is downstream of the router. The cache helper itself accepts injected providers and lacks its own mode gate. |
| llm/gateway.py 351, 355 and router.py 434, 444, 496 | 5 | Public generation entry points reject deterministic execution before provider selection. Private helpers are not independent policy boundaries. |
| llm/langchain_adapter.py 232 | 1 | Delegates to the router. |
| patching/agent.py 129, planning/agent.py 171 | 2 | Local patch and plan builders at 104 and 134. |
| patching/critic.py 190, research/agent.py 122 | 2 | Automatic criticism and external research fail closed without qualified alternatives. |
| evaluation/runner.py 104, campaign/local_smoke.py 53, improvement/optimizer.py 390, security/runner.py 104 | 4 | Evaluation paths. Default retrieval evaluation uses a deterministic mock. Smoke and optimizer paths cannot establish production independence. |

The observed trials used no pgvector feature. PostgreSQL remains supported.
The offline selection blocked common model imports and audited Python network
events, with the standard Windows event-loop socket pair allowed. It cannot
certify all native code, subprocesses, optional workflows or external isolation.

## Local qualification evidence

The paths below are relative to the ignored `artifacts/architecture-check`
directory. Digests cover the selected 969-file source inventory, not a Git
tree or a published candidate.

* `stable-full.xml` recorded 3,781 passed, zero failed, 57 skipped and one
  legacy A2A telemetry deprecation warning in 1,035.49 seconds. All 20
  failure identities from `runtime-full.xml` passed. The first retry had
  two fixture introspection failures from editing the source during pytest.
  The stable run used unchanged sources throughout. Its inventory SHA-256
  was `b895cd02935bac13986a762ba012403dcc2f282c4ed9e22571bc7450a1af0d39`.
* The sole subsequent source change was the opt-in remediation fixture,
  skipped by the default suite. Its original standard-library-only snapshot
  returned NO_PACKAGES_FOUND at check 10. Decorating the patch target
  directly made the rewrite unsupported. The final fixture preserves
  the original service, adds a separate FastAPI endpoint that awaits it
  and records the resolved package. `service-lifecycle.xml` passed with
  the blocking-call patch and mutable-default revision still requiring
  human review. Neither unsupported case gained production permission.
  Final inventory SHA-256 in `qualified-source-hashes.json` is
  `8c0625649946aba3569307e514a720e0a281e20e564cce3809a4b299e1820b7b`.
* `integrated-chat.xml` passed 61 tests. `postgres-combined.log` passed three
  continuation and merge checks. `postgres-dialog.log` passed both pinned
  conversations. The 10 opt-in database checks passed in stages. Six
  integration checks passed in `postgres-extra.log`, three checkpoint
  checks in `postgres-recheck.log` after loading two hash-locked optional
  packages into a disposable directory, and one signed scan in
  `postgres-signed.log` after a sandbox file permission error. The latter
  uses the test provider and does not qualify a live worker.
* `qualified-index.json`, `transition.json`, `dialog-0465a5f.json` and
  `dialog-875082a.json` record the separate index, state and conversation
  trials. The offline selection in `offline-integrated.xml` passed 80 with
  zero observed application socket attempts. Two cache utility tests passed.
* `local-latency.json` measured the 512-file authenticated SQLite fixture
  with local Git acquisition and in-process dispatch. Cold, warm,
  incremental and warm parallel runs took 7.448, 5.639, 5.937 and 5.509
  seconds. Peak process RSS was 331,890,688 bytes. No instrumented inference
  attempts occurred. The timings do not measure browser latency or recall.
* Dependency checks and Git whitespace checks passed. The production release
  preflight exited 2 with PRODUCTION_CONFIGURATION_REQUIRED. Native Z3,
  platform-specific isolation, real external acquisition, hosted qualification,
  and a production restore drill remain unverified. No frozen benchmark,
  automatic approval, promotion or remote write occurred.
