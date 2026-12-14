# Historical causal reasoning pilot

`v1.json` freezes three upstream application defects and their matching fixed revisions. The linked Humanize changes provide the independent ground truth. Each case supplies the defect-bearing file, the responsible function and the affected source range. The evaluator uses the entire file at each revision.

Provision the Git objects once. From `backend`, run the following in PowerShell using the backend environment. The first two commands create and populate a bare local repository. The final command reads local Git objects and uses a temporary index database.

```powershell
$causalManifest = Get-Content evaluation_data/causal_history/v1.json -Raw | ConvertFrom-Json
$causalFixture = Join-Path $env:TEMP ('repolens-causal-history-' + [guid]::NewGuid().ToString('N'))
git init --bare $causalFixture
$causalRevisions = @($causalManifest.cases | ForEach-Object { $_.before; $_.fixed })
git -C $causalFixture fetch --no-tags --depth=1 $causalManifest.repository @causalRevisions
python -m app.benchmarks.causal_history $causalFixture
```

For the separately selected Click holdouts, read `holdout-v1.json` in the first command and pass `--manifest evaluation_data/causal_history/holdout-v1.json` to the evaluator. Evaluate each manifest against its own provisioned Git objects. Each revision gets its own temporary index catalog. The expected cause and source range are used only after investigation.

The evaluator scores supported claims inside the annotated line range. A cause match requires the annotated function and causal classification. Claims at other sites are counted separately because the pilot lacks ground truth for them. An abstention is a revision with zero supported claims or disprovals in the scored range. An abstention on a buggy revision also counts as a missed detection. Precision is undefined if the engine submits zero scored claims. Wall time covers the investigation after indexing.

The initial P0.2 run attested all six files and abstained on all six revisions. The scope and results of the P0.3 rerun are in the [causal accuracy qualification report](../../../docs/P03_CAUSAL_QUALIFICATION.md).
