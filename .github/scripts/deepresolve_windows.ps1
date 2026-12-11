$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'The Windows qualifier requires a disposable GitHub-hosted runner'
}

$bundle = Join-Path $env:RUNNER_TEMP 'deepresolve-windows-evidence'
$scratch = Join-Path $env:RUNNER_TEMP 'deepresolve-windows-private'
$backend = Join-Path $env:GITHUB_WORKSPACE 'backend'
$python = Join-Path $backend '.venv/Scripts/python.exe'
$account = 'repolens-qualifier'
$rule = 'RepoLens isolated Windows candidate'
$password = ConvertTo-SecureString ('Aa4!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
$system = $env:SystemRoot
$cert = Join-Path $env:RUNNER_TEMP 'deepresolve-recipient.pem'
$openssl = Join-Path $env:ProgramFiles 'Git/usr/bin/openssl.exe'
$testPath = "$system\System32;" + (Split-Path -Parent (Get-Command git.exe).Source)
$outbound = ([System.Net.Dns]::GetHostAddresses('github.com') | Where-Object {$_.AddressFamily -eq 'InterNetwork'} | Select-Object -First 1).IPAddressToString
if (-not $outbound) { throw 'Cannot establish the qualification network control' }
New-Item -ItemType Directory -Path $scratch | Out-Null

function Invoke-IsolatedPython($Log, $Seconds, [string[]] $Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new($python)
    $start.UseShellExecute = $false
    $start.UserName = $account
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $password
    $start.LoadUserProfile = $true
    $start.CreateNoWindow = $true
    $start.WorkingDirectory = $backend
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Environment.Clear()
    foreach ($entry in @{
        SystemRoot = $system; WINDIR = $system; COMSPEC = "$system\System32\cmd.exe";
        TEMP = $scratch; TMP = $scratch; USERPROFILE = $scratch; PATH = $testPath;
        # The existing legacy tests exercise their scripted mocks in HYBRID.
        TESTING = 'true'; ENVIRONMENT = 'development'; AI_EXECUTION_MODE = 'HYBRID';
        LOCAL_LLM_ENABLED = 'false'; LOCAL_EMBEDDING_ENABLED = 'false'; GIT_TERMINAL_PROMPT = '0';
        GITHUB_DELIVERY_ENABLED = 'false'; GITHUB_PR_REVIEW_WRITE_ENABLED = 'false';
        PYTHONIOENCODING = 'utf-8'; SYSTEMDRIVE = $env:SystemDrive
    }.GetEnumerator()) { $start.Environment[$entry.Key] = $entry.Value }
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($Seconds * 1000)) {
            $process.Kill($true)
            throw "Windows qualification exceeded its $Seconds second limit"
        }
        Set-Content -LiteralPath (Join-Path $scratch $Log) -Encoding utf8NoBOM -Value @($stdout.Result, $stderr.Result)
        return $process.ExitCode
    } finally { $process.Dispose() }
}

try {
    $local = New-LocalUser -Name $account -Password $password
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $local
    $sid = $local.SID.Value
    foreach ($path in @($backend, $scratch)) {
        icacls.exe $path /grant "*$($sid):(OI)(CI)M" /Q | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot confine the test account to its working directories' }
    }

    # Grant the disposable account the exact privilege the reparse tests need.
    $policy = Join-Path $env:RUNNER_TEMP 'repolens-user-rights.inf'
    secedit.exe /export /cfg $policy /areas USER_RIGHTS | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot read runner user rights' }
    $text = Get-Content -LiteralPath $policy -Raw
    $line = '(?m)^SeCreateSymbolicLinkPrivilege\s*=\s*([^\r\n]*)'
    if ($text -match $line) {
        $text = $text -replace $line, "SeCreateSymbolicLinkPrivilege = $($Matches[1]),*$sid"
    } else {
        $text = $text -replace '\[Privilege Rights\]', "[Privilege Rights]`r`nSeCreateSymbolicLinkPrivilege = *$sid"
    }
    Set-Content -LiteralPath $policy -Value $text -Encoding Unicode
    secedit.exe /configure /db (Join-Path $env:RUNNER_TEMP 'repolens-user-rights.sdb') /cfg $policy /areas USER_RIGHTS | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot provision the symbolic-link test privilege' }

    $probe = @'
import socket, sys
try:
    with socket.create_connection((sys.argv[1], 443), timeout=3):
        pass
except OSError:
    sys.exit(42)
'@
    $canary = @('-I', '-S', '-c', $probe, $outbound)
    if ((Invoke-IsolatedPython 'network-before.log' 12 $canary) -ne 0) { throw 'Unblocked test account cannot reach the control endpoint' }
    New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Block -Profile Any -LocalUser "D:(A;;CC;;;$sid)" | Out-Null
    if ((Invoke-IsolatedPython 'network-blocked.log' 12 $canary) -ne 42) { throw 'Outbound isolation control failed' }
    Write-Host 'Verified credential-free test account and blocked outbound TCP control.'

    $migration = Invoke-IsolatedPython 'migration.log' 120 @('-m', 'alembic', 'upgrade', 'head')
    if ($migration -ne 0) { throw 'Windows candidate migrations failed' }
    $junit = Join-Path $scratch 'windows.xml'
    $tests = @('tests/test_phase4_observability_release_gate.py', 'tests/test_observability.py',
        'tests/test_cold_imports.py', 'tests/test_a2a_protocol.py',
        'tests/test_manifest_builder.py::test_manifest_skips_symlink_file_without_reading_external_target',
        'tests/test_agent_security_harness.py::test_corpus_loader_rejects_linked_case_file',
        'tests/test_agent_tool_remediation.py::test_post_registration_symlink_swap_fails_closed',
        'tests/test_agent_tool_remediation.py::test_directory_junction_escape_fails_closed')
    $status = Invoke-IsolatedPython 'windows.log' 500 (@('-m', 'pytest', '-q', "--junitxml=$junit") + $tests)
    [xml] $report = Get-Content -Raw -LiteralPath $junit
    $cases = $report.SelectNodes('//testcase')
    $failed = $report.SelectNodes('//testcase/failure|//testcase/error').Count
    $skipped = $report.SelectNodes('//testcase/skipped').Count
    $summary = [ordered]@{os='GitHub-hosted Windows'; executed=$cases.Count; passed=$cases.Count-$failed-$skipped;
        failed=$failed; skipped=$skipped; outbound_control='blocked'}
    $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $bundle 'windows-summary.json')
    Write-Host ($summary | ConvertTo-Json -Compress)
    if ($status -ne 0 -or $cases.Count -eq 0 -or $failed -ne 0 -or $skipped -ne 0) { throw 'Mandatory Windows qualification failed or skipped tests' }
} finally {
    Remove-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue
    Remove-LocalUser -Name $account -ErrorAction SilentlyContinue
    $reports = @('network-before.log', 'network-blocked.log', 'migration.log', 'windows.log', 'windows.xml' |
        Where-Object { Test-Path -LiteralPath (Join-Path $scratch $_) -PathType Leaf })
    if ($reports.Count -gt 0) {
        foreach ($name in $reports) {
            $item = Get-Item -LiteralPath (Join-Path $scratch $name)
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or $item.Length -gt 16MB) { throw 'Unsafe Windows report' }
        }
        $archive = Join-Path $env:RUNNER_TEMP 'deepresolve-windows-reports.tar.gz'
        tar.exe -C $scratch -czf $archive @reports
        if ($LASTEXITCODE) { throw 'Cannot bundle Windows qualification reports' }
        & $openssl cms -encrypt -aes256 -binary -outform DER -in $archive `
            -out (Join-Path $bundle 'windows-reports.tar.gz.cms') $cert
        if ($LASTEXITCODE) { throw 'Cannot encrypt Windows qualification reports' }
    }
}
