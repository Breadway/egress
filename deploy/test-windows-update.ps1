# End-to-end install and update on a real Windows machine. CI only: it installs
# egress, WireGuard and scheduled tasks on the machine that runs it.
$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\egress'
$work = Join-Path $env:RUNNER_TEMP 'egress-e2e'
New-Item -ItemType Directory -Force $work, $root | Out-Null
# Keep the runner's network out of the shared block feed.
Set-Content (Join-Path $root 'split-no-report') 'ci'

function Build($version, $public) {
    $out = Join-Path $work "egress-$version.exe"
    go build -tags delivery -ldflags "-X egress/internal/core.BuildVersion=$version -X egress/internal/update.PublicKey=$public" -o $out . | Out-Host
    if ($LASTEXITCODE) { throw "build $version failed" }
    $out
}
function Supervisors { @(Get-CimInstance Win32_Process -Filter "Name='egress.exe'" | Where-Object { $_.CommandLine -match '\ssupervise(\s|$)' }) }
function Show {
    Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'egress' } | Format-Table ProcessId, ParentProcessId, CreationDate, CommandLine -AutoSize -Wrap | Out-Host
    Get-ScheduledTask -TaskName 'egress*' | Get-ScheduledTaskInfo | Format-Table TaskName, LastRunTime, LastTaskResult -AutoSize | Out-Host
    Get-ChildItem $root | Format-Table Name, Length, LastWriteTime -AutoSize | Out-Host
    Get-Content (Join-Path $root 'update-state.json') -ErrorAction SilentlyContinue | Out-Host
}
function Check($what, $ok) {
    if ($ok) { Write-Host "ok   $what" } else { Write-Host "FAIL $what"; $script:failed = $true }
}

$key = Join-Path $work 'test.key'
$public = ((go run . update-keygen --out $key) -match '^public key:') -replace '^public key:\s*', ''
$a = Build '9.0.1' $public
$b = Build '9.0.2' $public

Write-Host '== install'
& $a install --split --debug 2>&1 | Out-Host
$installed = Join-Path $root 'egress.exe'
Check 'first install succeeds' ($LASTEXITCODE -eq 0)
Check 'installed version is 9.0.1' ((& $installed version) -match '9\.0\.1')
Check 'one supervisor' ((Supervisors).Count -eq 1)
$before = (Supervisors | Select-Object -First 1).ProcessId
Show

Write-Host '== update'
$served = Join-Path $work 'served'
go run . update-sign --key-file $key --binary $b --os windows --arch amd64 --version 9.0.2 --out $served
Push-Location updateserver; go build -o "$work\updateserver.exe" .; Pop-Location
$server = Start-Process "$work\updateserver.exe" -ArgumentList '--listen', '127.0.0.1:8099', '--dir', $served -PassThru -NoNewWindow
Start-Sleep 2
& $installed update --apply --base http://127.0.0.1:8099 2>&1 | Out-Host
$deadline = (Get-Date).AddMinutes(6)
do {
    Start-Sleep 5
    $state = Get-Content (Join-Path $root 'update-state.json') -Raw -ErrorAction SilentlyContinue
    $applying = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'update-apply|\sinstall\s' -and $_.Name -match 'egress' }
} until ((Get-Date) -gt $deadline -or ($state -and -not $applying))
Show
Check 'installed version is 9.0.2' ((& $installed version) -match '9\.0\.2')
Check 'the applied release is recorded' ($state -match '"manifest_sha":"[0-9a-f]{64}"')
Check 'no failed release is recorded' ($state -notmatch 'failed_sha')
$now = Supervisors
Check 'one supervisor after the update' ($now.Count -eq 1)
Check 'the old supervisor is gone' ($now.ProcessId -notcontains $before)
$marker = Get-Content (Join-Path $root 'egress-ready') -ErrorAction SilentlyContinue
Check 'the readiness marker names it' ($marker -and $now.ProcessId -contains [int]$marker)
Check 'the task is enabled' ((Get-ScheduledTask egress).State -ne 'Disabled')
Check 'the resolver answers' ([bool](Resolve-DnsName example.com -Server 127.0.0.1 -Type A -ErrorAction SilentlyContinue))
Get-Content (Join-Path $root 'egress.log') -Tail 60 -ErrorAction SilentlyContinue | Out-Host

Write-Host '== stop'
schtasks /end /tn egress | Out-Host
Start-Sleep 3
Write-Host "supervisors left after schtasks /end: $((Supervisors).Count)"
& $installed remove 2>&1 | Out-Host
Check 'no supervisor after remove' ((Supervisors).Count -eq 0)
Stop-Process $server -Force -ErrorAction SilentlyContinue
if ($failed) { exit 1 }
exit 0
