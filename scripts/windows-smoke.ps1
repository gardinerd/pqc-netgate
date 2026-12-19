# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
#
# Try the Windows interceptor on this machine.
#
# It builds the binary, stages the WinDivert files beside it, starts the
# daemon in the background, makes a few TLS connections, prints what the
# daemon saw, then kills the daemon, and later freezes a second one, and checks
# both times that traffic keeps flowing. The same is checked for QUIC, which
# is what HTTP/3 runs over. It needs an elevated PowerShell,
# because the daemon opens a kernel driver.
#
# Usage, from the repository root, in an Administrator PowerShell:
#   pwsh -File .\scripts\windows-smoke.ps1
#   pwsh -File .\scripts\windows-smoke.ps1 -Hosts example.com,pq.cloudflareresearch.com
[CmdletBinding()]
param(
    [string[]]$Hosts = @("pq.cloudflareresearch.com", "example.com", "www.microsoft.com"),
    [string]$QuicHost = "cloudflare-quic.com",
    [int]$StartupSeconds = 15
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

function Say($text) { Write-Host ""; Write-Host "== $text" -ForegroundColor Cyan }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "this needs an elevated PowerShell: the daemon opens the WinDivert driver"
}

$dist = Join-Path $Root "dist"
$exe = Join-Path $dist "pqc-netgate.exe"
$data = Join-Path $env:TEMP "pqc-netgate-smoke"
$state = Join-Path $data "state"
$socket = Join-Path $data "control.sock"
$log = Join-Path $data "daemon.log"
$err = Join-Path $data "daemon.err"

Say "building the binary"
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go was not found on the path. Install Go 1.24 or later."
}
New-Item -ItemType Directory -Force -Path $dist | Out-Null
& go build -o $exe ./cmd/pqc-netgate
if ($LASTEXITCODE -ne 0) { throw "the build failed" }
Write-Host "built $exe"

Say "staging the WinDivert files beside the binary"
if (-not ((Test-Path (Join-Path $dist "WinDivert.dll")) -and (Test-Path (Join-Path $dist "WinDivert64.sys")))) {
    & (Join-Path $Root "packaging\windows\windivert\fetch.ps1") -Staging $dist
}
foreach ($name in @("WinDivert.dll", "WinDivert64.sys")) {
    if (-not (Test-Path (Join-Path $dist $name))) { throw "$name is missing from $dist" }
}
Write-Host "WinDivert.dll and WinDivert64.sys are in $dist"

if (Test-Path $data) { Remove-Item -Recurse -Force $data }
New-Item -ItemType Directory -Force -Path $state | Out-Null

function Start-Daemon([string]$Config = (Join-Path $Root 'packaging\policy.toml')) {
    if (Test-Path $socket) { Remove-Item -Force $socket }
    # Start-Process joins the arguments without quoting them, so a path with
    # a space in it (a user name with a space) has to carry its own quotes.
    $arguments = @(
        "daemon", "run",
        "--config", "`"$Config`"",
        "--state-dir", "`"$state`"",
        "--control-socket", "`"$socket`"",
        "--interceptor", "windows",
        "--mode", "ratchet"
    )
    $process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $log -RedirectStandardError $err
    # The handle is read now, so that it is still usable after the process ends.
    $null = $process.Handle
    $script:daemon = $process

    $deadline = (Get-Date).AddSeconds($StartupSeconds)
    while (-not (Test-Path $socket)) {
        if ($process.HasExited) {
            Write-Host (Get-Content $err -Raw)
            throw "the daemon exited with code $($process.ExitCode). Is the driver blocked, or the antivirus holding it?"
        }
        if ((Get-Date) -gt $deadline) { throw "the control socket did not appear within $StartupSeconds seconds" }
        Start-Sleep -Milliseconds 300
    }
    Write-Host "the daemon is running as process $($process.Id)"
}

# Runs the demo client and returns what it said and how it ended. The client
# writes its errors to stderr, which must not stop the script.
function Invoke-Client([string[]]$ClientArgs) {
    $ErrorActionPreference = "Continue"
    $text = (& $tlsdemo client @ClientArgs 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $code = $LASTEXITCODE
    Write-Host $text
    [pscustomobject]@{ Text = $text; Exit = $code }
}

# The QUIC client is given one address of the server, because a pin belongs
# to a name and an address, and a large site answers from several.
function Invoke-Quic([switch]$Classical) {
    $ErrorActionPreference = "Continue"
    $clientArgs = @("client", "${quicIP}:443")
    if ($Classical) { $clientArgs += "classical" }
    $env:QUICDEMO_SERVER_NAME = $QuicHost
    $text = (& $quicdemo @clientArgs 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $code = $LASTEXITCODE
    Remove-Item Env:\QUICDEMO_SERVER_NAME
    Write-Host $text
    [pscustomobject]@{ Text = $text; Exit = $code }
}

$daemon = $null
try {
    Say "starting the daemon (it stops by itself at the end)"
    Start-Daemon
    # The service gives up the privileges it does not use once the driver is
    # open, and says so on its error stream. The daemon's control socket
    # appears before that, so the text is read after the daemon has settled.
    Start-Sleep -Seconds 3
    $privilegeText = if (Test-Path $err) { Get-Content $err -Raw } else { "" }

    Say "doctor"
    & $exe doctor --control-socket $socket

    Say "making TLS connections"
    foreach ($h in $Hosts) {
        & curl.exe -s -o NUL --max-time 15 "https://$h/"
        Write-Host ("  {0,-34} curl exit {1}" -f $h, $LASTEXITCODE)
    }

    # curl on Windows uses Schannel, which offers no post-quantum group. The
    # demonstration client is a Go program that does, so it shows what a
    # hybrid handshake looks like to the daemon.
    Say "making hybrid post-quantum connections with the demo client"
    $tlsdemo = Join-Path $dist "tlsdemo.exe"
    & go build -o $tlsdemo ./demo/tlsdemo
    if ($LASTEXITCODE -ne 0) { throw "the demo client did not build" }
    foreach ($h in $Hosts) {
        & $tlsdemo client "${h}:443"
        Write-Host ("  {0,-34} tlsdemo exit {1}" -f $h, $LASTEXITCODE)
    }
    Start-Sleep -Seconds 2

    # The hybrid handshakes pinned these endpoints, so a client that now offers
    # only a classical key exchange to one of them is a downgrade, and the
    # daemon in ratchet mode refuses it with a TCP reset, so the client fails at
    # once. A client that sits until its eight second timeout was blocked
    # without being told.
    Say "downgrade test: a classical-only client to an endpoint that already did post-quantum"
    $target = $Hosts[0]
    # The client writes its error to stderr, which must not stop the script.
    $ErrorActionPreference = "Continue"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $blockedText = (& $tlsdemo client "${target}:443" classical 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $blockedExit = $LASTEXITCODE
    $timer.Stop()
    $ErrorActionPreference = "Stop"
    $seconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
    Write-Host $blockedText
    Write-Host ("  {0,-34} tlsdemo exit {1}" -f $target, $blockedExit)
    Start-Sleep -Seconds 1

    Say "QUIC: a hybrid handshake with $QuicHost, then a classical-only one"
    $quicdemo = Join-Path $dist "quicdemo.exe"
    Push-Location (Join-Path $Root "demo\quicdemo")
    & go build -o $quicdemo .
    $built = $LASTEXITCODE
    Pop-Location
    if ($built -ne 0) { throw "the QUIC demo client did not build" }
    $quicIP = [Net.Dns]::GetHostAddresses($QuicHost) |
        Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1
    if (-not $quicIP) { throw "$QuicHost has no IPv4 address" }
    $quicPQ = Invoke-Quic
    Start-Sleep -Seconds 2
    $quicDowngrade = Invoke-Quic -Classical
    Start-Sleep -Seconds 1
    $transports = (& $exe report --since 10m --group-by transport --control-socket $socket) -join "`n"
    Write-Host $transports
    $quicSeen = ($quicPQ.Exit -eq 0) -and ($transports -match "(?m)^quic\s+\d+")
    $quicBlocked = $quicSeen -and ($quicDowngrade.Exit -ne 0) -and ($transports -match "(?m)^quic\s+\d+\s+[1-9]")

    Say "stats"
    & $exe stats --control-socket $socket

    Say "report by server name"
    & $exe report --since 10m --group-by sni --control-socket $socket

    Say "report by program"
    $programReport = (& $exe report --since 10m --group-by process --control-socket $socket) -join "`n"
    Write-Host $programReport

    Say "report by posture"
    & $exe report --since 10m --group-by posture --control-socket $socket

    Say "pinned endpoints"
    & $exe ratchet list --control-socket $socket

    $json = & $exe stats --format json --control-socket $socket | ConvertFrom-Json
    Say "result"
    $seen = [int]$json.data.flows_seen -gt 0
    $pq = [int]$json.data.pqc_flows -gt 0
    $blocked = ([int]$json.data.flows_blocked -gt 0) -and ($blockedExit -ne 0)
    function Show-Result($ok, $text) {
        if ($ok) { Write-Host ("PASS  " + $text) -ForegroundColor Green }
        else { Write-Host ("FAIL  " + $text) -ForegroundColor Red }
    }
    Show-Result $seen "the daemon saw handshakes ($($json.data.flows_seen) flows)"
    Show-Result $pq "a hybrid post-quantum handshake was recognised ($($json.data.pqc_flows) flows)"
    Show-Result $blocked "the downgrade to a pinned endpoint was refused ($($json.data.flows_blocked) blocked, client exit $blockedExit)"
    $reset = ($blockedText -match "forcibly closed|connection reset") -and ($seconds -lt 3)
    Show-Result $reset "the refused client was reset at once (failed after $seconds s)"

    # The privileges are taken out after the driver is open, so a daemon that
    # still names the program behind a connection shows that nothing it needs
    # went with them.
    $gaveUp = $privilegeText -match "gave up \d+ privileges"
    $named = $programReport -match "tlsdemo\.exe"
    Show-Result $gaveUp "the service gave up the privileges it does not use"
    Show-Result $named "the program behind a connection is still named after the privileges were removed"

    Show-Result $quicSeen "a QUIC handshake was seen (client exit $($quicPQ.Exit))"
    Show-Result $quicBlocked "the QUIC downgrade to a pinned endpoint was refused (client exit $($quicDowngrade.Exit))"

    # Fail open. The connection that was just refused is made again with the
    # daemon dead. It can only succeed if a daemon that dies, without any
    # chance to clean up, leaves the network working.
    Say "fail-open test: killing the daemon, then making the refused connection again"
    Stop-Process -Id $daemon.Id -Force
    $dead = $daemon.WaitForExit(10000)
    $afterExit = -1
    $curlExit = -1
    $afterQuic = -1
    if ($dead) {
        Write-Host "the daemon (process $($daemon.Id)) is dead"
        $ErrorActionPreference = "Continue"
        $afterText = (& $tlsdemo client "${target}:443" classical 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $afterExit = $LASTEXITCODE
        Write-Host $afterText
        & curl.exe -s -o NUL --max-time 15 "https://$target/"
        $curlExit = $LASTEXITCODE
        Write-Host ("  {0,-34} curl exit {1}" -f $target, $curlExit)
        $ErrorActionPreference = "Stop"
        $afterQuic = (Invoke-Quic -Classical).Exit
    }
    $failOpen = $dead -and $blocked -and ($afterExit -eq 0) -and ($curlExit -eq 0)

    Show-Result $failOpen "traffic kept flowing after the daemon was killed (tlsdemo exit $afterExit, curl exit $curlExit)"
    Show-Result ($dead -and $quicBlocked -and ($afterQuic -eq 0)) "QUIC kept flowing after the daemon was killed (client exit $afterQuic)"

    # A hang is different from a crash: the process is still there and still
    # holds the driver. The daemon's watchdog is what has to notice and stop
    # it. A second daemon is frozen to prove that it does.
    Say "hang test: starting the daemon again, then freezing it"
    Start-Daemon
    Start-Sleep -Seconds 2
    # Nothing is pinned again here: what this daemon refuses, it refuses
    # because of what the killed one had learned.
    $refused = (Invoke-Client @("${target}:443", "classical")).Exit -ne 0
    $quicRefused = (Invoke-Quic -Classical).Exit -ne 0
    Show-Result ($refused -and $quicRefused) "the pins survived the kill (TCP downgrade refused: $refused, QUIC downgrade refused: $quicRefused)"
    Start-Sleep -Seconds 2

    if (-not ("PqcNetgate.Native" -as [type])) {
        Add-Type -Namespace PqcNetgate -Name Native -MemberDefinition @'
[DllImport("ntdll.dll")]
public static extern int NtSuspendProcess(System.IntPtr processHandle);
'@
    }
    $status = [PqcNetgate.Native]::NtSuspendProcess($daemon.Handle)
    if ($status -ne 0) { throw "the daemon could not be frozen (status $status)" }
    Write-Host "the daemon (process $($daemon.Id)) is frozen"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $stopped = $daemon.WaitForExit(20000)
    $waited = [math]::Round($timer.Elapsed.TotalSeconds, 1)
    $hangExit = -1
    $hangCurl = -1
    $hangQuic = -1
    if ($stopped) {
        Write-Host "the watchdog stopped it after $waited s"
        $hangExit = (Invoke-Client @("${target}:443", "classical")).Exit
        $ErrorActionPreference = "Continue"
        & curl.exe -s -o NUL --max-time 15 "https://$target/"
        $hangCurl = $LASTEXITCODE
        Write-Host ("  {0,-34} curl exit {1}" -f $target, $hangCurl)
        $ErrorActionPreference = "Stop"
        $hangQuic = (Invoke-Quic -Classical).Exit
    } else {
        Write-Host "the daemon was still frozen after $waited s"
    }
    $hangOpen = $refused -and $stopped -and ($hangExit -eq 0) -and ($hangCurl -eq 0)

    Say "hang result"
    if (-not ($refused -and $quicRefused)) { Write-Host "the second daemon was not refusing both downgrades before it was frozen, so the hang results prove nothing" -ForegroundColor Yellow }
    Show-Result $hangOpen "traffic kept flowing after the daemon hung (stopped after $waited s, tlsdemo exit $hangExit, curl exit $hangCurl)"

    $quicHangOpen = $quicRefused -and $stopped -and ($hangQuic -eq 0)
    Show-Result $quicHangOpen "QUIC kept flowing after the daemon hung (client exit $hangQuic)"

    # SSH and STARTTLS. On Windows these are read and reported. Refusing is
    # not switched on here.
    Say "SSH and STARTTLS: an SSH connection to github.com and an SMTP upgrade with smtp.gmail.com"
    if (-not $daemon.HasExited) {
        Stop-Process -Id $daemon.Id -Force
        $null = $daemon.WaitForExit(10000)
    }
    $protocolPolicy = Join-Path $data "policy.protocols.toml"
    Set-Content -Path $protocolPolicy -Encoding ascii -Value @'
mode = "audit"
ports = [443]

[protocols.ssh]
ports = [22]

[protocols.smtp]
ports = [587]
'@
    Start-Daemon $protocolPolicy
    Start-Sleep -Seconds 2

    $ErrorActionPreference = "Continue"
    if (Get-Command ssh.exe -ErrorAction SilentlyContinue) {
        $sshText = (& ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL `
            -o ConnectTimeout=10 -T git@github.com 2>&1 | ForEach-Object { "$_" }) -join "`n"
        Write-Host $sshText
    } else {
        Write-Host "ssh.exe was not found, so the SSH check will fail"
    }
    $smtp = New-Object Net.Sockets.TcpClient
    try {
        $smtp.Connect("smtp.gmail.com", 587)
        $smtp.ReceiveTimeout = 10000
        $stream = $smtp.GetStream()
        # Read and write without buffering, so that nothing of the TLS
        # handshake is swallowed by a line reader.
        function Read-Line {
            $line = ""
            while (($b = $stream.ReadByte()) -ge 0 -and $b -ne 10) { $line += [char]$b }
            $line.TrimEnd("`r")
        }
        function Send-Line($text) {
            $bytes = [Text.Encoding]::ASCII.GetBytes("$text`r`n")
            $stream.Write($bytes, 0, $bytes.Length)
            Start-Sleep -Milliseconds 500
        }
        $null = Read-Line
        Send-Line "EHLO smoke.test"
        do { $line = Read-Line } while ($line -match "^250-")
        Send-Line "STARTTLS"
        Write-Host ("  " + (Read-Line))
        $tls = New-Object Net.Security.SslStream($stream)
        $tls.AuthenticateAsClient("smtp.gmail.com")
        Write-Host "  the upgrade to TLS finished"
    } catch {
        Write-Host "  the SMTP connection failed: $_"
    } finally {
        $smtp.Close()
    }
    Start-Sleep -Seconds 3
    $events = (& $exe events --since 2m --json --control-socket $socket 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $ErrorActionPreference = "Stop"
    $sshSeen = $events -match '"protocol":"ssh"'
    $smtpSeen = $events -match '"protocol":"smtp"'
    if (-not ($sshSeen -and $smtpSeen)) { Write-Host $events }
    Show-Result $sshSeen "an SSH key exchange was seen and reported"
    Show-Result $smtpSeen "a STARTTLS connection was seen and reported"

    if (-not ($seen -and $pq -and $blocked -and $reset -and $failOpen -and $hangOpen -and $gaveUp -and $named -and
              $quicSeen -and $quicBlocked -and ($afterQuic -eq 0) -and $quicHangOpen -and
              $sshSeen -and $smtpSeen)) {
        Write-Host "Send the output above, and $log" -ForegroundColor Yellow
    }
}
finally {
    if ($daemon -and -not $daemon.HasExited) {
        Say "stopping the daemon (process $($daemon.Id))"
        Stop-Process -Id $daemon.Id -Force
    }
    if (Test-Path $err) {
        $text = Get-Content $err -Raw
        if ($text) { Say "daemon errors"; Write-Host $text }
    }
}
