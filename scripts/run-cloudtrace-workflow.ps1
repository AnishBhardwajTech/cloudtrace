<#
.SYNOPSIS
    Runs the tested CloudTrace API workflow end to end and reports PASS/FAIL for each step.

.DESCRIPTION
    Steps: health check, create case, upload evidence, verify integrity, list events,
    list timeline, (optionally) list detections, and (if present) analyze + list findings. The new case ID and evidence ID are
    read from the API responses, so the script works no matter how many cases already exist.

    Works in Windows PowerShell 5.1 and PowerShell 7+. Start the application first
    (.\mvnw.cmd spring-boot:run) and run this script from a second terminal.

.EXAMPLE
    .\scripts\run-cloudtrace-workflow.ps1

.EXAMPLE
    .\scripts\run-cloudtrace-workflow.ps1 -BaseUrl http://localhost:8080 -EvidencePath .\dataset\credential-compromise.json
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = 'http://localhost:8080',
    [string]$EvidencePath = '',
    [string]$CaseName = 'Credential compromise investigation',
    [string]$Investigator = 'Anish Bhardwaj',
    [string]$Region = 'us-east-1',
    [string]$SuspectedUser = 'victim-user',
    [int]$MaxItemsShown = 3
)

$ErrorActionPreference = 'Stop'
$BaseUrl = $BaseUrl.TrimEnd('/')

# Default evidence file: <project root>\dataset\credential-compromise.json (project root = parent of scripts\)
if ([string]::IsNullOrWhiteSpace($EvidencePath)) {
    $EvidencePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'dataset\credential-compromise.json'
}

Add-Type -AssemblyName System.Net.Http
$client = [System.Net.Http.HttpClient]::new()
$client.Timeout = [TimeSpan]::FromSeconds(60)

$results = New-Object System.Collections.Generic.List[object]

function Add-Result([string]$Step, [string]$Outcome, [string]$Detail) {
    $results.Add([pscustomobject]@{ Step = $Step; Result = $Outcome; Detail = $Detail })
    $color = 'Green'
    if ($Outcome -eq 'FAIL') { $color = 'Red' } elseif ($Outcome -eq 'SKIPPED') { $color = 'Yellow' }
    Write-Host ("  -> {0}: {1}" -f $Outcome, $Detail) -ForegroundColor $color
}

function Write-Step([string]$Title) {
    Write-Host ''
    Write-Host ('=== ' + $Title + ' ===') -ForegroundColor Cyan
}

# Sends a request and returns StatusCode, Body (raw text) and Json (parsed, or $null).
# Never throws on 4xx/5xx; throws only when the server cannot be reached.
function Invoke-Api([string]$Method, [string]$Path, $Content = $null) {
    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), ($BaseUrl + $Path))
    if ($null -ne $Content) { $request.Content = $Content }
    Write-Host ("{0} {1}{2}" -f $Method, $BaseUrl, $Path)
    $response = $client.SendAsync($request).GetAwaiter().GetResult()
    $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    $json = $null
    if (-not [string]::IsNullOrWhiteSpace($body)) {
        try { $json = $body | ConvertFrom-Json } catch { $json = $null }
    }
    Write-Host ("HTTP {0}" -f [int]$response.StatusCode)
    return [pscustomobject]@{ StatusCode = [int]$response.StatusCode; Body = $body; Json = $json }
}

function Show-Json($Value) {
    if ($null -eq $Value) { return }
    Write-Host ($Value | ConvertTo-Json -Depth 10)
}

# Prints the item count and the first few items of a JSON array response.
function Show-List($Items) {
    $list = @($Items)
    Write-Host ("Items returned: {0} (showing up to {1})" -f $list.Count, $MaxItemsShown)
    if ($list.Count -gt 0 -and $MaxItemsShown -gt 0) {
        Show-Json ($list | Select-Object -First $MaxItemsShown)
    }
}

function Get-ErrorText($Response) {
    if ($null -ne $Response.Json -and $null -ne $Response.Json.message) { return $Response.Json.message }
    return $Response.Body
}

# PowerShell 7 turns ISO timestamps into DateTime; 5.1 leaves them as strings. Handle both.
function ConvertTo-Utc($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    return [DateTimeOffset]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}

Write-Host 'CloudTrace API workflow' -ForegroundColor Cyan
Write-Host ("Base URL : {0}" -f $BaseUrl)
Write-Host ("Evidence : {0}" -f $EvidencePath)

$caseId = $null
$evidenceId = $null
$parsedCount = $null

try {
    # Check the evidence file first so a missing file doesn't leave an empty case behind.
    if (-not (Test-Path -LiteralPath $EvidencePath -PathType Leaf)) {
        Add-Result 'Evidence file' 'FAIL' ("Evidence file not found: {0}" -f $EvidencePath)
        throw 'stop'
    }

    # ---- Step 1: health check -------------------------------------------------------------
    Write-Step 'Step 1: Health check'
    try {
        $r = Invoke-Api 'GET' '/api/health'
    } catch {
        Add-Result 'Health check' 'FAIL' ("Cannot reach {0}. Is the app running (.\mvnw.cmd spring-boot:run)? {1}" -f $BaseUrl, $_.Exception.GetBaseException().Message)
        throw 'stop'
    }
    Show-Json $r.Json
    if ($r.StatusCode -eq 200 -and $r.Json.status -eq 'UP') {
        Add-Result 'Health check' 'PASS' ("status={0}, database={1}" -f $r.Json.status, $r.Json.database)
    } else {
        Add-Result 'Health check' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, $r.Body)
        throw 'stop'
    }

    # ---- Step 2: create case --------------------------------------------------------------
    Write-Step 'Step 2: Create investigation case'
    $caseBody = @{
        caseName      = $CaseName
        investigator  = $Investigator
        region        = $Region
        suspectedUser = $SuspectedUser
    } | ConvertTo-Json
    $jsonContent = [System.Net.Http.StringContent]::new($caseBody, [Text.Encoding]::UTF8, 'application/json')
    $r = Invoke-Api 'POST' '/api/cases' $jsonContent
    Show-Json $r.Json
    if ($r.StatusCode -eq 201 -and $null -ne $r.Json.id) {
        $caseId = $r.Json.id
        Add-Result 'Create case' 'PASS' ("caseId={0}, caseNumber={1}" -f $caseId, $r.Json.caseNumber)
    } else {
        Add-Result 'Create case' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, (Get-ErrorText $r))
        throw 'stop'
    }

    # ---- Step 3: upload evidence (multipart, field name "file") ----------------------------
    Write-Step 'Step 3: Upload evidence'
    $evidenceFile = (Resolve-Path -LiteralPath $EvidencePath).Path
    $localHash = (Get-FileHash -LiteralPath $evidenceFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $fileBytes = [IO.File]::ReadAllBytes($evidenceFile)
    $fileContent = [System.Net.Http.ByteArrayContent]::new($fileBytes)
    $fileContent.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/json')
    $multipart = [System.Net.Http.MultipartFormDataContent]::new()
    $multipart.Add($fileContent, 'file', [IO.Path]::GetFileName($evidenceFile))
    $r = Invoke-Api 'POST' ("/api/cases/{0}/evidence" -f $caseId) $multipart
    Show-Json $r.Json
    if ($r.StatusCode -eq 201 -and $null -ne $r.Json.id) {
        $evidenceId = $r.Json.id
        $p = $r.Json.parsing
        $parsedCount = [int]$p.recordsParsed
        Add-Result 'Upload evidence' 'PASS' ("evidenceId={0}, evidenceNumber={1}, size={2} bytes" -f $evidenceId, $r.Json.evidenceNumber, $r.Json.sizeBytes)

        if ($r.Json.sha256 -eq $localHash) {
            Add-Result 'Hash matches local file' 'PASS' $localHash
        } else {
            Add-Result 'Hash matches local file' 'FAIL' ("server={0}, local={1}" -f $r.Json.sha256, $localHash)
        }

        if ($parsedCount -gt 0 -and [int]$p.recordsFailed -eq 0) {
            Add-Result 'Parse evidence' 'PASS' ("received={0}, parsed={1}, failed={2}" -f $p.recordsReceived, $p.recordsParsed, $p.recordsFailed)
        } else {
            Add-Result 'Parse evidence' 'FAIL' ("received={0}, parsed={1}, failed={2}" -f $p.recordsReceived, $p.recordsParsed, $p.recordsFailed)
        }
    } else {
        Add-Result 'Upload evidence' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, (Get-ErrorText $r))
        throw 'stop'
    }

    # ---- Step 4: verify integrity ---------------------------------------------------------
    Write-Step 'Step 4: Verify evidence integrity'
    $r = Invoke-Api 'POST' ("/api/evidence/{0}/verify" -f $evidenceId)
    Show-Json $r.Json
    if ($r.StatusCode -eq 200 -and $r.Json.integrityStatus -eq 'VERIFIED') {
        Add-Result 'Verify integrity' 'PASS' ("integrityStatus=VERIFIED, {0}" -f $r.Json.message)
    } else {
        Add-Result 'Verify integrity' 'FAIL' ("HTTP {0}, integrityStatus={1}: {2}" -f $r.StatusCode, $r.Json.integrityStatus, (Get-ErrorText $r))
    }

    # ---- Step 5: list events --------------------------------------------------------------
    Write-Step 'Step 5: List normalized events'
    $r = Invoke-Api 'GET' ("/api/cases/{0}/events" -f $caseId)
    if ($r.StatusCode -eq 200) {
        $events = @($r.Json)
        Show-List $events
        if ($events.Count -eq $parsedCount) {
            Add-Result 'List events' 'PASS' ("{0} events (matches parsed count)" -f $events.Count)
        } else {
            Add-Result 'List events' 'FAIL' ("{0} events, expected {1}" -f $events.Count, $parsedCount)
        }
    } else {
        Add-Result 'List events' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, (Get-ErrorText $r))
    }

    # ---- Step 6: timeline -----------------------------------------------------------------
    Write-Step 'Step 6: Chronological timeline'
    $r = Invoke-Api 'GET' ("/api/cases/{0}/timeline" -f $caseId)
    if ($r.StatusCode -eq 200) {
        $timeline = @($r.Json)
        Show-List $timeline
        $sorted = $true
        for ($i = 1; $i -lt $timeline.Count; $i++) {
            if ((ConvertTo-Utc $timeline[$i].timestamp) -lt (ConvertTo-Utc $timeline[$i - 1].timestamp)) { $sorted = $false; break }
        }
        if ($timeline.Count -eq $parsedCount -and $sorted) {
            $first = (ConvertTo-Utc $timeline[0].timestamp).ToString('yyyy-MM-ddTHH:mm:ssZ')
            $last = (ConvertTo-Utc $timeline[$timeline.Count - 1].timestamp).ToString('yyyy-MM-ddTHH:mm:ssZ')
            Add-Result 'Timeline' 'PASS' ("{0} events in time order, {1} to {2}" -f $timeline.Count, $first, $last)
        } else {
            Add-Result 'Timeline' 'FAIL' ("count={0} (expected {1}), sorted={2}" -f $timeline.Count, $parsedCount, $sorted)
        }
    } else {
        Add-Result 'Timeline' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, (Get-ErrorText $r))
    }

    # ---- Step 7: detections (optional, only if the detection module exists) ----------------
    Write-Step 'Step 7: Detections (optional)'
    $r = Invoke-Api 'GET' ("/api/cases/{0}/detections" -f $caseId)
    if ($r.StatusCode -eq 200) {
        Show-List $r.Json
        Add-Result 'Detections' 'PASS' ("{0} findings" -f @($r.Json).Count)
    } elseif ($r.StatusCode -eq 404) {
        Add-Result 'Detections' 'SKIPPED' 'Endpoint not available in this build (HTTP 404)'
    } else {
        Add-Result 'Detections' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, (Get-ErrorText $r))
    }

    # ---- Step 8: analyze + findings (Stage 6; skipped if the endpoint is not in this build) -
    Write-Step 'Step 8: Analyze case and list findings'
    $r = Invoke-Api 'POST' ("/api/cases/{0}/analyze" -f $caseId)
    if ($r.StatusCode -eq 200) {
        Show-Json $r.Json
        $r2 = Invoke-Api 'POST' ("/api/cases/{0}/analyze" -f $caseId)
        $f = Invoke-Api 'GET' ("/api/cases/{0}/findings" -f $caseId)
        $findings = @($f.Json)
        Show-List $findings
        if ($f.StatusCode -eq 200 -and $findings.Count -eq $r.Json.findingsCreated -and $r2.Json.findingsCreated -eq $r.Json.findingsCreated) {
            Add-Result 'Analyze + findings' 'PASS' ("{0} findings (MEDIUM {1}, HIGH {2}, CRITICAL {3}); re-run did not duplicate" -f `
                $findings.Count, $r.Json.severityBreakdown.MEDIUM, $r.Json.severityBreakdown.HIGH, $r.Json.severityBreakdown.CRITICAL)
        } else {
            Add-Result 'Analyze + findings' 'FAIL' ("findings={0}, first run={1}, second run={2}" -f `
                $findings.Count, $r.Json.findingsCreated, $r2.Json.findingsCreated)
        }
    } elseif ($r.StatusCode -eq 404) {
        Add-Result 'Analyze + findings' 'SKIPPED' 'Endpoint not available in this build (HTTP 404)'
    } else {
        Add-Result 'Analyze + findings' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, (Get-ErrorText $r))
    }

    # ---- Step 9: correlated incidents (Stage 7; skipped if the endpoint is not in this build) -
    Write-Step 'Step 9: List correlated incidents'
    $i = Invoke-Api 'GET' ("/api/cases/{0}/incidents" -f $caseId)
    if ($i.StatusCode -eq 200) {
        $incidents = @($i.Json)
        Show-List $incidents
        if ($incidents.Count -ge 1) {
            $first = $incidents[0]
            Add-Result 'Incidents' 'PASS' ("{0} incident(s); {1} {2}/{3} for {4} with {5} linked findings (probable, needs review)" -f `
                $incidents.Count, $first.incidentNumber, $first.severity, $first.confidence, $first.principal, @($first.linkedFindings).Count)
        } else {
            Add-Result 'Incidents' 'FAIL' 'No incidents returned (run Step 8 analyze first; expected 1 for victim-user)'
        }
    } elseif ($i.StatusCode -eq 404) {
        Add-Result 'Incidents' 'SKIPPED' 'Endpoint not available in this build (HTTP 404)'
    } else {
        Add-Result 'Incidents' 'FAIL' ("HTTP {0}: {1}" -f $i.StatusCode, (Get-ErrorText $i))
    }

    # ---- Step 10: case summary (Stage 8; skipped if the endpoint is not in this build) -------
    Write-Step 'Step 10: Case summary'
    $s = Invoke-Api 'GET' ("/api/cases/{0}/summary" -f $caseId)
    if ($s.StatusCode -eq 200) {
        Show-Json $s.Json
        Add-Result 'Summary' 'PASS' ("{0} events, {1} suspicious, {2} findings, {3} incident(s), suspected principal {4}" -f `
            $s.Json.eventCount, $s.Json.suspiciousEventCount, $s.Json.findingCount, $s.Json.incidentCount, $s.Json.suspectedPrincipal)
    } elseif ($s.StatusCode -eq 404) {
        Add-Result 'Summary' 'SKIPPED' 'Endpoint not available in this build (HTTP 404)'
    } else {
        Add-Result 'Summary' 'FAIL' ("HTTP {0}: {1}" -f $s.StatusCode, (Get-ErrorText $s))
    }

    # ---- Step 11: case risk and MITRE (Stage 10; skipped if the endpoint is not in this build) --
    Write-Step 'Step 11: Case risk and MITRE ATT&CK'
    $r = Invoke-Api 'GET' ("/api/cases/{0}/risk" -f $caseId)
    if ($r.StatusCode -eq 200) {
        Show-Json $r.Json
        $tactics = ($r.Json.tacticCoverage | ForEach-Object { $_.tactic }) -join ', '
        Add-Result 'Risk' 'PASS' ("case risk {0} ({1}); tactics: {2}" -f $r.Json.riskScore, $r.Json.riskLevel, $tactics)
    } elseif ($r.StatusCode -eq 404) {
        Add-Result 'Risk' 'SKIPPED' 'Endpoint not available in this build (HTTP 404)'
    } else {
        Add-Result 'Risk' 'FAIL' ("HTTP {0}: {1}" -f $r.StatusCode, (Get-ErrorText $r))
    }
} catch {
    if ("$_" -ne 'stop') {
        Add-Result 'Unexpected error' 'FAIL' $_.Exception.GetBaseException().Message
    }
} finally {
    $client.Dispose()
}

# ---- Summary ----------------------------------------------------------------------------
Write-Host ''
Write-Host '=== Summary ===' -ForegroundColor Cyan
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
if ($null -ne $caseId) { Write-Host ("Case ID: {0}   Evidence ID: {1}" -f $caseId, $evidenceId) }

$failed = @($results | Where-Object { $_.Result -eq 'FAIL' }).Count
if ($failed -gt 0) {
    Write-Host ("WORKFLOW FAILED: {0} check(s) failed." -f $failed) -ForegroundColor Red
    exit 1
}
Write-Host 'WORKFLOW PASSED: all checks passed.' -ForegroundColor Green
exit 0
