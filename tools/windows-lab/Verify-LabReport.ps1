#requires -Version 7.2
# Read one local Run log. This checks internal consistency against the current
# lab configuration. A JSONL file is neither signed evidence nor an approval.
[CmdletBinding()]
param([Alias('Report')][string]$Path)

function Read-KernAidReportLines([string]$ReportPath) {
    if ($ReportPath -cnotmatch '\AD:\\ailab\\TestData\\KernAid\\Reports\\KernAid-Channel-[a-f0-9]{32}\.jsonl\z' -or
        [IO.DriveInfo]::new('D:\').DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Expected a local KernAid channel report in D:\ailab\TestData\KernAid\Reports.'
    }
    Assert-LabPath $ReportPath
    $stream = [IO.File]::Open($ReportPath, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt 65536) {throw 'Invalid report size.'}
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false,$true), $false)
        try {
            $count = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                if (++$count -gt 32) {throw 'Too many lab events.'}
                $line
            }
        } finally {$reader.Dispose()}
    } finally {$stream.Dispose()}
}

function Assert-KernAidReportFields($Object, [string[]]$Names) {
    # JsonDocument.GetProperty alone would silently accept the final occurrence.
    $seen = @{}
    foreach ($field in $Object.EnumerateObject()) {
        if ($seen.ContainsKey($field.Name) -or ($Names -and $field.Name -cnotin $Names)) {
            throw 'Unexpected report field.'
        }
        $seen[$field.Name] = $true
    }
    if ($Names -and $Names.Count -ne $seen.Count) {throw 'Missing report field.'}
}

function Get-KernAidRunSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory,ParameterSetName='File')][string]$ReportPath,
        [Parameter(Mandatory,ParameterSetName='Fixture')][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines
    )
    $fixture = $PSCmdlet.ParameterSetName -eq 'Fixture'
    # LabHost returns before any VM operations when dot-sourced. Keep its
    # variables, functions and strict-mode settings local to this invocation.
    . "$PSScriptRoot\LabHost.ps1"
    if (!$fixture) {$Lines = @(Read-KernAidReportLines $ReportPath)}
    if ($Lines.Count -lt 16 -or $Lines.Count -gt 32) {throw 'Expected one complete Run.'}
    $control = [IO.Path]::GetFileName($controlDisc)
    $qa = [IO.Path]::GetFileName($qaDisc)
    $events = [Collections.Generic.Queue[object]]::new()
    $options = [Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 6
    $previous = [datetime]::MinValue
    $row = 0
    foreach ($line in $Lines) {
        $row++
        if (!$line -or $line.Length -gt 8192) {throw "Invalid report line $row."}
        try {
            $doc = [Text.Json.JsonDocument]::Parse($line,$options)
            try {
                $item = $doc.RootElement
                $stamp = $item.GetProperty('utc').GetString()
                $time = [datetime]::ParseExact($stamp,'o',[Globalization.CultureInfo]::InvariantCulture,'RoundtripKind')
                if ($time.Kind -ne 'Utc' -or $time -lt $previous) {throw 'Invalid chronology.'}
                $previous = $time
                if ($row -eq 1) {
                    Assert-KernAidReportFields $item @('utc','target','action','before','evidence','risk','backup','validate','rollback')
                    foreach ($name in 'evidence','risk','backup','validate','rollback') {
                        if ([string]::IsNullOrWhiteSpace($item.GetProperty($name).GetString())) {throw 'Missing plan.'}
                    }
                    $before = $item.GetProperty('before')
                    Assert-KernAidReportFields $before
                    $dvd = $before.GetProperty('DVD')
                    if (!$item.GetProperty('target').GetString().Equals($vmId.ToString()) -or
                        !$item.GetProperty('action').GetString().Equals('Run') -or
                        !$before.GetProperty('Name').GetString().Equals('KernAid-LAB') -or
                        !$before.GetProperty('State').GetString().Equals('Running') -or
                        $before.GetProperty('Connected').GetInt32() -ne 0 -or
                        $before.GetProperty('VHDXCount').GetInt32() -ne 3 -or
                        $before.GetProperty('Checkpoints').GetArrayLength() -ne 2 -or
                        $dvd.GetArrayLength() -ne 2 -or !$dvd[0].GetString().Equals($control) -or !$dvd[1].GetString().Equals($qa)) {
                        throw 'Unexpected Run target, media or initial state.'
                    }
                    $started = $time
                } else {
                    Assert-KernAidReportFields $item @('utc','event','detail')
                    $events.Enqueue([pscustomobject]@{
                        Time=$time; Name=$item.GetProperty('event').GetString(); Detail=$item.GetProperty('detail').GetString()
                    })
                }
            } finally {$doc.Dispose()}
        } catch {throw "Invalid lab record at line $row. Check schema, chronology, target and current media."}
    }

    function Read-RunEvent([string]$Name,[string]$Detail) {
        if (!$events.Count) {throw "Missing $Name event."}
        $next = $events.Dequeue()
        if (!$next.Name -or !$next.Name.Equals($Name) -or !$next.Detail -or ($Detail -and !$next.Detail.Equals($Detail))) {
            throw "Unexpected event at line $($Lines.Count - $events.Count). Expected $Name."
        }
        return $next
    }
    $ids = @{}
    $seconds = @{}
    foreach ($mode in 'probe','suite','network') {
        $pending = Read-RunEvent 'pending'
        Assert-KernAidJobValue $pending.Detail
        $nonce = $pending.Detail.Split('|')[1]
        if ($nonce -eq ('0'*32) -or $ids.ContainsKey($nonce) -or !$pending.Detail.Equals("v1|$nonce|$mode|"+$pins[$mode])) {
            throw "Unexpected $mode job, pin or reused identifier."
        }
        $ids[$nonce] = $true
        $progress = -1
        $attached = $null
        while ($true) {
            $reply = Read-RunEvent 'reply'
            if ($reply.Detail -cnotmatch "\Av1\|$nonce\|(READY|RUNNING|WAIT_NET|DONE)\|0\|([0-9,-]{1,219})\z") {
                throw "Invalid or unsuccessful $mode reply."
            }
            $stage = $Matches[1]
            $stats = $Matches[2]
            # KVP is polled. Intermediate groups can be skipped, never reversed.
            if ($stage -ceq 'RUNNING') {
                if ($mode -eq 'probe' -or $attached -or $stats -cnotmatch '\A(?:-|[1-8])\z' -or
                    ($mode -eq 'network' -and $stats -ne '-')) {throw 'Unexpected progress.'}
                $step = if ($stats -eq '-') {0} else {[int]$stats}
                if ($step -le $progress) {throw 'Repeated or reversed progress.'}
                $progress = $step
                continue
            }
            if ($stage -ceq 'WAIT_NET') {
                if ($mode -ne 'network' -or $attached -or $stats -cne '1,0,0,1,110') {throw 'Unexpected network observation.'}
                $attached = Read-RunEvent 'network' 'attach temporary Default Switch'
                continue
            }
            $expected = if ($mode -eq 'probe') {'READY'} else {'DONE'}
            if ($stage -cne $expected -or !(Test-LabDone $mode $stats)) {throw "Invalid $mode result."}
            $seconds[$mode] = [math]::Round(($reply.Time - $pending.Time).TotalSeconds,2)
            if ($mode -eq 'suite') {$suite = [long[]]$stats.Split(',')}
            if ($mode -eq 'network') {
                if (!$attached) {throw 'Missing network fault and switch attachment.'}
                $network = [long[]]$stats.Split(',')
                $offline = Read-RunEvent 'network' 'offline confirmed'
                $seconds['switch'] = [math]::Round(($offline.Time - $attached.Time).TotalSeconds,2)
            }
            break
        }
        $null = Read-RunEvent 'cleanup' 'job absent'
        $verified = Read-RunEvent 'verified' 'offline and job absent'
    }
    if ($events.Count) {throw 'Unexpected records after Run.'}
    [pscustomobject]@{
        Report = if ($fixture) {'Synthetic'} else {[IO.Path]::GetFileName($ReportPath)}
        StartedUtc = $started
        ControlMedia = $control
        QaMedia = $qa
        TotalSeconds = [math]::Round(($verified.Time - $started).TotalSeconds,2)
        ProbeSeconds = $seconds.probe
        SuiteSeconds = $seconds.suite
        NetworkSeconds = $seconds.network
        SwitchSeconds = $seconds.switch
        GroupsPassed = $suite[0..7].Count
        CpuLoadPercent = $suite[8]
        CpuIdlePercent = $suite[9]
        PnpComplete = [bool]$suite[16]
        Devices = $suite[17]
        DeviceFaults = $suite[18]
        DriverOffers = $suite[19]
        NetworkPolls = $network[2]
        FunctionalConfirmation = [bool]$network[6]
        OfflineCleanupRecorded = $true
    }
}

if ($MyInvocation.InvocationName -eq '.') {return}
if (!$Path) {throw 'Specify -Path with one local KernAid channel report.'}
Get-KernAidRunSummary -ReportPath $Path
