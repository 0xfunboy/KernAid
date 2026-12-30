#requires -Version 7.2
# Dot-source from the local lab controller. KVP is a mailbox, never an
# authority for changing the VM. The controller checks the DVD, nonce,
# checkpoint and device identity and holds its lock through the whole run.

function Assert-KernAidJobValue {
    param([string]$Value)
    if ($Value -cnotmatch '\Av1\|[0-9a-f]{32}\|(probe|stop|suite|network)\|([0-9A-F]{64})\z' -or
        (($Matches[1] -in 'probe','stop') -ne ($Matches[2] -ceq ('0' * 64)))) {
        throw 'Invalid KernAid job.'
    }
}

function Get-KernAidKvpVm {
    $vmId = '5ec11988-c299-459c-a80c-d6a5723bfdc2'
    $systems = @(Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_ComputerSystem -Filter "Name='$vmId'" -OperationTimeoutSec 5 -ErrorAction Stop)
    if ($systems.Count -ne 1 -or $systems[0].Name -ne $vmId -or
        $systems[0].ElementName -cne 'KernAid-LAB' -or $systems[0].EnabledState -ne 2) {
        throw 'KernAid-LAB is not the expected running VM.'
    }
    return $systems[0]
}

function Read-KernAidKvpItem {
    param([ValidateSet('Host','Guest')][string]$Direction, [string[]]$Items)
    $key = if ($Direction -eq 'Guest') {'KernAid.Lab.v1.Result'} else {'KernAid.Lab.v1.Job'}
    $source = if ($Direction -eq 'Guest') {'1'} else {'0'}
    $options = [System.Xml.XmlReaderSettings]::new()
    $options.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $options.XmlResolver = $null
    $options.MaxCharactersInDocument = 32768
    $found = $null
    foreach ($row in $Items) {
        # Parse bounded local XML without exposing other guest or host values,
        # including in parse errors. Reject collisions on case-insensitive keys.
        if ([string]::IsNullOrWhiteSpace($row) -or $row.Length -gt 32768) {throw 'Invalid KVP envelope.'}
        $inputText = [System.IO.StringReader]::new($row)
        $reader = $null
        try {
            $reader = [System.Xml.XmlReader]::Create($inputText, $options)
            $doc = [System.Xml.XmlDocument]::new()
            $doc.XmlResolver = $null
            $doc.Load($reader)
        } catch {throw 'Invalid KVP XML.'}
        finally {
            if ($reader) {$reader.Dispose()}
            $inputText.Dispose()
        }
        $item = $doc.SelectSingleNode("/INSTANCE[@CLASSNAME='Msvm_KvpExchangeDataItem']")
        if ($null -eq $item) {throw 'Unexpected KVP item class.'}
        $names = $item.SelectNodes("PROPERTY[@NAME='Name']/VALUE")
        if ($names.Count -ne 1) {throw 'Ambiguous KVP item name.'}
        if ($names[0].InnerText -ne $key) {continue}
        if ($names[0].InnerText -cne $key -or $null -ne $found) {throw 'Duplicate or noncanonical KernAid key.'}
        foreach ($field in 'Name','Source','Data') {
            $property = $item.SelectNodes("PROPERTY[@NAME='$field']")
            $kind = if ($field -eq 'Source') {'uint16'} else {'string'}
            if ($property.Count -ne 1 -or $property[0].GetAttribute('TYPE') -cne $kind) {throw 'Invalid KVP field.'}
            $values = $property[0].SelectNodes('VALUE')
            if ($values.Count -ne 1 -or $values[0].ChildNodes.Count -ne 1 -or
                $values[0].FirstChild.NodeType -ne [System.Xml.XmlNodeType]::Text) {throw 'Malformed KVP field.'}
            if ($field -eq 'Source' -and $values[0].InnerText -cne $source) {throw 'Incorrect KVP source.'}
            if ($field -eq 'Data') {$found = $values[0].InnerText}
        }
        if ($Direction -eq 'Host') {
            Assert-KernAidJobValue -Value $found
        } elseif ($found.Length -gt 360 -or $found -cnotmatch '\Av1\|[0-9a-f]{32}\|[A-Z_]{1,24}\|[0-9]{1,10}\|(?:-|[0-9]+(?:,[0-9]+)*)\z') {
            throw 'Invalid KernAid result.'
        }
    }
    return $found
}

function Get-KernAidExchange {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Host','Guest')][string]$Direction)
    $machine = Get-KernAidKvpVm
    $componentId = '2A34B1C2-FD73-4043-8A5B-DD2159BC743F'
    $kvp = @(Get-CimAssociatedInstance -InputObject $machine -ResultClassName Msvm_KvpExchangeComponent -OperationTimeoutSec 5 -ErrorAction Stop)
    if ($kvp.Count -ne 1 -or $kvp[0].SystemName -ne $machine.Name -or $kvp[0].DeviceID -ne "Microsoft:$componentId" -or $kvp[0].EnabledState -ne 2) {
        throw 'Hyper-V Data Exchange unavailable for KernAid-LAB.'
    }
    if ($Direction -eq 'Guest') {
        return Read-KernAidKvpItem -Direction Guest -Items $kvp[0].GuestExchangeItems
    }
    $settings = @(Get-CimAssociatedInstance -InputObject $kvp[0] -ResultClassName Msvm_KvpExchangeComponentSettingData -OperationTimeoutSec 5 -ErrorAction Stop)
    if ($settings.Count -ne 1 -or $settings[0].InstanceID -ne "Microsoft:$($machine.Name)\$componentId") {
        throw 'Unexpected Hyper-V exchange settings.'
    }
    return Read-KernAidKvpItem -Direction Host -Items $settings[0].HostExchangeItems
}

function Update-KernAidKvp {
    param([string]$Previous, [string]$Value)
    if ($Previous.Length) {Assert-KernAidJobValue -Value $Previous}
    if ($Value.Length) {Assert-KernAidJobValue -Value $Value}
    if ($Previous -ceq $Value) {throw 'KernAid job has not changed.'}
    $operation = if (!$Value) {'RemoveKvpItems'} elseif (!$Previous) {'AddKvpItems'} else {'ModifyKvpItems'}
    # The validated alphabet cannot contain markup. Use one fixed property
    # name and one host-originated string in the Hyper-V CIM XML envelope.
    $payload = '<INSTANCE CLASSNAME="Msvm_KvpExchangeDataItem">' +
        '<PROPERTY NAME="Name" TYPE="string"><VALUE>KernAid.Lab.v1.Job</VALUE></PROPERTY>' +
        '<PROPERTY NAME="Source" TYPE="uint16"><VALUE>0</VALUE></PROPERTY>' +
        '<PROPERTY NAME="Data" TYPE="string"><VALUE>' + $Value + '</VALUE></PROPERTY></INSTANCE>'
    $service = @(Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_VirtualSystemManagementService -OperationTimeoutSec 5 -ErrorAction Stop)
    if ($service.Count -ne 1) {throw 'Hyper-V management service unavailable.'}
    $machine = Get-KernAidKvpVm
    if ([string](Get-KernAidExchange -Direction Host) -cne $Previous) {throw 'KernAid job changed. No write attempted.'}
    $parameters = @{TargetSystem=$machine; DataItems=[string[]]@($payload)}
    $response = Invoke-CimMethod -InputObject $service[0] -MethodName $operation -Arguments $parameters -OperationTimeoutSec 10 -ErrorAction Stop
    if ($null -eq $response.ReturnValue -or $response.ReturnValue -notin 0,4096) {throw 'Hyper-V rejected the KVP operation.'}
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $pending = $response.ReturnValue -eq 4096
    do {
        if ($pending) {
            if ($null -eq $response.Job) {throw 'Missing Hyper-V job reference.'}
            $job = Get-CimInstance -InputObject $response.Job -OperationTimeoutSec 5 -ErrorAction Stop
            if (!$job -or $job.JobState -notin 2,3,4,5,6,7 -or ($job.JobState -eq 7 -and $job.ErrorCode -ne 0)) {
                throw 'Asynchronous KVP operation unsuccessful.'
            }
            $pending = $job.JobState -ne 7
        }
        if (!$pending) {
            $actual = [string](Get-KernAidExchange -Direction Host)
            if ($actual -ceq $Value) {return}
            if ($actual -cne $Previous) {throw 'Unexpected KernAid job after write. No retry attempted.'}
        }
        Start-Sleep -Milliseconds 200
    } while ($watch.Elapsed.TotalSeconds -lt 15)
    throw 'KVP change not verified before deadline. Check the current value before retrying.'
}

function Set-KernAidJob {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Previous
    )
    if ($PSCmdlet.ShouldProcess('KernAid-LAB', 'Publish one test job to the lab mailbox')) {
        Update-KernAidKvp -Value $Value -Previous $Previous
    }
}

function Remove-KernAidJob {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Previous)
    if ($PSCmdlet.ShouldProcess('KernAid-LAB', 'Remove the matching lab mailbox job')) {
        Update-KernAidKvp -Value '' -Previous $Previous
    }
}
