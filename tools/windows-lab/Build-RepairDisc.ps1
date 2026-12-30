#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateRange(1,99)][int]$Revision,[switch]$Interruption,[switch]$PowerLoss,[switch]$Chat)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($PowerLoss -and !$Interruption){throw 'Power loss requires the interruption trial.'}
if($Chat -and $Interruption){throw 'Chat requires a new two-pass service trial.'}
$root='D:\ailab\TestData\KernAid-0.2.0'
$road="$root\Roadmap"
$tag=$Revision.ToString('00')
$out=Join-Path $road "Repair-$tag"
$iso=Join-Path $road "KernAid-Repair-$tag.iso"
if((Test-Path -LiteralPath $out) -or (Test-Path -LiteralPath $iso)){throw 'Use an unused revision.'}
$original=Get-Item -LiteralPath "$root\LabDisc.cs"
if(($original.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
   (Get-FileHash -LiteralPath $original.FullName).Hash -cne 'D535D6BBE7F98C45CBAF510741E1E92841615CDA7855657E8331A351360F1B1D'){throw 'DVD builder changed.'}
$folder=Get-Item -LiteralPath $road
while($null -ne $folder) {
    if($folder.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in workspace.'}
    $folder=$folder.Parent
}
$session=[guid]::NewGuid().ToString('N')
$serviceName='KernAidLabT'+$session.Substring(0,12)
$serviceFile='KaSvc'+$session.Substring(0,12)+'.exe'
$media="$out\media"
$build="$out\build"
New-Item -ItemType Directory -Path $media,$build | Out-Null
$previousTemp=$env:TEMP
$previousTmp=$env:TMP
try {
    $env:TEMP=$env:TMP=$build
    $fw="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
    $csc="$fw\csc.exe"
    $options=@('/nologo','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+','/optimize+')
    $entry='KernAid.Maintenance.TrialController'
    if($Interruption){
        $options+='/define:KERNAID_INTERRUPT'
        if($PowerLoss){$options+='/define:KERNAID_POWER_TRIAL'}
        $entry='KernAid.Maintenance.InterruptionController'
    }
    $refs=@('/r:System.Management.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',
        '/r:System.Security.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
        "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
    $app=(Get-Item -LiteralPath "$PSScriptRoot\..\..\apps\portable-windows").FullName
    $m="$app\maintenance"
    $manifest=[IO.File]::ReadAllText("$app\KernAid.manifest").Replace('KernAid.Agent','KernAid.ScmTrial').Replace('asInvoker','requireAdministrator')
    if(!$manifest.Contains('level="requireAdministrator"')){throw 'Wrong test manifest.'}
    [IO.File]::WriteAllText("$build\Trial.manifest",$manifest)
    $meta="namespace KernAid.Maintenance { internal static class TrialBuild { internal const string Name=""$serviceName"",Session=""$session"",Exe=""$serviceFile""; } }"
    [IO.File]::WriteAllText("$build\TrialBuild.cs",$meta)
    & $csc @options /target:winexe "/out:$media\$serviceFile" "$build\TrialBuild.cs" "$PSScriptRoot\repair\FaultService.cs"
    if($LASTEXITCODE){throw 'Service compilation failed.'}
    $hash=(Get-FileHash -LiteralPath "$media\$serviceFile").Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$build\Pin.cs","namespace KernAid.Maintenance { static class TrialPin { internal const string Service=""$hash""; } }")
    $files=@("$build\TrialBuild.cs","$build\Pin.cs","$PSScriptRoot\repair\TrialMedia.cs","$PSScriptRoot\repair\ScmTrial.cs","$PSScriptRoot\repair\TrialController.cs")
    if($Interruption){$files+="$PSScriptRoot\repair\InterruptionController.cs"}
    if($PowerLoss){$files+="$PSScriptRoot\repair\PowerTrial.cs"}
    $files+=Get-ChildItem -LiteralPath $m -File -Filter '*.cs' | Where-Object Name -ne 'ConsoleWindow.cs' | ForEach-Object FullName
    $sources=@("$PSScriptRoot\repair\FaultService.cs","$build\Trial.manifest")
    $chatHash=$null
    if($Chat) {
        $options+='/define:KERNAID_CHAT_TRIAL'
        $files+="$PSScriptRoot\repair\TrialChatPipe.cs"
        $chatSources=@("$build\TrialBuild.cs","$PSScriptRoot\repair\TrialChatPipe.cs","$PSScriptRoot\repair\TrialChat.cs")
        $chatSources+=Get-ChildItem -LiteralPath $app -File -Filter '*.cs' | ForEach-Object FullName
        $sources+=$chatSources+@("$app\Window.xaml","$app\KernAid.manifest")
    }
    $inputManifest=@($files+$sources | Sort-Object -Unique | ForEach-Object {Get-FileHash -LiteralPath $_})
    if($Chat) {
        $winrt=@(& "$app\winrt-references.ps1")
        & $csc @options /target:exe /main:KernAid.Portable.AgentTests "/out:$build\ChatTests.exe" "/resource:$app\Window.xaml,Window.xaml" @refs @winrt @chatSources "$app\tests\*.cs"
        if($LASTEXITCODE){throw 'Chat tests compilation failed.'}
        & "$build\ChatTests.exe" *> "$build\chat-tests.log"
        if($LASTEXITCODE){throw 'Chat workflow tests failed.'}
        & $csc @options /target:winexe /main:KernAid.Portable.Desktop "/out:$media\KernAid.exe" "/resource:$app\Window.xaml,Window.xaml" "/win32manifest:$app\KernAid.manifest" @refs @winrt @chatSources
        if($LASTEXITCODE){throw 'Chat client compilation failed.'}
        $chatHash=(Get-FileHash -LiteralPath "$media\KernAid.exe").Hash
        [IO.File]::WriteAllText("$build\ChatPin.cs","namespace KernAid.Maintenance { static class ChatPin { internal const string Hash=""$($chatHash.ToLowerInvariant())""; } }")
        $files+="$build\ChatPin.cs"
        $inputManifest+=Get-FileHash -LiteralPath "$build\ChatPin.cs"
    }
    & $csc @options /target:exe /define:KERNAID_SCM_TRIAL /main:KernAid.Maintenance.TrialTests "/out:$build\TrialTests.exe" @refs @files "$PSScriptRoot\tests\TrialTests.cs"
    if($LASTEXITCODE){throw 'Trial test compilation failed.'}
    & "$build\TrialTests.exe" |Out-Host
    if($LASTEXITCODE){throw 'Isolated trial tests failed.'}
    & "$PSScriptRoot\tests\Read-RepairResult.Tests.ps1" | Out-Host
    & "$PSScriptRoot\tests\Record-RepairResult.Tests.ps1" | Out-Host
    & "$PSScriptRoot\tests\Stage-RepairDisc.Tests.ps1" | Out-Host
    if($Interruption){& "$PSScriptRoot\tests\InterruptionResult.Tests.ps1" | Out-Host}
    & $csc @options /target:winexe /define:KERNAID_SCM_TRIAL "/main:$entry" "/out:$media\AvviaProva.exe" "/win32manifest:$build\Trial.manifest" @refs @files
    if($LASTEXITCODE){throw 'Trial compilation failed.'}
    foreach($part in $inputManifest){if((Get-FileHash -LiteralPath $part.Path).Hash -cne $part.Hash){throw 'Changed trial source.'}}
    $inputManifest|Select-Object Path,Hash|ConvertTo-Json|Out-File -LiteralPath "$out\sources.json" -NoClobber -Encoding utf8
    $builder=[IO.File]::ReadAllText($original.FullName).Replace('image.VolumeName="KERNAID_QA";','image.VolumeName="KERNAID_FIX";')
    if(!$builder.Contains('image.VolumeName="KERNAID_FIX";')){throw 'Wrong volume name.'}
    [IO.File]::WriteAllText("$build\Disc.cs",$builder)
    & $csc @options /target:exe /r:Microsoft.CSharp.dll "/out:$build\Disc.exe" "$build\Disc.cs"
    if($LASTEXITCODE){throw 'Builder compilation failed.'}
    $entries=@(Get-ChildItem -LiteralPath $media -Force)
    if($entries.Count -ne (2+[int]$Chat.IsPresent) -or 'AvviaProva.exe' -cnotin $entries.Name -or $serviceFile -cnotin $entries.Name -or
        ($Chat -and (Get-FileHash -LiteralPath "$media\KernAid.exe").Hash -cne $chatHash) -or
        (Get-FileHash -LiteralPath "$media\$serviceFile").Hash -ne $hash){throw 'Unexpected media contents.'}
    & "$build\Disc.exe" $media $iso $build |Out-Host
    if($LASTEXITCODE){throw 'Disc creation failed.'}
    $meta=[pscustomobject]@{Session=$session;Revision=$Revision;Interruption=[bool]$Interruption;PowerLoss=[bool]$PowerLoss;Path=$iso;Iso=(Get-FileHash -LiteralPath $iso).Hash
        Service=$serviceName;Binary=$serviceFile;ServiceHash=$hash;AppHash=(Get-FileHash -LiteralPath "$media\AvviaProva.exe").Hash
        Chat=[bool]$Chat;ChatHash=$chatHash}
    $meta|ConvertTo-Json|Out-File -LiteralPath "$out\media.json" -NoClobber -Encoding utf8
    $meta
} finally {
    $env:TEMP=$previousTemp
    $env:TMP=$previousTmp
}
