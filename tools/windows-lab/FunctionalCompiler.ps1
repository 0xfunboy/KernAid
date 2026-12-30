# Shared only by the two repair DVD builders. No mounting or VM access.
function New-FunctionalLabBinary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Build,
        [Parameter(Mandatory)][string]$Media,
        [Parameter(Mandatory)][ValidatePattern('\A[a-f0-9]{32}\z')][string]$Session,
        [switch]$Paired
    )
    $csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    $argsCsc=@('/nologo','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+','/optimize+')
    if($Paired){$argsCsc+='/define:KERNAID_WITH_FUNCTIONAL'}
    $identity=if($Paired){"$Build\FunctionalBuild.cs"}else{"$Build\TrialBuild.cs"}
    foreach($path in $identity,"$Build\Functional.manifest","$Media\Funzioni.exe"){
        if(Test-Path -LiteralPath $path){throw 'Functional output already exists.'}
    }
    $gac="$env:SystemRoot\Microsoft.NET\assembly\GAC_MSIL"
    # Compile against the Windows 11 SDK contract. The PDF reader used at
    # run time comes from the guest. The SDK is not included on the DVD.
    $refs=@('/r:System.Management.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',
        '/r:System.Security.dll','/r:System.Data.dll',
        "/r:$gac\System.Runtime.WindowsRuntime\v4.0_4.0.0.0__b77a5c561934e089\System.Runtime.WindowsRuntime.dll",
        "/r:$gac\System.Runtime\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Runtime.dll",
        '/r:C:\Program Files (x86)\Windows Kits\10\UnionMetadata\10.0.26100.0\Windows.winmd')
    $app=(Get-Item -LiteralPath "$PSScriptRoot\..\..\apps\portable-windows").FullName
    $manifest=[IO.File]::ReadAllText("$app\KernAid.manifest").Replace('KernAid.Agent','KernAid.FunctionalLab')
    if(!$manifest.Contains('level="asInvoker" uiAccess="false"')){throw 'Wrong test manifest.'}
    [IO.File]::WriteAllText("$Build\Functional.manifest",$manifest)
    [IO.File]::WriteAllText($identity,"namespace KernAid.Lab { internal static class TrialBuild { internal const string Session=""$Session""; } }")
    $files=@("$PSScriptRoot\native\FunctionalLab.cs",$identity)
    $sources=Get-FileHash -LiteralPath ($files+"$Build\Functional.manifest")
    & $csc @argsCsc /target:winexe /main:KernAid.Lab.FunctionalLab "/out:$Media\Funzioni.exe" "/win32manifest:$Build\Functional.manifest" @refs @files | Out-Host
    if($LASTEXITCODE){throw 'Test compilation failed.'}
    foreach($part in $sources){if((Get-FileHash -LiteralPath $part.Path).Hash -cne $part.Hash){throw 'Source changed.'}}
    [pscustomobject]@{Hash=(Get-FileHash -LiteralPath "$Media\Funzioni.exe").Hash;Sources=$sources}
}
