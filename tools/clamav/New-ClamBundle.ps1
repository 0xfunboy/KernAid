#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Destination,
    [string]$Definitions
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# Pinned after verification against the release metadata and Cisco Talos signature.
$archiveSha='90169F5E551010BFBD0208B50D9B2FA8988EF396CCCBD46B0CC8CAE03E22A4A4'
$prefix='clamav-1.5.5.win.x64/'
function Assert-PlainPath([string]$file) {
    $p=Get-Item -LiteralPath $file -Force
    while($null -ne $p){
        if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'}
        $p=if($p -is [IO.FileInfo]){$p.Directory}else{$p.Parent}
    }
}
Assert-PlainPath $Archive
if([IO.Path]::GetFullPath($Destination) -cne $Destination -or
   $Destination -notmatch '^D:\\ailab\\.+\\Antivirus$' -or
   (Test-Path -LiteralPath $Destination)){throw 'Use a fresh Antivirus folder in the lab'}
Assert-PlainPath (Split-Path -Parent $Destination)
$pins=[IO.File]::ReadAllText("$PSScriptRoot\..\..\apps\portable-windows\ClamPins.cs")
$entries=[regex]::Matches($pins,'\{@"([a-zA-Z0-9._\\-]+)","([0-9A-F]{64})"\}')
if($entries.Count -ne 27){throw 'Unexpected engine profile'}
$stream=[IO.File]::OpenRead((Get-Item -LiteralPath $Archive).FullName)
try{
    if((Get-FileHash -InputStream $stream).Hash -cne $archiveSha){throw 'Unverified archive'}
    $stream.Position=0
    $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read)
    try{
        $cache="$Destination\Definitions"
        $engine="$Destination\Engine"
        $license="$Destination\Licenses"
        New-Item -ItemType Directory -Path $Destination,$engine,$cache,$license | Out-Null
        foreach($row in $entries){
            $file=$row.Groups[1].Value
            $dest=Join-Path $engine ($file.Replace('\','_')+'.bin')
            $part=$zip.GetEntry($prefix+$file.Replace('\','/'))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($part,$dest)
            if((Get-FileHash -LiteralPath $dest).Hash -cne $row.Groups[2].Value){throw 'Invalid component hash'}
        }
        foreach($e in $zip.Entries){
            if($e.FullName.StartsWith($prefix) -and $e.FullName.Substring($prefix.Length) -cmatch '^(COPYING/COPYING\.[\w.-]+|COPYING\.txt|README\.md|NEWS\.md)$'){
                [IO.Compression.ZipFileExtensions]::ExtractToFile($e,(Join-Path $license $e.Name))
            }
        }
        if(!(Test-Path -LiteralPath "$license\COPYING.txt")){throw 'Missing license'}
    } finally {$zip.Dispose()}
}finally{$stream.Dispose()}
# These are a cache, not a trust anchor. The client must always authenticate
# each detached signature in its own workspace before using any definition.
if($Definitions) {
    Assert-PlainPath $Definitions
    foreach($name in 'main','daily','bytecode'){
        $src=Join-Path $Definitions "$name.cvd"
        Assert-PlainPath $src
        $data=[IO.File]::OpenRead($src)
        try{
            $header=[byte[]]::new(512)
            if($data.Read($header,0,512) -ne 512 -or [Text.Encoding]::ASCII.GetString($header) -cnotmatch '^ClamAV-VDB:[^:]+:([1-9][0-9]{0,7}):'){throw 'Invalid CVD'}
            $slot="$name-$($Matches[1])"
            $sign=Join-Path $Definitions "$slot.cvd.sign"
            Assert-PlainPath $sign
            New-Item -ItemType Directory -Path "$cache\$slot" | Out-Null
            Copy-Item -LiteralPath $src,$sign -Destination "$cache\$slot"
        }finally{$data.Dispose()}
    }
}
Copy-Item -LiteralPath "$PSScriptRoot\README.md" -Destination "$Destination\LEGGIMI.md"
[pscustomobject]@{Version='1.5.5';ArchiveSha256=$archiveSha;EngineFiles=$entries.Count;DefinitionsIncluded=[bool]$Definitions;Directory=$Destination}
