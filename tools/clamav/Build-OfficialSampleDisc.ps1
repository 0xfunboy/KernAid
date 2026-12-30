#requires -Version 7.2
# Offline preparation only. A byte-exact keyless ZIP is separate from the
# benign ClamAV vendor test fixture. No signature, scanner or policy changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateRange(66,99)][int]$Revision,
    [Parameter(Mandatory)][ValidateRange(65,999)][int]$Number,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-F]{64}$')][string]$ExpectedZip
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\windows-lab\LabHost.ps1"
$kit="$road\Repair-$Revision"
$iso="$road\KernAid-Repair-$Revision.iso"
$out="$root\KernAid-Windows-P$Number"
$archive="$out\KernAid-Windows-P$Number-SENZA-CHIAVE.zip"
$builder="$root\TestData\KernAid-0.2.0\LabDisc.cs"
$fixture="$road\AV67\media\clam.pdf"
foreach($item in $road,$archive,$builder,$fixture){Assert-LabPath $item}
if((Test-Path -LiteralPath $kit) -or (Test-Path -LiteralPath $iso) -or
   (Get-FileHash -LiteralPath $archive).Hash -cne $ExpectedZip -or
   (Get-FileHash -LiteralPath $builder).Hash -cne 'D535D6BBE7F98C45CBAF510741E1E92841615CDA7855657E8331A351360F1B1D' -or
   (Get-FileHash -LiteralPath $fixture).Hash -cne 'C46D28B54A8EFE5821125E9002C6DE29F52F5AD736625637326E47CEB49A07E7'){
    throw 'Require a fresh destination, exact package, builder and upstream ClamAV 1.5.5 unit test PDF.'
}
$build="$kit\build"
$media="$kit\media"
$oldT=$env:TEMP
$oldTmp=$env:TMP
try{
    New-Item -ItemType Directory -Path $build,$media | Out-Null
    $env:TMP=$env:TEMP=$build
    $zip=[IO.Compression.ZipFile]::OpenRead($archive)
    try{
        $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($file in $zip.Entries){
            if($file.FullName -match '\\|:|(^|/)\.\.?/|^/|\.private$|\.hsb$' -or !$names.Add($file.FullName)){throw 'Invalid keyless ZIP'}
        }
        [IO.Compression.ZipFileExtensions]::ExtractToDirectory($zip,"$media\App")
        foreach($file in $zip.Entries){
            $stream=$file.Open()
            try{if((Get-FileHash -InputStream $stream).Hash -cne (Get-FileHash -LiteralPath "$media\App\$($file.FullName)").Hash){throw 'Extraction changed'}}
            finally{$stream.Dispose()}
        }
    }finally{$zip.Dispose()}
    $appHashes=[ordered]@{}
    foreach($name in 'KernAid.exe','KernAid.Maintenance.exe'){
        if((Get-AuthenticodeSignature -LiteralPath "$media\App\$name").Status -ne 'Valid'){throw 'Invalid signature'}
        $appHashes[$name]=(Get-FileHash -LiteralPath "$media\App\$name").Hash
    }
    [IO.File]::Copy($fixture,"$media\clam.pdf")
    $folder="KernAidAV$Revision"
    [IO.File]::WriteAllText("$build\Vendor.cs","namespace KernAid.Lab { internal static class VendorTrial { internal const string Folder=""$folder""; } }")
    $csc="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    $flags=@('/nologo','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+','/optimize+')
    & $csc @flags /target:winexe /define:CLAMAV_VENDOR_TRIAL /r:System.Management.dll /r:System.Windows.Forms.dll "/out:$media\Campioni.exe" "$PSScriptRoot\GuestSamples.cs" "$build\Vendor.cs"
    if($LASTEXITCODE){throw 'Test compilation failed'}
    $src=[IO.File]::ReadAllText($builder).Replace('image.VolumeName="KERNAID_QA";','image.VolumeName="KERNAID_FIX";').Replace('64*1024*1024','620*1024*1024')
    if(!$src.Contains('image.VolumeName="KERNAID_FIX";')){throw 'Wrong label'}
    [IO.File]::WriteAllText("$build\Disc.cs",$src)
    & $csc @flags /target:exe /r:Microsoft.CSharp.dll "/out:$build\Disc.exe" "$build\Disc.cs"
    if($LASTEXITCODE){throw 'Builder error'}
    & "$build\Disc.exe" $media $iso $build | Out-Host
    if($LASTEXITCODE){throw 'Image creation failed'}
    $meta=[ordered]@{Revision=$Revision;Edition="P$Number";Zip=$ExpectedZip;Files=$names.Count;App=$appHashes
        Fixture='ClamAV 1.5.5 unit_tests/input/clamav_hdb_scanfiles/clam.pdf'
        PDF=(Get-FileHash -LiteralPath "$media\clam.pdf").Hash;Controls=30;Folder=$folder
        Checker=(Get-FileHash -LiteralPath "$media\Campioni.exe").Hash;Iso=(Get-FileHash -LiteralPath $iso).Hash}
    $meta|ConvertTo-Json -Depth 4|Out-File -LiteralPath "$kit\media.json" -NoClobber
    $meta.Iso
}finally{$env:TEMP=$oldT;$env:TMP=$oldTmp}
