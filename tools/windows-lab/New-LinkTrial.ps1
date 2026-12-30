#requires -Version 7.2
# Creates only private copies of the lab scripts. Does not connect to a guest.
# The port is chosen after compilation, absent from the product and validated
# as unused in the guest by both the preflight and the writer.
[CmdletBinding()]
param([Parameter(Mandatory)][guid]$CaseId)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='D:\ailab\KernAid-RC12-Lab'
$base=Join-Path $root 'Prove'
if($CaseId -eq [guid]::Empty -or !(Get-Acl -LiteralPath $root).AreAccessRulesProtected){throw 'Missing private trial'}
foreach($parent in 'D:\ailab',$root,$base){
    if((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'}
}
$dir=Join-Path $base ("Link-"+$CaseId.ToString('N'))
if(Test-Path -LiteralPath $dir){throw 'Choose a new trial'}
$port=Get-Random -Minimum 20000 -Maximum 48001
$pins=[ordered]@{
    GuestLink=@('FEA6FB49B6A2F5B4399C3F60E33B5B8D7B98AE90FB5395EA5A926DAC1D6B0D87',6)
    VerifyOnline=@('73EA00F976948B42AE40053F82E8A2CD06D5D8ACCBB9F4A467178F19D6AD555E',4)
}
$evidence=[ordered]@{CaseId=$CaseId;Port=$port}
[void](New-Item -ItemType Directory -Path $dir -ErrorAction Stop)
foreach($item in $pins.GetEnumerator()){
    $name=$item.Key
    $path=Join-Path $PSScriptRoot "rc11-link\$name.ps1"
    $encoding=[Text.UTF8Encoding]::new($true,$true)
    $source=[IO.File]::ReadAllText($path,$encoding).Replace([string][char]13,'')
    $bytes=$encoding.GetBytes($source)
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -cne $item.Value[0] -or
       [regex]::Matches($source,'49149').Count -ne $item.Value[1]){throw 'Wrong guest template'}
    $file=Join-Path $dir "$name.ps1"
    $out=[IO.File]::Open($file,'CreateNew','Write','None')
    try{
        $out.Write($encoding.GetPreamble())
        $out.Write($encoding.GetBytes($source.Replace('49149',[string]$port)))
        $out.Flush($true)
    }finally{$out.Dispose()}
    $evidence[$name]=(Get-FileHash -LiteralPath $file).Hash
}
$evidence|ConvertTo-Json|Out-File -LiteralPath "$dir\receipt.json" -NoClobber
[pscustomobject]@{Folder=$dir;CaseId=$CaseId;GuestLink=$evidence.GuestLink;VerifyOnline=$evidence.VerifyOnline}
