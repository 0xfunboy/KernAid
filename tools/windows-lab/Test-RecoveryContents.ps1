#requires -Version 7.2
# Disposable in-memory binary resources only. No Hyper-V commands, disk
# readers, mount, registration, restoration, registry import or execution.
[CmdletBinding()]param()
$Module="$PSScriptRoot\RecoveryContents.ps1"
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. $Module
function Put-RecoveryAscii([byte[]]$data,[int]$index,[string]$word){[Text.Encoding]::ASCII.GetBytes($word).CopyTo($data,$index)}
function Put-RecoveryShort([byte[]]$data,[int]$index,[uint16]$v){[BitConverter]::GetBytes($v).CopyTo($data,$index)}
function Put-RecoveryInt([byte[]]$data,[int]$index,[uint32]$v){[BitConverter]::GetBytes($v).CopyTo($data,$index)}
function Put-RecoveryLong([byte[]]$data,[int]$index,[uint64]$v){[BitConverter]::GetBytes($v).CopyTo($data,$index)}
function Set-TestHeaderSum([byte[]]$data) {
    $value=0L
    for($i=0;$i -lt 508;$i+=4){$value=$value -bxor [long][BitConverter]::ToUInt32($data,$i)}
    Put-RecoveryInt $data 508 $value
}
function Set-TestXml([byte[]]$data,[string]$xml){
    $serialized=[Text.Encoding]::Unicode.GetBytes(([string][char]0xfeff)+$xml)
    Put-RecoveryLong $data 72 $serialized.Length
    $data[79]=2
    Put-RecoveryLong $data 80 1536
    Put-RecoveryLong $data 88 $serialized.Length
    $serialized.CopyTo($data,1536)
}
$efi=[byte[]]::new(4096)
Put-RecoveryAscii $efi 0 MZ
Put-RecoveryInt $efi 60 128
Put-RecoveryAscii $efi 128 PE
Put-RecoveryShort $efi 132 0x8664
Put-RecoveryShort $efi 134 1
Put-RecoveryShort $efi 148 240
Put-RecoveryShort $efi 150 2
Put-RecoveryShort $efi 152 0x20b
Put-RecoveryInt $efi 168 4100
Put-RecoveryInt $efi 208 8192
Put-RecoveryInt $efi 212 512
Put-RecoveryShort $efi 220 10
Put-RecoveryAscii $efi 392 '.text'
Put-RecoveryInt $efi 400 1024
Put-RecoveryInt $efi 404 4096
Put-RecoveryInt $efi 408 1024
Put-RecoveryInt $efi 412 512
Put-RecoveryInt $efi 428 0x60000020
$bcd=[byte[]]::new(12288)
Put-RecoveryAscii $bcd 0 regf
Put-RecoveryInt $bcd 4 5
Put-RecoveryInt $bcd 8 5
Put-RecoveryInt $bcd 20 1
Put-RecoveryInt $bcd 24 5
Put-RecoveryInt $bcd 32 1
Put-RecoveryInt $bcd 36 32
Put-RecoveryInt $bcd 40 8192
Put-RecoveryAscii $bcd 4096 hbin
Put-RecoveryInt $bcd 4104 4096
Put-RecoveryAscii $bcd 8192 hbin
Put-RecoveryInt $bcd 8196 4096
Put-RecoveryInt $bcd 8200 4096
[BitConverter]::GetBytes([int]-88).CopyTo($bcd,4128)
Put-RecoveryAscii $bcd 4132 nk
Put-RecoveryShort $bcd 4134 0x24
Put-RecoveryShort $bcd 4204 3
Put-RecoveryAscii $bcd 4208 BCD
Set-TestHeaderSum $bcd
$wim=[byte[]]::new(4096)
Put-RecoveryAscii $wim 0 MSWIM
Put-RecoveryInt $wim 8 208
Put-RecoveryInt $wim 12 0x10d00
Put-RecoveryShort $wim 40 1
Put-RecoveryShort $wim 42 1
Put-RecoveryInt $wim 44 1
Put-RecoveryLong $wim 48 256
Put-RecoveryLong $wim 56 512
Put-RecoveryLong $wim 64 256
Put-RecoveryLong $wim 96 256
Put-RecoveryLong $wim 104 1024
Put-RecoveryLong $wim 112 1024
$wim[103]=6
Put-RecoveryInt $wim 120 1
Set-TestXml $wim '<WIM><IMAGE INDEX="1"><NAME>Windows RE</NAME></IMAGE></WIM>'
$cases=[Collections.Generic.List[object]]::new()
function Test-Shape([string]$ID,[string]$Kind,[scriptblock]$change={},[string]$errorPattern=''){
    $data=(Get-Variable -Name $Kind -ValueOnly).Clone()
    $label=@{efi='Windows Boot Manager';bcd='BCD';wim='Windows RE'}[$Kind]
    $magic=@{efi='MZ';bcd='regf';wim='MSWIM'}[$Kind]
    & $change $data
    $fake=[pscustomobject]@{Data=$data}
    Add-Member -InputObject $fake -MemberType ScriptMethod -Name OpenFile -Value {
        param($name,$mode,$access)
        if($name -cne 'unused' -or $mode -cne 'Open' -or $access -cne 'Read'){throw 'Invalid open mode.'}
        [IO.MemoryStream]::new($this.Data,$false)
    }
    $actual=''
    try{
        $result=Read-IntegrityResource $fake unused $label $magic 4GB
        if($result.SHA256 -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)) -or
            $result.Bytes -ne $data.Length -or $result.Resource -cne $label){throw 'Digest or resource changed.'}
    } catch {
        if(!$errorPattern -or $_.Exception.Message -notmatch $errorPattern){throw}
        $actual=$_.Exception.Message
    }
    if($errorPattern -and !$actual){throw "Negative case wrongly accepted $ID."}
    $cases.Add([ordered]@{id=$ID;format=$Kind;rejected=[bool]$actual;reason=$actual})
    if(!$errorPattern){return $result.Structure}
}
$pe=Test-Shape 'valid' efi
if(!$pe.EntryInCode -or $pe.Sections -ne 1){throw 'Bad PE result.'}
Test-Shape 'machine' efi {param($b) Put-RecoveryShort $b 132 0x014c} 'machine'
Test-Shape 'subsystem' efi {param($b) Put-RecoveryShort $b 220 3} 'PE32'
Test-Shape 'offset' efi {param($b) Put-RecoveryInt $b 60 4294967295L} 'span'
Test-Shape 'entry outside code' efi {param($b) Put-RecoveryInt $b 168 6000} 'ambiguous'
Test-Shape 'non executable' efi {param($b) Put-RecoveryInt $b 428 0} 'executable'
Test-Shape 'raw outside file' efi {param($b) Put-RecoveryInt $b 412 4095} 'bounds'
Test-Shape 'entry in padding' efi {param($b) Put-RecoveryInt $b 408 4} 'executable'
$store=Test-Shape 'valid' bcd
if(!$store.SequenceMatched -or $store.Bins -ne 2){throw 'Bad hive result.'}
$dirty=Test-Shape 'unmatched sequence retained' bcd {param($b) $b[8]=4;Set-TestHeaderSum $b}
if($dirty.SequenceMatched){throw 'Dirty hive hidden.'}
Test-Shape 'checksum' bcd {param($b) $b[64]=1} 'checksum'
Test-Shape 'bin offset' bcd {param($b) Put-RecoveryInt $b 8196 8192} 'hive bin'
Test-Shape 'bin size' bcd {param($b) Put-RecoveryInt $b 4104 0} 'hive bin'
Test-Shape 'free root key' bcd {param($b) Put-RecoveryInt $b 4128 88} 'root key'
Test-Shape 'outside root' bcd {param($b) Put-RecoveryInt $b 36 0;Set-TestHeaderSum $b} 'root outside'
Test-Shape 'bad key size' bcd {param($b) Put-RecoveryShort $b 4204 8192} 'root key'
$recovery=Test-Shape 'valid' wim
if(!$recovery.CatalogMatched -or $recovery.BootIndex -ne 1 -or $recovery.Resources -ne 3){throw 'Bad WIM result.'}
Test-Shape 'split' wim {param($b) Put-RecoveryShort $b 42 2} 'header'
Test-Shape 'index' wim {param($b) Put-RecoveryInt $b 120 2} 'header'
Test-Shape 'absent boot metadata' wim {param($b) [array]::Clear($b,96,24)} 'outside'
Test-Shape 'overlapping offsets' wim {param($b) Put-RecoveryLong $b 104 688} 'overlap'
Test-Shape 'large offset' wim {param($b) Put-RecoveryLong $b 104 ([uint64]::MaxValue)} 'outside'
Test-Shape 'compressed XML' wim {param($b) $b[79]=6} 'XML resource'
Test-Shape 'catalog count' wim {param($b) Put-RecoveryInt $b 44 2} 'image count'
Test-Shape 'duplicate index' wim {param($b) Set-TestXml $b '<WIM><IMAGE INDEX="1"/><IMAGE INDEX="1"/></WIM>'} 'catalog'
Test-Shape 'forbidden DTD' wim {param($b) Set-TestXml $b '<!DOCTYPE WIM [<!ENTITY x "test">]><WIM><IMAGE INDEX="1">&x;</IMAGE></WIM>'} 'catalog'
Test-Shape 'not XML' wim {param($b) Set-TestXml $b 'hello'} 'catalog'
$writable=[IO.MemoryStream]::new()
try{
    $writable.SetLength(4096)
    try{
        Read-RecoverySpan $writable 0 64
        throw 'Accepted write access.'
    }catch{if($_.Exception.Message -ne 'Invalid read-only recovery span.'){throw}}
}finally{$writable.Dispose()}
$cases.Add([ordered]@{id='writable';format='all';rejected=$true;reason='Invalid read-only recovery span.'})
[pscustomobject]@{Source=(Get-FileHash -LiteralPath $Module).Hash;Utc=[datetime]::UtcNow;Scope='Synthetic in-memory resources only';Cases=$cases.Count;ExpectedRejections=@($cases|Where-Object {$_.rejected}).Count;Efi=$pe;Bcd=$store;WinRE=$recovery;Checks=$cases}
