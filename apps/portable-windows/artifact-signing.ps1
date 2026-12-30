#requires -Version 7.2
# Public signing policy is supplied by the release operator, outside the package.
# The build never loads a key or retrieves an access token.
function Read-KernAidSigningProfile([string]$Path) {
    $file=Get-Item -LiteralPath $Path
    if($file -isnot [IO.FileInfo] -or $file.Length -gt 4096 -or
       $file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid signing profile file.'}
    $fields=@('Endpoint','CodeSigningAccountName','CertificateProfileName','SubjectSHA256','IdentityEku')
    $policy=@{}
    $json=[Text.Json.JsonDocument]::Parse([IO.File]::ReadAllText($file.FullName))
    try {
        foreach($p in $json.RootElement.EnumerateObject()){
            if($p.Name -cnotin $fields -or $policy.ContainsKey($p.Name) -or
               $p.Value.ValueKind -ne [Text.Json.JsonValueKind]::String){throw 'Invalid signing profile field.'}
            $policy[$p.Name]=$p.Value.GetString()
        }
    } finally {$json.Dispose()}
    if($policy.Count -ne $fields.Count -or
       $policy.Endpoint -cnotmatch '\Ahttps://[a-z][a-z0-9-]*\.codesigning\.azure\.net/?\z' -or
       $policy.CodeSigningAccountName -cnotmatch '\A[a-zA-Z0-9][a-zA-Z0-9-]{0,62}\z' -or
       $policy.CertificateProfileName -cnotmatch '\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}\z' -or
       $policy.SubjectSHA256 -notmatch '\A[0-9A-Fa-f]{64}\z' -or
       $policy.IdentityEku -cnotmatch '\A1\.3\.6\.1\.4\.1\.311\.97\.[0-9]{1,10}(\.[0-9]{1,10}){3}\z'){
        throw 'Invalid signing account, profile or publisher identity.'
    }
    return $policy
}

function Assert-KernAidPublisher($Signature,$Policy) {
    if($Signature.Status -ne 'Valid' -or $Signature.SignatureType -ne 'Authenticode' -or
       !$Signature.TimeStamperCertificate -or !$Signature.SignerCertificate){
        throw 'A valid embedded Authenticode signature with a timestamp is required.'
    }
    $cert=$Signature.SignerCertificate
    $subject=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.SubjectName.RawData))
    $ekus=@($cert.Extensions | Where-Object {$_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]} |
        ForEach-Object {$_.EnhancedKeyUsages} | ForEach-Object {$_.Value})
    if($subject -ine $Policy.SubjectSHA256 -or $Policy.IdentityEku -cnotin $ekus -or
       '1.3.6.1.5.5.7.3.3' -cnotin $ekus){throw 'Unexpected Authenticode publisher or certificate usage.'}
}

function Get-KernAidMicrosoftFile([string]$Path,[string]$Name) {
    $file=Get-Item -LiteralPath $Path
    if($file -isnot [IO.FileInfo] -or $file.Name -ine $Name -or $file.FullName -notmatch '\A[A-Za-z]:\\' -or
       $file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected signing tool path.'}
    $auth=Get-AuthenticodeSignature -LiteralPath $file.FullName
    if($auth.Status -ne 'Valid' -or $auth.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)'){
        throw 'Microsoft signature required on the signing tools.'
    }
    return $file.FullName
}

function Invoke-KernAidSignTool([string]$Tool,[string[]]$Arguments) {
    $info=[Diagnostics.ProcessStartInfo]::new($Tool)
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.WorkingDirectory=[Environment]::SystemDirectory
    $info.RedirectStandardOutput=$info.RedirectStandardError=$true
    $info.Environment['AZURE_LOGGING_ENABLE_LOG_FILE']='false'
    $info.Environment['AZURE_CORE_COLLECT_TELEMETRY']='no'
    foreach($name in @($info.Environment.Keys)){
        if($name -like 'KERNAID_*' -or $name -like 'AZURE_CLIENT_*' -or $name -eq 'AZURE_TOKEN_CREDENTIALS'){
            $null=$info.Environment.Remove($name)
        }
    }
    foreach($arg in $Arguments){$info.ArgumentList.Add($arg)}
    $process=[Diagnostics.Process]::Start($info)
    try {
        # Keep provider diagnostics and account details out of the build log.
        $stdout=$process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
        $stderr=$process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if(!$process.WaitForExit(150000)){
            $process.Kill($true)
            throw 'Signing tool timed out. Inspect the artifact before retrying.'
        }
        [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr))
        if($process.ExitCode -ne 0){throw "SignTool $($Arguments[0]) failed with exit $($process.ExitCode)."}
    } finally {$process.Dispose()}
}

function Add-KernAidArtifactSignature([string]$Binary,[hashtable]$Policy,[string]$Dlib,[string]$Work) {
    $sdk=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    $tool=Get-ChildItem -Path "$sdk\10.*\x64\signtool.exe" -File |
        Where-Object {[version]$_.Directory.Parent.Name -ge [version]'10.0.22621.0'} |
        Sort-Object -Property @{Expression={[version]$_.Directory.Parent.Name}} -Descending | Select-Object -First 1
    if(!$tool){throw 'Windows SDK x64 SignTool 10.0.22621 or later required.'}
    $exe=Get-KernAidMicrosoftFile $tool.FullName 'signtool.exe'
    $dll=Get-KernAidMicrosoftFile $Dlib 'Azure.CodeSigning.Dlib.dll'
    if(!(Get-Command az -CommandType Application -ErrorAction SilentlyContinue)){throw 'Azure CLI required for signing.'}
    $name=[IO.Path]::GetFileName($Binary)
    if($name -cnotin 'KernAid.exe','KernAid.Maintenance.exe'){throw 'Unexpected signing target.'}
    $metadata=[ordered]@{
        Endpoint=$Policy.Endpoint
        CodeSigningAccountName=$Policy.CodeSigningAccountName
        CertificateProfileName=$Policy.CertificateProfileName
        CorrelationId=('KernAid-'+$name+'-'+[guid]::NewGuid().ToString('N'))
        ExcludeCredentials=@('EnvironmentCredential','WorkloadIdentityCredential','ManagedIdentityCredential',
            'SharedTokenCacheCredential','VisualStudioCredential','VisualStudioCodeCredential',
            'AzurePowerShellCredential','AzureDeveloperCliCredential','InteractiveBrowserCredential')
    }
    $file=Join-Path $Work ($metadata.CorrelationId+'.json')
    $metadata|ConvertTo-Json|Out-File -LiteralPath $file -Encoding utf8 -NoClobber
    Invoke-KernAidSignTool $exe @('sign','/fd','SHA256','/tr','http://timestamp.acs.microsoft.com',
        '/td','SHA256','/dlib',$dll,'/dmdf',$file,$Binary)
    Invoke-KernAidSignTool $exe @('verify','/pa','/all','/tw',$Binary)
    Assert-KernAidPublisher (Get-AuthenticodeSignature -LiteralPath $Binary) $Policy
}
