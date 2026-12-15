#![cfg(windows)]

use kernaid_windows_pack::resident::{
    COLLECTORS, CollectorKind, POWERSHELL, POWERSHELL_PREFIX_ARGS, validate_projection,
};
use std::process::Command;

#[test]
fn bitlocker_projection_requires_successful_cim_status_and_an_os_volume() {
    let collector = "windows.bitlocker.state";
    let script = COLLECTORS
        .iter()
        .find_map(|spec| match spec.kind {
            CollectorKind::PowerShell(script) if spec.collector == collector => Some(script),
            _ => None,
        })
        .expect("fixed BitLocker collector")
        .replace("Get-CimInstance", "Get-SyntheticInstance")
        .replace("Invoke-CimMethod", "Invoke-SyntheticMethod");
    // Substitute the CIM calls before starting PowerShell. No host drives are queried.
    let harness = r#"
function Get-SyntheticInstance {
  param($ClassName, $Namespace, $ErrorAction)
  switch ($ClassName) {
    'Win32_OperatingSystem' { [pscustomobject]@{SystemDrive='C:'} }
    'Win32_LogicalDisk' { [pscustomobject]@{DeviceID='C:';DriveType=3} }
    'Win32_EncryptableVolume' {
      if ($case -eq 'empty') { return }
      $drive=if ($case -eq 'no-os') {'D:'} else {'C:'}
      $protection=if ($case -ne 'no-protection') {1}
      [pscustomobject]@{DriveLetter=$drive;ProtectionStatus=$protection}
    }
  }
}
function Invoke-SyntheticMethod {
  param($InputObject, $MethodName, $Arguments, $ErrorAction)
  $result=@{ReturnValue=0}
  if ($MethodName -eq 'GetLockStatus') {
    if ($case -ne 'no-lock') { $result.LockStatus=[int]($case -eq 'locked') }
    if ($case -eq 'lock-error') { $result.ReturnValue=1 }
  } elseif ($MethodName -eq 'GetConversionStatus') {
    if ($case -ne 'no-state') { $result.ConversionStatus=1 }
    if ($case -ne 'no-percent') { $result.EncryptionPercentage=100 }
    if ($case -eq 'conversion-error') { $result.ReturnValue=1 }
    if ($case -eq 'no-result') { $result.Remove('ReturnValue') }
  }
  [pscustomobject]$result
}
foreach ($case in 'unlocked','locked','empty','no-os','no-protection','no-lock',
                  'no-state','no-percent','lock-error','conversion-error','no-result') {
  & { __COLLECTOR__ }
}
"#;
    let result = Command::new(POWERSHELL)
        .args(POWERSHELL_PREFIX_ARGS)
        .arg(harness.replace("__COLLECTOR__", &script))
        .output()
        .expect("run PowerShell with synthetic CIM responses");
    assert!(result.status.success());
    let stdout = String::from_utf8(result.stdout).expect("UTF-8 projections");
    let rows = stdout.lines().collect::<Vec<_>>();
    assert_eq!(rows.len(), 11);
    for row in &rows {
        validate_projection(collector, row).expect("schema-valid BitLocker projection");
    }
    assert!(rows[0].contains(r#""lockStatus":"Unlocked""#));
    assert!(rows[1].contains(r#""lockStatus":"Locked""#));
    for row in &rows[2..] {
        assert_eq!(*row, r#"{"queryState":"unavailable","volumes":[]}"#);
    }
}
