// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"strings"
)

// A manual bootstrap, not an installer or an updater. Never discover and run
// an application by wildcard, PATH, registry or task name. The exact sibling
// EXE is held read-only (no write/delete sharing) through image creation.
func portableResetBytes(version, digest string) ([]byte, error) {
	if !canonicalVersion.MatchString(version) || !releaseHasPortableReset(version) || !portableBuildDigest.MatchString(digest) {
		return nil, errors.New("invalid reset companion identity")
	}
	const script = `$ErrorActionPreference='Stop';
try {
  $sys=[Environment]::GetFolderPath('System');
  if(-not [Environment]::Is64BitProcess -or -not [string]::Equals($PSHOME,[IO.Path]::Combine($sys,'WindowsPowerShell\v1.0'),[StringComparison]::OrdinalIgnoreCase)){throw 'Use the standard Windows x64 command processor.'};
  $dir=[IO.Path]::GetFullPath($env:XPROXY_RESET_DIR);
  if($dir -notmatch '^[A-Za-z]:\\' -or $dir.Substring(2).Contains(':')){throw 'Use an ordinary local Windows folder.'};
  $p=[IO.Path]::Combine($dir,'@@EXE@@');
  function Assert-OrdinaryResetPath {for($n=[IO.FileInfo]::new($p);$null -ne $n;){if(-not $n.Exists -or ($n.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Place both original release files in the same ordinary local folder.'};if($n -is [IO.FileInfo]){$n=$n.Directory}else{$n=$n.Parent}}};
  Assert-OrdinaryResetPath;
  $f=[IO.File]::Open($p,'Open','Read','Read');
  try {
    $sha=[Security.Cryptography.SHA256]::Create();
    try{$h=[BitConverter]::ToString($sha.ComputeHash($f)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()};
    if($h -cne '@@SHA@@'){throw 'The portable EXE is from a different build. Nothing was run.'};
    Assert-OrdinaryResetPath;
    Write-Host 'XProxy: Enter = read-only inspection; type REMOVE for the removal preview; Q = cancel.';
    $answer=Read-Host;
    if([string]::IsNullOrEmpty($answer)){$flag='--xproxy-portable-reset-plan'}
    elseif($answer -ceq 'REMOVE'){$flag='--xproxy-portable-reset'}
    else{Write-Host 'Cancelled. Nothing was changed.';exit 0};
    $st=[Diagnostics.ProcessStartInfo]::new();
    $st.UseShellExecute=$false;$st.FileName=$p;$st.Arguments=$flag;$st.WorkingDirectory=$sys;
    Assert-OrdinaryResetPath;
    $proc=[Diagnostics.Process]::Start($st);try{$proc.WaitForExit();$rc=$proc.ExitCode}finally{$proc.Dispose()};exit $rc
  }finally{$f.Dispose()}
}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 2}`
	// Keep the command readable in source and produce a single well under
	// cmd.exe's 8191-character limit, with no executable variables interpolated.
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		lines = append(lines, strings.TrimSpace(line))
	}
	one := strings.NewReplacer("@@EXE@@", assetName(version), "@@SHA@@", digest).Replace(strings.Join(lines, " "))
	if len(one) > 7000 || strings.ContainsAny(one, "\r\n\x22%") {
		return nil, errors.New("invalid reset bootstrap command")
	}
	batch := "@echo off\r\nsetlocal DisableDelayedExpansion\r\nset \"__APPDIR__=\"\r\nset \"ERRORLEVEL=\"\r\nset \"XPROXY_RESET_SYS=%__APPDIR__%\"\r\nif not defined XPROXY_RESET_SYS exit /b 2\r\nset \"XPROXY_RESET_DIR=%~dp0\"\r\n" +
		"\"%XPROXY_RESET_SYS%WindowsPowerShell\\v1.0\\powershell.exe\" -NoLogo -NoProfile -Command \"" + one + "\"\r\nset \"XPROXY_RESET_RC=%errorlevel%\"\r\nif not \"%XPROXY_RESET_RC%\"==\"0\" pause\r\nexit /b %XPROXY_RESET_RC%\r\n"
	return []byte(batch), nil
}
