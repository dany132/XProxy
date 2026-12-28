param()
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'reset.windows.ps1';$bat=Join-Path $PSScriptRoot 'XProxy-Reset.bat'
$tokens=$null;$errors=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors);if($errors){throw 'Source syntax'}
$scriptText=[IO.File]::ReadAllText($source);$batText=[IO.File]::ReadAllText($bat);$m=[regex]::Matches($batText,'(?m)^::XPROXY-RESET-SOURCE-BEGIN\r?\n((?:\:PS [^\r\n]*\r?\n)+)::XPROXY-RESET-SOURCE-END\r?$');if($m.Count -ne 1 -or (($m[0].Groups[1].Value -replace '(?m)^:PS ','').Replace("`r`n","`n").TrimEnd() -cne $scriptText.Replace("`r`n","`n").TrimEnd())){throw 'BAT differs from audited source'}
if($batText -match '(?im)^(?!:PS).*\b(pause|runas|Invoke-WebRequest|ExecutionPolicy Bypass|Set-MpPreference)\b'){throw 'Unexpected launcher command'}
. $source
# Run only native handle fixture methods; never call Invoke-XProxyQuietReset.
Add-Type -TypeDefinition $script:NativeSource -Language CSharp
$root=Join-Path ([IO.Path]::GetTempPath()) ('XProxyResetFixture-'+[Guid]::NewGuid().ToString('N'))
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetSecurityDescriptorSddlForm(('O:'+$sid+'D:P(A;OICI;FA;;;'+$sid+')(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'))
if($PSVersionTable.PSVersion.Major -ge 6){[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($root),$acl)}else{[void][IO.Directory]::CreateDirectory($root,$acl)}
$state=Join-Path $root 'XProxy';[void][IO.Directory]::CreateDirectory($state)
$known=Join-Path $state 'preferences.json';$unknown=Join-Path $state 'personal-copy.txt';$outside=Join-Path $root 'outside.txt'
[IO.File]::WriteAllText($known,'known fixture');[IO.File]::WriteAllText($unknown,'personal fixture');[IO.File]::WriteAllText($outside,'untouched')
$script:Incomplete=$false;Clear-Tree $state 'profile' $sid $sid
if([IO.File]::Exists($known) -or ![IO.File]::Exists($unknown) -or [IO.File]::ReadAllText($outside) -cne 'untouched' -or !$script:Incomplete){throw 'Known inventory scope failed'}
# A replacement identity/hash pair must be retained.
$h=Get-Open $unknown $false $true;try{$hash=$h.Hash();$fileID=$h.Identity}finally{$h.Dispose()}
[IO.File]::WriteAllText($unknown,'replacement');$blocked=$false;try{Clear-OwnedFile $unknown $sid $hash $fileID}catch{$blocked=$true}
if(!$blocked -or [IO.File]::ReadAllText($unknown) -cne 'replacement'){throw 'Changed identity/hash escaped'}
# A hardlink into another fixture location must not be opened for deletion.
$link=Join-Path $state 'profiles.dpapi';$null=New-Item -ItemType HardLink -Path $link -Target $outside
$blocked=$false;try{Clear-OwnedFile $link $sid}catch{$blocked=$true}
if(!$blocked -or [IO.File]::ReadAllText($outside) -cne 'untouched'){throw 'Hardlink was not refused'}
# Remove fixture links/leaves by the exact pre-created paths only.
[IO.File]::Delete($link);[IO.File]::Delete($unknown);[IO.File]::Delete($outside);[IO.Directory]::Delete($state,$false)
$empty=Join-Path $root 'empty';[void][IO.Directory]::CreateDirectory($empty);$h=Get-Open $empty;try{$eid=$h.Identity}finally{$h.Dispose()};Clear-OwnedEmpty $empty $sid $eid;if([IO.Directory]::Exists($empty)){throw 'Empty dir retained'}
[IO.Directory]::Delete($root,$false)
'RESET FIXTURES PASS (no machine cleanup run)'