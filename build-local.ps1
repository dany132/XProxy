# Local-only XProxy 0.7.46 build. No publication, no app execution, no network.
[CmdletBinding(DefaultParameterSetName='Check')]
param(
    [Parameter(Mandatory=$true)][string]$Source,
    [Parameter(Mandatory=$true)][string]$GoExecutable,
    [Parameter(Mandatory=$true)][string]$GoArchive,
    [Parameter(ParameterSetName='Check')][switch]$CheckOnly,
    [Parameter(Mandatory=$true,ParameterSetName='Build')][switch]$Build,
    [Parameter(Mandatory=$true,ParameterSetName='Build')][string]$OutDirectory,
    [Parameter(Mandatory=$true,ParameterSetName='Build')][string]$ScratchDirectory
)
$ErrorActionPreference='Stop'
$version='0.7.46'
$expectedGo='go1.27.5'
$officialArchiveSHA='d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847'
function FullLocalPath([string]$p) {
    if($p -notmatch '^[A-Za-z]:\\' -or $p.Substring(2).Contains(':')) { throw 'Use an absolute ordinary local Windows path.' }
    return [IO.Path]::GetFullPath($p)
}
function Assert-Ordinary([string]$p,[bool]$dir) {
    $node=Get-Item -LiteralPath $p -Force
    if([bool]$node.PSIsContainer -ne $dir) {throw 'Expected ordinary file or directory.'}
    while($null -ne $node) {
        if(($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {throw 'Reparse points are not allowed in build inputs.'}
        if($node -is [IO.FileInfo]){$node=$node.Directory}else{$node=$node.Parent}
    }
}
function Is-Within([string]$parent,[string]$child) {
    $p=$parent.TrimEnd('\')+'\'
    return ($child.Equals($parent,[StringComparison]::OrdinalIgnoreCase) -or $child.StartsWith($p,[StringComparison]::OrdinalIgnoreCase))
}
function SHA-Stream($stream) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
}
function SHA-File([string]$file) {
    $s=[IO.File]::Open($file,'Open','Read','Read')
    try {return SHA-Stream $s} finally {$s.Dispose()}
}
function Local-SourceSnapshot([string]$root) {
    Assert-Ordinary $root $true
    $allowPath=Join-Path $root 'local-source-files.txt'
    Assert-Ordinary $allowPath $false
    $listed=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $hashes=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($line in [IO.File]::ReadAllLines($allowPath)) {
        if(!$line -or $line.StartsWith('#')){continue}
        if($line -cnotmatch '^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$' -or $line -match '(^|/)\.\.?(/|$)' -or !$listed.Add($line)){throw 'Malformed/duplicate local source allowlist.'}
        $path=Join-Path $root ($line.Replace('/','\'))
        Assert-Ordinary $path $false
        $hashes.Add($line,(SHA-File $path))
    }
    foreach($required in 'local-source-files.txt','build-local.ps1','app_version.go','go.mod','LICENSE','THIRD_PARTY.md','tools/local-reset/XProxy-Reset.bat') {
        if(!$listed.Contains($required)){throw "Missing required local source: $required"}
    }
    $actual=0
    foreach($item in Get-ChildItem -LiteralPath $root -Force -Recurse) {
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Unexpected link in local source.'}
        if($item.PSIsContainer){continue}
        $relative=$item.FullName.Substring($root.TrimEnd('\').Length+1).Replace('\','/')
        if(!$listed.Contains($relative)){throw 'Unexpected source file (use the exact reviewed local archive, not a checkout).'}
        $actual++
    }
    if($actual -ne $listed.Count) {throw 'Source inventory mismatch.'}
    return ,$hashes
}
function Verify-GoDistribution([string]$exe,[string]$archive) {
    Assert-Ordinary $exe $false
    Assert-Ordinary $archive $false
    if([IO.Path]::GetFileName($exe) -ine 'go.exe' -or (Split-Path (Split-Path $exe -Parent) -Leaf) -ine 'bin'){throw 'Use the official extracted Go Windows x64 compiler.'}
    $sdk=Split-Path (Split-Path $exe -Parent) -Parent
    Assert-Ordinary $sdk $true
    $expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $stream=[IO.File]::Open($archive,'Open','Read','Read')
    try {
        if((SHA-Stream $stream) -cne $officialArchiveSHA){throw 'Official Go 1.27.5 archive SHA-256 differs.'}
        $stream.Position=0
        $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
        try {
            foreach($entry in $zip.Entries) {
                if(!$entry.FullName.StartsWith('go/',[StringComparison]::Ordinal)){throw 'Unexpected official SDK member.'}
                if($entry.FullName.EndsWith('/')){continue}
                $rel=$entry.FullName.Substring(3)
                if($rel.Contains('\') -or $rel.Contains(':') -or $rel -match '(^|/)\.\.?(/|$)' -or !$expected.Add($rel)){throw 'Malformed SDK inventory.'}
                $dest=Join-Path $sdk ($rel.Replace('/','\'))
                $item=Get-Item -LiteralPath $dest -Force
                if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -ne $entry.Length) {throw 'Extracted SDK member differs.'}
                $z=$entry.Open()
                try {$zipSHA=SHA-Stream $z}finally{$z.Dispose()}
                if((SHA-File $dest) -cne $zipSHA){throw 'Extracted SDK SHA-256 differs from official archive.'}
            }
        }finally{$zip.Dispose()}
    }finally{$stream.Dispose()}
    $count=0
    foreach($item in Get-ChildItem -LiteralPath $sdk -Force -Recurse) {
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'SDK contains a link.'}
        if($item.PSIsContainer){continue}
        $rel=$item.FullName.Substring($sdk.TrimEnd('\').Length+1).Replace('\','/')
        if(!$expected.Contains($rel)){throw 'Unexpected extra file in extracted SDK.'}
        $count++
    }
    if($count -ne $expected.Count -or !$expected.Contains('bin/go.exe')){throw 'SDK inventory mismatch.'}
    Write-Output "Official Go 1.27.5 archive + $count SDK files verified."
}
function Verify-LocalBinary([string]$exe,[string]$root,[string]$go) {
    Assert-Ordinary $exe $false
    $item=Get-Item -LiteralPath $exe
    if($item.Length -lt 1024 -or $item.Length -gt 96MB){throw 'Unexpected local EXE size.'}
    $bytes=[IO.File]::ReadAllBytes($exe)
    if([BitConverter]::ToUInt16($bytes,0) -ne 0x5A4D){throw 'Missing Windows executable header.'}
    $pe=[BitConverter]::ToUInt32($bytes,60)
    if($pe -lt 64 -or $pe -gt ($bytes.Length-96)){throw 'Invalid PE offset.'}
    if([BitConverter]::ToUInt32($bytes,$pe) -ne 0x4550 -or [BitConverter]::ToUInt16($bytes,$pe+4) -ne 0x8664 -or [BitConverter]::ToUInt16($bytes,$pe+24) -ne 0x20b -or [BitConverter]::ToUInt16($bytes,$pe+24+68) -ne 2){throw 'Local executable must be native x64 Windows GUI PE.'}
    $latin=[Text.Encoding]::GetEncoding(28591)
    $text=$latin.GetString($bytes)
    if(!$text.Contains($version) -or !$text.Contains('dany132/XProxy')){throw 'Local EXE is missing expected source version/repository.'}
    foreach($name in 'LICENSE','THIRD_PARTY.md') {
        if(!$text.Contains($latin.GetString([IO.File]::ReadAllBytes((Join-Path $root $name))))){throw 'Embedded license notice is missing.'}
    }
    $info=(& $go version -m $exe | Out-String)
    if($LASTEXITCODE -ne 0 -or $info -notmatch '(?m)^.+:\s+go1\.27\.5\s*$' -or $info -notmatch '(?m)^\s*build\s+-tags=public_release,local_manual_release\s*$' -or $info -notmatch '(?m)^\s*build\s+GOOS=windows\s*$' -or $info -notmatch '(?m)^\s*build\s+GOARCH=amd64\s*$'){throw 'Local EXE build info does not prove expected Go, Windows x64 and local-only build marker.'}
    Write-Output 'Local PE, version, Go build info, build marker and embedded notices verified.'
}

$root=FullLocalPath $Source
$go=FullLocalPath $GoExecutable
$archive=FullLocalPath $GoArchive
$before=Local-SourceSnapshot $root
$versionSource=[IO.File]::ReadAllText((Join-Path $root 'app_version.go'))
if($versionSource -notmatch '(?m)^const appVersion = "0\.7\.46"\r?$' -or $versionSource -notmatch '(?m)^const appLocalManualRelease = true\r?$'){throw 'Expected local-only 0.7.46 behavioral marker.'}
if([IO.File]::ReadAllText((Join-Path $root 'go.mod')) -notmatch '(?m)^go 1\.27\.5\r?$'){throw 'Expected minimum Go 1.27.5.'}
Verify-GoDistribution $go $archive

# Only this script process/children see these changes; restore caller's env.
$set=@{GOOS='windows';GOARCH='amd64';GOAMD64='v1';CGO_ENABLED='0';GOENV='off';GOTOOLCHAIN='local';GOPROXY='off';GOSUMDB='off';GOWORK='off';GOTELEMETRY='off';GOFLAGS='';GOEXPERIMENT='';GODEBUG=''}
$drop=@('GOROOT','GOTOOLDIR','GOCACHEPROG','GOAUTH','GOPACKAGESDRIVER','GOFIPS140','GOPRIVATE','GONOPROXY','GONOSUMDB','GOINSECURE')
$old=@{}
try {
    if($Build) {
        $out=FullLocalPath $OutDirectory
        $scratch=FullLocalPath $ScratchDirectory
        foreach($candidate in $out,$scratch) {
            if(Test-Path -LiteralPath $candidate){throw 'Build destination and scratch must be new.'}
            Assert-Ordinary (Split-Path $candidate -Parent) $true
            if((Is-Within $root $candidate) -or (Is-Within $candidate $root) -or (Is-Within (Split-Path (Split-Path $go -Parent) -Parent) $candidate)){throw 'Do not write inside the reviewed source or official Go SDK.'}
        }
        if((Is-Within $out $scratch) -or (Is-Within $scratch $out)){throw 'Output and scratch directories must be separate.'}
        [IO.Directory]::CreateDirectory($scratch)|Out-Null
        foreach($leaf in 'tmp','cache','home','mod','stage'){[IO.Directory]::CreateDirectory((Join-Path $scratch $leaf))|Out-Null}
        $set.GOCACHE=Join-Path $scratch 'cache';$set.GOPATH=Join-Path $scratch 'home';$set.GOMODCACHE=Join-Path $scratch 'mod';$set.TEMP=Join-Path $scratch 'tmp';$set.TMP=$set.TEMP
    }
    foreach($name in @($set.Keys)+$drop) {
        $old[$name]=[Environment]::GetEnvironmentVariable($name,'Process')
        if($set.ContainsKey($name)){[Environment]::SetEnvironmentVariable($name,$set[$name],'Process')}else{[Environment]::SetEnvironmentVariable($name,$null,'Process')}
    }
    $reported=(& $go version | Out-String).Trim()
    if($LASTEXITCODE -ne 0 -or $reported -cne 'go version go1.27.5 windows/amd64'){throw 'Unexpected verified Go compiler version.'}
    if(!$Build){Write-Output "Read-only preflight OK: $($before.Count) source files; no app built.";return}
    $stage=Join-Path $scratch 'stage'
    $exe=Join-Path $stage 'XProxy-0.7.46-local.exe'
    Push-Location -LiteralPath $root
    try {
        & $go build -tags 'public_release,local_manual_release' -trimpath -buildvcs=false -ldflags '-H windowsgui -s -w -X main.appUpdateRepo=dany132/XProxy' -o $exe .
        if($LASTEXITCODE -ne 0){throw 'Local build failed; no output published or app launched.'}
    }finally{Pop-Location}
    Verify-LocalBinary $exe $root $go
    $after=Local-SourceSnapshot $root
    if($after.Count -ne $before.Count){throw 'Source changed during build.'}
    foreach($name in $before.Keys){if(!$after.ContainsKey($name) -or $after[$name] -cne $before[$name]){throw 'Source changed during build.'}}
    $bat=Join-Path $stage 'XProxy-Reset.bat'
    Copy-Item -LiteralPath (Join-Path $root 'tools/local-reset/XProxy-Reset.bat') -Destination $bat
    if((SHA-File $bat) -cne $before['tools/local-reset/XProxy-Reset.bat']){throw 'Reset BAT differs from reviewed source.'}
    $entries=@(Get-ChildItem -LiteralPath $stage -Force)
    if($entries.Count -ne 2){throw 'Local output must be exactly EXE and BAT.'}
    foreach($file in $exe,$bat){Write-Output "$(Split-Path $file -Leaf): $((Get-Item -LiteralPath $file).Length) bytes SHA-256 $(SHA-File $file)"}
    [IO.Directory]::Move($stage,$out)
    Write-Output 'Local build staged. Do not execute or deliver until normal antivirus verification and final QA succeed.'
}finally{
    foreach($name in $old.Keys){[Environment]::SetEnvironmentVariable($name,$old[$name],'Process')}
}
