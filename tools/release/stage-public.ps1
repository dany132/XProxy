[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Destination,
    [string]$Source = (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent)
)
$ErrorActionPreference='Stop'
$root=(Get-Item -LiteralPath $Source).FullName
$dest=[IO.Path]::GetFullPath($Destination)
if($dest.Equals($root,[StringComparison]::OrdinalIgnoreCase) -or $dest.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){
    throw 'Destination must be outside the source tree.'
}
if(Test-Path -LiteralPath $dest){throw 'Destination must not exist.'}
$parent=Get-Item -LiteralPath (Split-Path $dest -Parent)
$cursor=$parent
while($null -ne $cursor) {
    if($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Destination must not be in a junction or symlink.'}
    $cursor=$cursor.Parent
}
$tmp=Join-Path $parent.FullName ('.xproxy-public-'+[guid]::NewGuid().ToString('N'))
$paths=@(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'source-files.txt') -Encoding UTF8 | Where-Object { $_ -and -not $_.StartsWith('#') })
if($paths.Count -eq 0 -or @($paths | Sort-Object -Unique).Count -ne $paths.Count){throw 'Public allowlist is empty or contains duplicates.'}
$binaryAllow=@('xproxy.ico','xproxy_windows_amd64.syso')
$keyLabels=@('OPENSSH','ED25519','EC','RSA','DSA','ENCRYPTED') -join '|'
$patterns=@(
    ('-----BEGIN (?:'+$keyLabels+' )?PRIVATE'+'\s+KEY-----'),
    ('\bgh'+'[opusr]_[A-Za-z0-9]{30,}\b'),
    ('\bgithub'+'_pat_[A-Za-z0-9_]{40,}\b'),
    ('\bsk'+'-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b'),
    ('\b(?:AKIA|ASIA)'+'[A-Z0-9]{16}\b'),
    ('\bxox[baprs]'+'-[A-Za-z0-9-]{15,}\b'),
    ('\bAIza'+'[A-Za-z0-9_-]{35}\b'),
    ('(?i)C:\\Users\\'+'ADMIN\\'),
    ('(?i)\blib'+'file_[a-f0-9]{25,}\b')
)
try {
    New-Item -ItemType Directory -Path $tmp | Out-Null
    foreach($name in $paths) {
        if($name -cnotmatch '^(?:(?:tools/release|internal/setupbundle)/)?[.A-Za-z0-9_][A-Za-z0-9_.-]*$' -or
           $name -match '\.\.|(^|/)\.(?!gitignore$)' -or
           ($binaryAllow -notcontains $name -and $name -cne 'tools/release/cleanup-wrapper.windows.bat' -and $name -ne '.gitignore' -and $name -notmatch '(?:\.(?:go|mod|md|cmd|ps1|txt)|^LICENSE)$')){
            throw "Invalid path in public allowlist: $name"
        }
        $old=Join-Path $root $name
        $node=Get-Item -LiteralPath $old -Force
        if($node.PSIsContainer -or $node.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Non-regular input: $name"}
        $cursor=$node.Directory
        while($null -ne $cursor) {
            if($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Non-regular parent: $name"}
            $cursor=$cursor.Parent
        }
        $new=Join-Path $tmp $name
        [IO.Directory]::CreateDirectory((Split-Path $new -Parent)) | Out-Null
        Copy-Item -LiteralPath $old -Destination $new
    }
    foreach($name in $paths) {
        if($binaryAllow -contains $name) { continue }
        $new=Join-Path $tmp $name
        if((Get-Item -LiteralPath $new).Length -gt 2MB){throw "Unexpectedly large source: $name"}
        $txt=[IO.File]::ReadAllText($new,[Text.UTF8Encoding]::new($false,$true))
        if($txt.Contains([char]0)) {throw "Unexpected binary input: $name"}
        foreach($pattern in $patterns) {
            if($txt -match $pattern){throw "Potential private data or signing material in staging file: $name. Nothing published."}
        }
    }
    [IO.Directory]::Move($tmp,$dest)
    Write-Output "Staged $($paths.Count) allowlisted source files. Nothing was pushed."
    Write-Output $dest
} finally {
    if(Test-Path -LiteralPath $tmp) {
        $full=(Get-Item -LiteralPath $tmp).FullName
        if($full.Equals($tmp,[StringComparison]::OrdinalIgnoreCase) -and $full.StartsWith($parent.FullName+'\',[StringComparison]::OrdinalIgnoreCase) -and (Split-Path $full -Leaf) -match '^\.xproxy-public-[a-f0-9]{32}$'){
            Remove-Item -LiteralPath $full -Recurse -Force
        }
    }
}
