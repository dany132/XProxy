#~ Embedded by the release packer; not an independently executable installer.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

#~ Keep redirected diagnostics UTF-8 without changing the caller console codepage.
function Write-CleanupLine([string]$line) {
    if ([Console]::IsOutputRedirected) {
        $raw = [Text.Encoding]::UTF8.GetBytes($line+[Environment]::NewLine)
        [Console]::OpenStandardOutput().Write($raw,0,$raw.Length)
    } else { [Console]::WriteLine($line) }
}

#~ Only the fixed, first line from the verified helper can attest profile removal.
function Test-CleanupSuccessProfile([string]$details) {
    return ($details -cmatch '\AПрофили XProxy: (удалены|не найдены)\.\r?\n') -and
        ([regex]::Matches($details,'(?im)^Профили XProxy:').Count -eq 1)
}

function Write-CleanupResult([int]$status,[string]$details) {
    $message = 'Очистка не завершена. Настройки могли остаться.'
    if ($status -eq 0) { $message = 'Очистка подтверждённых компонентов завершена. Общие и неподтверждённые компоненты не удалялись.' }
    if ($status -eq 2) { $message = 'Очистка не началась или её результат не удалось проверить.' }
    Write-CleanupLine $message
    $printed = 0
    foreach ($line in ($details -split '\r?\n')) {
        if ($line -cmatch '^Профили XProxy: (удалены|не найдены|сохранены|очистка не подтверждена)\.$' -or
            ($status -ne 0 -and $line -cmatch '^Очистка не завершена: [^\p{C}]{1,240}$') -or
            $line -ceq 'Для завершения поставщик запросил перезагрузку. Сам очиститель не запускает перезагрузку.') {
            Write-CleanupLine $line
            $printed++
            if ($printed -ge 6) { break }
        }
    }
}

# BEGIN CLEANUP SELF STAGE
#~ Scope these actions to the stage this invocation created, never old stages.
#~ Ordinary users cannot modify any ancestor or leaf after these ACL checks.
function Remove-VerifiedCleanupStage([string]$programData,[string]$stage,
    [array]$files,[string]$reportHash,[string]$dirSDDL,[string]$fileSDDL,[string]$reportSDDL) {
    if ([IO.Path]::GetDirectoryName($stage) -cne $programData -or
        [IO.Path]::GetFileName($stage) -cnotmatch '^XProxyCleanup-stage-[0-9a-f]{32}$' -or
        $files.Count -ne 5 -or $reportHash -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Cleanup stage changed.'
    }
    Assert-OrdinaryDirectoryTree $stage
    Assert-CleanupParents $programData
    Assert-ExactACL $stage $true $dirSDDL

    $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $knownNames = @('XProxyCleanup.exe','xproxy-update-windows-amd64.json','xproxy-update-windows-amd64.json.sig',
        'xproxy-cleanup-authorization-windows-amd64.json','xproxy-cleanup-authorization-windows-amd64.json.sig')
    [void]$expected.Add('cleanup-report.txt')
    foreach ($f in $files) {
        if ($knownNames -cnotcontains $f.Target -or -not $expected.Add($f.Target)) {
            throw 'Cleanup stage changed.'
        }
    }
    #~ Before removing any file, require the entire inventory to be known.
    foreach ($item in [IO.Directory]::EnumerateFileSystemEntries($stage)) {
        if (-not $expected.Remove([IO.Path]::GetFileName($item))) { throw 'Cleanup stage changed.' }
    }
    if ($expected.Count -ne 0) { throw 'Cleanup stage changed.' }

    foreach ($f in $files) {
        $p = [IO.Path]::Combine($stage,$f.Target)
        Assert-ExactACL $p $false $fileSDDL
        Assert-Bytes (Read-OrdinaryFile $p $f.Length $f.Length) $f.Length $f.Hash
    }
    $report = [IO.Path]::Combine($stage,'cleanup-report.txt')
    Assert-ExactACL $report $false $reportSDDL
    if ((Get-CleanupSHA (Read-OrdinaryFile $report 1 65536)) -cne $reportHash) {
        throw 'Cleanup stage changed.'
    }

    #~ Keep the report until the other leaves have actually been removed.
    foreach ($f in $files) { [IO.File]::Delete([IO.Path]::Combine($stage,$f.Target)) }
    [IO.File]::Delete($report)
    [IO.Directory]::Delete($stage,$false)
}

function Finish-CleanupStage([int]$exitCode,[string]$details,[string]$report,[scriptblock]$removeArtifacts) {
    if ($exitCode -eq 0 -and -not (Test-CleanupSuccessProfile $details)) {
        $exitCode = 1
        $details = 'Профили XProxy: очистка не подтверждена.'
    } elseif ($exitCode -eq 0 -and $details -cmatch '(?m)^Для завершения поставщик запросил перезагрузку\. Сам очиститель не запускает перезагрузку\.\r?$') {
        $exitCode = 1
    }
    Write-CleanupResult $exitCode $details
    if ($exitCode -eq 0) {
        try {
            & $removeArtifacts
            Write-CleanupLine 'Служебные файлы этой очистки удалены.'
        } catch {
            $exitCode = 1
            Write-CleanupLine 'Служебная папка осталась: не удалось подтвердить или удалить её файлы.'
        }
    }
    if ($exitCode -ne 0 -and [IO.File]::Exists($report)) {
        Write-CleanupLine ('Отчёт очистки (для администратора): '+$report)
    }
    return $exitCode
}
# END CLEANUP SELF STAGE

$anchor = [Collections.Generic.List[Microsoft.Win32.SafeHandles.SafeFileHandle]]::new()
try {
    if (-not [Environment]::Is64BitProcess -or -not $xcBatchPath) { throw 'Use the official signed XProxy cleanup BAT for Windows x64.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Cleanup requires an already elevated Windows token.'
    }
    $batPath = [IO.Path]::GetFullPath([string]$xcBatchPath)
    if ($batPath -notmatch '^[A-Za-z]:\\' -or $batPath.Length -gt 520 -or $batPath.Substring(2).Contains(':') -or
        [IO.Path]::GetExtension($batPath) -ine '.bat') { throw 'Use an ordinary local Windows BAT file.' }
    $source = [IO.Path]::GetDirectoryName($batPath)
    $programFiles = [IO.Path]::GetFullPath([Environment]::GetFolderPath('ProgramFiles'))
    $programData = [IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData'))
    if ([IO.Path]::GetPathRoot($programData) -ine [IO.Path]::GetPathRoot($programFiles)) { throw 'Unexpected ProgramData volume.' }
    $dirSDDL = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $fileSDDL = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
    $accessOwner = [Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner
    $dirACL = [Security.AccessControl.DirectorySecurity]::new()
    $dirACL.SetSecurityDescriptorSddlForm($dirSDDL, $accessOwner)
    $fileACL = [Security.AccessControl.FileSecurity]::new()
    $fileACL.SetSecurityDescriptorSddlForm($fileSDDL, $accessOwner)

    function Assert-OrdinaryDirectoryTree([string]$path) {
        if ($path -notmatch '^[A-Za-z]:\\') { throw 'Open the official BAT from a regular local Windows folder.' }
        $volume = [IO.Path]::GetPathRoot($path)
        if ([IO.DriveInfo]::new($volume).DriveType -ne [IO.DriveType]::Fixed) { throw 'A local fixed drive is required.' }
        $p = [IO.DirectoryInfo]::new($path)
        while ($p) {
            $a = [IO.File]::GetAttributes($p.FullName)
            if (-not ($a -band [IO.FileAttributes]::Directory) -or ($a -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'An expected ordinary directory is missing or redirected.'
            }
            $p = $p.Parent
        }
    }

    function Assert-CleanupParents([string]$path) {
        $trusted = @('S-1-5-32-544','S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        $p = [IO.DirectoryInfo]::new($path)
        $first = $true
        while ($p) {
            $acl = [Security.AccessControl.RawSecurityDescriptor]::new(
                ([IO.Directory]::GetAccessControl($p.FullName,$accessOwner)).GetSecurityDescriptorBinaryForm(),0)
            if (!$acl.Owner -or !$acl.DiscretionaryAcl -or $trusted -notcontains $acl.Owner.Value) { throw 'Unexpected ProgramData owner.' }
            $mask = 0x500d0150
            if ($first) { $mask = $mask -bor 6 }
            foreach ($ace in $acl.DiscretionaryAcl) {
                if ($ace -isnot [Security.AccessControl.CommonAce]) { throw 'Unexpected ProgramData ACL.' }
                if ($ace.AceQualifier -cne 'AccessAllowed' -or ([int]$ace.AceFlags -band 8) -or
                    ($ace.AccessMask -band $mask) -eq 0 -or $trusted -contains $ace.SecurityIdentifier.Value) { continue }
                if ($first -and $ace.AccessMask -eq 0x116 -and [int]$ace.AceFlags -eq 2 -and
                    $ace.SecurityIdentifier.Value -ceq 'S-1-5-32-545') { continue }
                throw 'Unexpected ProgramData ACL.'
            }
            $first = $false
            $p = $p.Parent
        }
    }

    function Assert-ExactACL([string]$path, [bool]$directory, [string]$sddl) {
        if ($directory) { $acl = [IO.Directory]::GetAccessControl($path, $accessOwner) }
        else { $acl = [IO.File]::GetAccessControl($path, $accessOwner) }
        $actual = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        $expected = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
        if (-not $acl.AreAccessRulesProtected -or $actual.Owner.Value -cne $expected.Owner.Value -or -not $actual.DiscretionaryAcl) {
            throw 'The cleanup staging path is not protected; it has not been changed.'
        }
        $a = [byte[]]::new($actual.DiscretionaryAcl.BinaryLength)
        $b = [byte[]]::new($expected.DiscretionaryAcl.BinaryLength)
        $actual.DiscretionaryAcl.GetBinaryForm($a,0)
        $expected.DiscretionaryAcl.GetBinaryForm($b,0)
        if ([Convert]::ToBase64String($a) -cne [Convert]::ToBase64String($b)) {
            throw 'The cleanup staging ACL is not the expected protected ACL.'
        }
    }

    #~ In-memory P/Invoke only. No elevated Add-Type invocation/compiler or
    #~ temporary executable source under the user's writable TEMP directory.
    $assemblyName = [Reflection.AssemblyName]::new('XProxyCleanupReadOnlyNative')
    $assembly = [AppDomain]::CurrentDomain.DefineDynamicAssembly($assemblyName,[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $module = $assembly.DefineDynamicModule($assemblyName.Name)
    $type = $module.DefineType('XProxyCleanupNative',[Reflection.TypeAttributes]'Public, Abstract, Sealed')
    $static = [Reflection.MethodAttributes]'Public, Static, PinvokeImpl'
    $call = [Runtime.InteropServices.CallingConvention]::Winapi
    $unicode = [Runtime.InteropServices.CharSet]::Unicode
    $m = $type.DefinePInvokeMethod('CreateFile','kernel32.dll',$static,[Reflection.CallingConventions]::Standard,
        [IntPtr],[type[]]@([string],[uint32],[uint32],[IntPtr],[uint32],[uint32],[IntPtr]),$call,$unicode)
    $m.SetImplementationFlags($m.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
    $m = $type.DefinePInvokeMethod('GetFileInformationByHandle','kernel32.dll',$static,[Reflection.CallingConventions]::Standard,
        [bool],[type[]]@([IntPtr],[IntPtr]),$call,$unicode)
    $m.SetImplementationFlags($m.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
    $native = $type.CreateType()

    #~ Hold the stock Microsoft child and each parent against rename/delete.
    #~ ProgramData stays nonempty and cannot acquire a reparse point.
    function Hold-CleanupAnchor([string]$path) {
        $dirs = [Collections.Generic.Stack[string]]::new()
        for ($d = [IO.DirectoryInfo]::new($path); $d; $d = $d.Parent) { $dirs.Push($d.FullName) }
        $info = [Runtime.InteropServices.Marshal]::AllocHGlobal(52)
        try {
            foreach ($item in $dirs) {
                $h = $native::CreateFile($item,0x81,3,[IntPtr]::Zero,3,0x02200000,[IntPtr]::Zero)
                $safe = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new($h,$true)
                $anchor.Add($safe)
                if ($safe.IsInvalid -or -not $native::GetFileInformationByHandle($h,$info) -or
                    ([Runtime.InteropServices.Marshal]::ReadInt32($info,0) -band 0x450) -ne 0x10) {
                    throw 'ProgramData directory is missing or redirected.'
                }
            }
        } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($info) }
    }


    function Get-CleanupSHA([byte[]]$bytes) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose() }
    }

    function Read-OrdinaryFile([string]$path, [long]$min, [long]$max) {
        #~ FILE_FLAG_OPEN_REPARSE_POINT: never follow a file-level redirect. Use
        #~ only this open handle for the type, link count, length and bytes.
        $raw = $native::CreateFile($path,[uint32]2147483648,1,[IntPtr]::Zero,3,0x200000,[IntPtr]::Zero)
        $safe = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new($raw,$true)
        try {
            if ($safe.IsInvalid) { throw 'A required cleanup file could not be opened.' }
            $info = [Runtime.InteropServices.Marshal]::AllocHGlobal(52)
            try {
                if (-not $native::GetFileInformationByHandle($safe.DangerousGetHandle(),$info) -or
                    ([Runtime.InteropServices.Marshal]::ReadInt32($info,0) -band 0x410) -ne 0 -or
                    [Runtime.InteropServices.Marshal]::ReadInt32($info,40) -ne 1) {
                    throw 'A cleanup file is redirected, hard-linked, or not a regular file.'
                }
            } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($info) }
            $f = [IO.FileStream]::new($safe,[IO.FileAccess]::Read)
            try {
                if ($min -lt 1 -or $max -gt 140000000 -or $f.Length -lt $min -or $f.Length -gt $max) { throw 'A cleanup file has unexpected length.' }
                $b = [byte[]]::new([int]$f.Length)
                $i = 0
                while ($i -lt $b.Length) {
                    $n = $f.Read($b,$i,$b.Length-$i)
                    if ($n -le 0) { throw 'A cleanup file ended unexpectedly.' }
                    $i += $n
                }
                if ($f.ReadByte() -ne -1) { throw 'A cleanup file gained unexpected data.' }
                return ,$b
            } finally { $f.Dispose() }
        } finally { $safe.Dispose() }
    }

    function Assert-Bytes([byte[]]$bytes,[long]$length,[string]$hash) {
        if ($bytes.Length -ne $length -or (Get-CleanupSHA $bytes) -cne $hash) {
            throw 'An embedded cleanup file does not match the authorized package.'
        }
    }

    function Read-EmbeddedPayload([string]$path) {
        #~ The elevated loader already contains this fixed script. Only inert
        #~ ASCII data is reopened from the BAT, never commands or PowerShell.
        $zipLength = [int]@@XPROXY_PAYLOAD_SIZE@@
        if ($zipLength -lt 1 -or $zipLength -gt 100663296) { throw 'Invalid embedded payload size.' }
        $encodedLength = [int](4 * [Math]::Ceiling($zipLength/3.0))
        $limit = $encodedLength + [int](6*[Math]::Ceiling($encodedLength/512.0)) + 65536
        $data = Read-OrdinaryFile $path $encodedLength $limit
        $text = [Text.Encoding]::ASCII.GetString($data)
        $crlf = "`r`n"
        $open = $crlf+'::XPROXY-PAYLOAD-V1-BEGIN'+$crlf
        $close = $crlf+'::XPROXY-PAYLOAD-V1-END'+$crlf
        $i = $text.IndexOf($open,[StringComparison]::Ordinal)
        if ($i -lt 0 -or $text.IndexOf($open,$i+$open.Length,[StringComparison]::Ordinal) -ge 0) { throw 'Missing or duplicate embedded cleanup payload.' }
        $i += $open.Length
        $j = $text.IndexOf($close,$i,[StringComparison]::Ordinal)
        if ($j -le $i -or $text.Substring($j+$close.Length) -cnotmatch '^::XPROXY-SIGNATURE-V1 [0-9a-f]{128}\r\n\z') {
            throw 'Embedded cleanup payload framing is invalid.'
        }
        $builder = [Text.StringBuilder]::new($encodedLength)
        foreach ($line in $text.Substring($i,$j-$i).Split([string[]]@($crlf),[StringSplitOptions]::None)) {
            $remaining = $encodedLength - $builder.Length
            if ($remaining -le 0 -or $line.Length -ne 4+[Math]::Min(512,$remaining) -or
                $line -cnotmatch '^rem [A-Za-z0-9+/]+={0,2}$' -or ($remaining -gt 512 -and $line.Contains('='))) {
                throw 'Embedded cleanup payload framing is invalid.'
            }
            [void]$builder.Append($line.Substring(4))
        }
        if ($builder.Length -ne $encodedLength) { throw 'Embedded cleanup payload framing is invalid.' }
        $compressed = [Convert]::FromBase64String($builder.ToString())
        if ($compressed.Length -ne $zipLength -or (Get-CleanupSHA $compressed) -cne '@@XPROXY_PAYLOAD_SHA256@@') {
            throw 'Embedded cleanup payload does not match the release.'
        }
        return ,$compressed
    }

    $files = @(
@@XPROXY_FILES@@
    )
    Assert-OrdinaryDirectoryTree $source
    Assert-OrdinaryDirectoryTree $programData
    Hold-CleanupAnchor ([IO.Path]::Combine($programData,'Microsoft'))
    Assert-CleanupParents $programData
    $payload = @{}
    #~ Authenticate the compressed frame before inflation and all five members
    #~ before creating any directory. There are no archive paths to extract.
    $compressed = Read-EmbeddedPayload $batPath
    $payloadStream = [IO.MemoryStream]::new($compressed,$false)
    $gzip = [IO.Compression.GZipStream]::new($payloadStream,[IO.Compression.CompressionMode]::Decompress)
    $reader = [IO.BinaryReader]::new($gzip)
    try {
        $magic = 'XProxyCleanupPayload/v1'+[char]10
        if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes($magic.Length)) -cne $magic -or $files.Count -ne 5) { throw 'Invalid embedded cleanup payload format.' }
        foreach ($f in $files) {
            if ($f.Length -lt 1 -or $f.Length -gt 100663296 -or $reader.ReadUInt32() -ne $f.Length) {
                throw 'Embedded cleanup member length is invalid.'
            }
            $b = $reader.ReadBytes([int]$f.Length)
            Assert-Bytes $b $f.Length $f.Hash
            $payload[$f.Target] = $b
        }
        if ($gzip.ReadByte() -ne -1) { throw 'Unexpected extra embedded cleanup data.' }
    } finally { $reader.Dispose(); $gzip.Dispose(); $payloadStream.Dispose() }
    $stage = [IO.Path]::Combine($programData,('XProxyCleanup-stage-'+[Guid]::NewGuid().ToString('N')))
    if ([IO.Directory]::Exists($stage) -or [IO.File]::Exists($stage)) { throw 'A unique cleanup stage already exists.' }
    [void][IO.Directory]::CreateDirectory($stage,$dirACL)
    Assert-OrdinaryDirectoryTree $stage
    Assert-ExactACL $stage $true $dirSDDL
    foreach ($f in $files) {
        $p = [IO.Path]::Combine($stage,$f.Target)
        $stream = [IO.FileStream]::new($p,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,
            [IO.FileShare]::None,65536,[IO.FileOptions]::WriteThrough,$fileACL)
        try {
            $b = $payload[$f.Target]
            $stream.Write($b,0,$b.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        Assert-ExactACL $p $false $fileSDDL
        Assert-Bytes (Read-OrdinaryFile $p $f.Length $f.Length) $f.Length $f.Hash
    }
    $helper = [IO.Path]::Combine($stage,'XProxyCleanup.exe')
    #~ No shell association, path search or user-module cmdlet is involved in
    #~ executing the authenticated, protected helper under this elevated token.
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $helper
    $start.Arguments = '--xproxy-legacy-cleanup'
    $start.WorkingDirectory = $stage
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $run = [Diagnostics.Process]::Start($start)
    try { $run.WaitForExit(); $exitCode = $run.ExitCode }
    finally { $run.Dispose() }

    $report = [IO.Path]::Combine($stage,'cleanup-report.txt')
    $reportSDDL = $fileSDDL
    $reportHash = ''
    $details = ''
    if ([IO.File]::Exists($report)) {
        try {
            Assert-ExactACL $report $false $reportSDDL
            $reportBytes = Read-OrdinaryFile $report 1 65536
            $reportHash = Get-CleanupSHA $reportBytes
            $details = [Text.UTF8Encoding]::new($false,$true).GetString($reportBytes)
        } catch { }
    }
    $exitCode = Finish-CleanupStage $exitCode $details $report {
        Remove-VerifiedCleanupStage $programData $stage $files $reportHash $dirSDDL $fileSDDL $reportSDDL
    }
    if ([IO.Directory]::Exists([IO.Path]::Combine($programFiles,'XProxyCleanup')) -or
        [IO.Directory]::Exists([IO.Path]::Combine($programFiles,'XProxyLegacyVendorCleanup'))) {
        Write-CleanupLine 'Прежние служебные папки в Program Files сохранены: их содержимое не проверено.'
    }
    exit $exitCode
} catch {
    [Console]::Error.WriteLine('Очистка не запущена: не подтверждены временная папка или данные BAT.')
    Write-CleanupResult 2 ''
    exit 2
} finally { foreach ($h in $anchor) { $h.Dispose() } }
