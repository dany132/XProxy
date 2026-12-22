# Embedded by the release packer; not an independently executable installer.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
try {
    if (-not [Environment]::Is64BitProcess -or -not $xcSourceHome) { throw 'Use the BAT from the official extracted x64 cleanup archive.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Cleanup requires an already elevated Windows token.'
    }
    $source = [IO.Path]::GetFullPath([string]$xcSourceHome).TrimEnd('\')
    $programFiles = [IO.Path]::GetFullPath([Environment]::GetFolderPath('ProgramFiles'))
    $dirSDDL = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
    $fileSDDL = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
    $accessOwner = [Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner
    $dirACL = [Security.AccessControl.DirectorySecurity]::new()
    $dirACL.SetSecurityDescriptorSddlForm($dirSDDL, $accessOwner)
    $fileACL = [Security.AccessControl.FileSecurity]::new()
    $fileACL.SetSecurityDescriptorSddlForm($fileSDDL, $accessOwner)

    function Assert-OrdinaryDirectoryTree([string]$path) {
        if ($path -notmatch '^[A-Za-z]:\\') { throw 'Extract the archive to a regular local Windows folder.' }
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

    function Assert-WindowsProgramFilesACL([string]$path) {
        # The protected child alone cannot protect against a writable parent.
        # Allow Windows' standard owners and only trusted administrators,
        # LocalSystem or TrustedInstaller to manipulate this parent.
        $trusted = @('S-1-5-32-544','S-1-5-18','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        $p = [IO.DirectoryInfo]::new($path)
        $first = $true
        while ($p) {
            $acl = [IO.Directory]::GetAccessControl($p.FullName, $accessOwner)
            if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {
                throw 'The Windows program directory does not have a trusted owner.'
            }
            $danger = [int64]0x100D0040 # GENERIC_ALL | WRITE_DAC | WRITE_OWNER | DELETE_CHILD | DELETE
            if ($first) { $danger = $danger -bor 0x40000116 } # GENERIC_WRITE and direct file/dir writes
            foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                if ($ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                    -not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                    (([int64]$ace.FileSystemRights -band $danger) -ne 0) -and
                    $trusted -notcontains $ace.IdentityReference.Value) {
                    throw 'The Windows program directory permits unexpected writes. Cleanup cancelled.'
                }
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

    # In-memory P/Invoke only. No elevated Add-Type invocation/compiler or
    # temporary executable source under the user's writable TEMP directory.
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

    function Read-RegularFile([string]$path, [long]$length, [string]$hash) {
        # FILE_FLAG_OPEN_REPARSE_POINT: never follow a file-level redirect. Use
        # only this protected/opened handle for the length, bytes and SHA check.
        $raw = $native::CreateFile($path,[uint32]2147483648,1,[IntPtr]::Zero,3,0x200000,[IntPtr]::Zero)
        $safe = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new($raw,$true)
        try {
            if ($safe.IsInvalid) { throw 'A required cleanup archive file could not be opened.' }
            $info = [Runtime.InteropServices.Marshal]::AllocHGlobal(52)
            try {
                if (-not $native::GetFileInformationByHandle($safe.DangerousGetHandle(),$info) -or
                    ([Runtime.InteropServices.Marshal]::ReadInt32($info,0) -band 0x410) -ne 0 -or
                    [Runtime.InteropServices.Marshal]::ReadInt32($info,40) -ne 1) {
                    throw 'A cleanup archive file is redirected, hard-linked, or not a regular file.'
                }
            } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($info) }
            $f = [IO.FileStream]::new($safe,[IO.FileAccess]::Read)
            try {
                if ($length -lt 1 -or $length -gt 100663296 -or $f.Length -ne $length) { throw 'A cleanup archive file has unexpected length.' }
                $b = [byte[]]::new([int]$length)
                $i = 0
                while ($i -lt $b.Length) {
                    $n = $f.Read($b,$i,$b.Length-$i)
                    if ($n -le 0) { throw 'A cleanup archive file ended unexpectedly.' }
                    $i += $n
                }
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $actual = [BitConverter]::ToString($sha.ComputeHash($b)).Replace('-','').ToLowerInvariant() }
                finally { $sha.Dispose() }
                if ($actual -cne $hash) { throw 'A cleanup archive file does not match the authorized package.' }
                return ,$b
            } finally { $f.Dispose() }
        } finally { $safe.Dispose() }
    }

    $files = @(
@@XPROXY_FILES@@
    )
    Assert-OrdinaryDirectoryTree $source
    Assert-OrdinaryDirectoryTree $programFiles
    Assert-WindowsProgramFilesACL $programFiles
    $payload = @{}
    # Authenticate every immutable package input before creating any directory.
    foreach ($f in $files) { $payload[$f.Target] = Read-RegularFile ([IO.Path]::Combine($source,$f.Source)) $f.Length $f.Hash }
    $root = [IO.Path]::Combine($programFiles,'XProxyCleanup')
    if (-not [IO.Directory]::Exists($root)) { [void][IO.Directory]::CreateDirectory($root,$dirACL) }
    Assert-OrdinaryDirectoryTree $root
    Assert-ExactACL $root $true $dirSDDL
    $stage = [IO.Path]::Combine($root,('stage-'+[Guid]::NewGuid().ToString('N')))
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
        [void](Read-RegularFile $p $f.Length $f.Hash)
    }
    $helper = [IO.Path]::Combine($stage,'XProxyCleanup.exe')
    [Console]::WriteLine('XProxy protected cleanup stage: '+$stage)
    # No shell association, path search or user-module cmdlet is involved in
    # executing the authenticated, protected helper under this elevated token.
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
    if ([IO.File]::Exists($report)) { [Console]::WriteLine('XProxy report (administrator access): '+$report) }
    if ($exitCode -ne 0) { [Console]::WriteLine('XProxy cleanup stopped or did not finish (exit code '+$exitCode+').') }
    exit $exitCode
} catch {
    [Console]::Error.WriteLine('XProxy cleanup was not started or could not finish: '+$_.Exception.Message)
    exit 2
}
