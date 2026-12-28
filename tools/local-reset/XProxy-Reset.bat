@echo off
setlocal DisableDelayedExpansion
set "__APPDIR__="
set "ERRORLEVEL="
set "XPROXY_RESET_BATCH=%~f0"
set "XPROXY_RESET_SYS=%__APPDIR__%"
if not defined XPROXY_RESET_SYS exit /b 2
"%XPROXY_RESET_SYS%WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop';try{$sys=[Environment]::GetFolderPath('System');if(-not [Environment]::Is64BitProcess -or -not [string]::Equals($PSHOME,[IO.Path]::Combine($sys,'WindowsPowerShell\v1.0'),[StringComparison]::OrdinalIgnoreCase)){exit 2};$p=[IO.Path]::GetFullPath($env:XPROXY_RESET_BATCH);if($p -notmatch '^[A-Za-z]:\\' -or $p.Substring(2).Contains(':')){exit 2};$f=[IO.File]::Open($p,'Open','Read','Read');try{$r=[IO.StreamReader]::new($f,[Text.Encoding]::UTF8);$a=$r.ReadToEnd();$m=[regex]::Matches($a,'(?m)^::XPROXY-RESET-SOURCE-BEGIN\r?\n((?:\:PS [^\r\n]*\r?\n)+)::XPROXY-RESET-SOURCE-END\r?$');if($m.Count -ne 1){exit 2};$s=($m[0].Groups[1].Value -replace '(?m)^:PS ','');$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules');$null=Add-Type -AssemblyName System.Security; & ([ScriptBlock]::Create($s)); $rc=Invoke-XProxyQuietReset;exit ([int]$rc)}finally{$f.Dispose()}}catch{exit 2}" 1>nul 2>nul
exit /b %errorlevel%
::XPROXY-RESET-SOURCE-BEGIN
:PS # XProxy local quiet reset. This is source, not a downloaded/encoded payload.
:PS # The BAT permits no override of roots, account, task or registry paths.
:PS $ErrorActionPreference='Stop'
:PS $ProgressPreference='SilentlyContinue'
:PS $script:Incomplete=$false
:PS $script:NativeSource=@'
:PS using System;
:PS using System.IO;
:PS using System.Text;
:PS using System.Collections.Generic;
:PS using System.ComponentModel;
:PS using System.Runtime.InteropServices;
:PS using System.Security.AccessControl;
:PS using System.Security.Principal;
:PS using System.Security.Cryptography;
:PS using Microsoft.Win32.SafeHandles;
:PS 
:PS public sealed class XpResetPath : IDisposable {
:PS  [StructLayout(LayoutKind.Sequential)] struct Info {
:PS   public uint attr,ct0,ct1,at0,at1,wt0,wt1,volume,sizeHigh,sizeLow,links,indexHigh,indexLow;
:PS  }
:PS  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
:PS  [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
:PS  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder path,uint size,uint flags);
:PS  [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern uint GetDriveTypeW(string path);
:PS  [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,ref byte value,uint size);
:PS  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
:PS  [DllImport("kernel32.dll",SetLastError=true)] static extern bool DuplicateHandle(IntPtr source,SafeFileHandle h,IntPtr dest,out SafeFileHandle copy,uint access,bool inherit,uint options);
:PS  [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle h,int type,uint requested,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
:PS  [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
:PS  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
:PS  [DllImport("user32.dll")] static extern IntPtr GetShellWindow();
:PS  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
:PS  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
:PS  [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint rights,out IntPtr token);
:PS  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
:PS  [DllImport("userenv.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool GetUserProfileDirectoryW(IntPtr token,StringBuilder path,ref uint length);
:PS  [DllImport("ntdll.dll")] static extern int NtQueryKey(SafeRegistryHandle key,int cls,IntPtr data,uint size,out uint needed);
:PS  [DllImport("ntdll.dll")] static extern int NtDeleteKey(SafeRegistryHandle key);
:PS 
:PS  readonly List<SafeFileHandle> chain = new List<SafeFileHandle>();
:PS  Info leaf;
:PS  public readonly string Path;
:PS  public bool Directory { get {return (leaf.attr&16)!=0;} }
:PS  public string Identity { get {return String.Format("{0:x8}:{1:x8}:{2:x8}",leaf.volume,leaf.indexHigh,leaf.indexLow);} }
:PS  public long Length {get{return ((long)leaf.sizeHigh<<32)|leaf.sizeLow;}}
:PS  XpResetPath(string path) {Path=path;}
:PS  SafeFileHandle Handle {get{return chain[chain.Count-1];}}
:PS  public static XpResetPath Open(string path,bool deleting,bool read) {
:PS   string full=System.IO.Path.GetFullPath(path);
:PS   if(!String.Equals(path,full,StringComparison.OrdinalIgnoreCase)||full.Length<3||full[1]!=':'||full.Substring(2).Contains(":")||GetDriveTypeW(System.IO.Path.GetPathRoot(full))!=3)throw new IOException("Noncanonical path");
:PS   var p=new XpResetPath(full);
:PS   var names=new List<string>(); for(string n=full;;){names.Add(n);string next=System.IO.Path.GetDirectoryName(n);if(String.IsNullOrEmpty(next)||next==n)break;n=next;}
:PS   names.Reverse();
:PS   try {
:PS    for(int i=0;i<names.Count;i++){
:PS     string n=names[i];bool last=i==names.Count-1;uint access=0x80|0x20000;uint share=1|2;
:PS     if(last&&deleting)access|=0x10000;
:PS     if(last&&read){access|=1;share=1;}
:PS     var h=CreateFileW(n,access,share,IntPtr.Zero,3,0x02000000|0x00200000,IntPtr.Zero);
:PS     if(h.IsInvalid){int e=Marshal.GetLastWin32Error();h.Dispose();if(e==2||e==3){p.Dispose();return null;}throw new Win32Exception(e);}
:PS     p.chain.Add(h); Info info;
:PS     if(!GetFileInformationByHandle(h,out info)||(info.attr&0x400)!=0||(!last&&(info.attr&16)==0)||((info.attr&16)==0&&info.links!=1)||info.volume==0||(info.indexHigh==0&&info.indexLow==0))throw new IOException("Unverified file identity");
:PS     var b=new StringBuilder(32768);uint len=GetFinalPathNameByHandleW(h,b,(uint)b.Capacity,0);
:PS     if(len==0||len>=b.Capacity||!String.Equals(b.ToString().TrimEnd('\\'),("\\\\?\\"+n).TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))throw new IOException("Redirected path");
:PS     p.leaf=info;
:PS    }
:PS    return p;
:PS   }catch{p.Dispose();throw;}
:PS  }
:PS  public RawSecurityDescriptor Security(){
:PS   IntPtr owner,group,dacl,sacl,sd;uint r=GetSecurityInfo(Handle,1,1|4,out owner,out group,out dacl,out sacl,out sd);
:PS   if(r!=0||sd==IntPtr.Zero)throw new IOException("Unverified ACL");
:PS   try{uint len=GetSecurityDescriptorLength(sd);if(len<20||len>65536)throw new IOException("Unverified ACL");byte[] b=new byte[len];Marshal.Copy(sd,b,0,b.Length);return new RawSecurityDescriptor(b,0);}finally{LocalFree(sd);}
:PS  }
:PS  FileStream Reader(){SafeFileHandle copy;if(!DuplicateHandle(GetCurrentProcess(),Handle,GetCurrentProcess(),out copy,0,false,2))throw new IOException("Read handle");try{var s=new FileStream(copy,FileAccess.Read);s.Position=0;return s;}catch{copy.Dispose();throw;}}
:PS  public string Hash(){if(Directory||Length<0||Length>268435456)throw new IOException("Unexpected file");using(var f=Reader())using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(f)).Replace("-","").ToLowerInvariant();}
:PS  public byte[] Read(int max){if(Directory||Length<0||Length>max)throw new IOException("Unverified data length");using(var f=Reader()){byte[] b=new byte[(int)Length];int n=0,r;while(n<b.Length&&(r=f.Read(b,n,b.Length-n))>0)n+=r;if(n!=b.Length||f.ReadByte()!=-1)throw new IOException("File changed");return b;}}
:PS  public void Delete(){byte yes=1;if(!SetFileInformationByHandle(Handle,4,ref yes,1))throw new Win32Exception(Marshal.GetLastWin32Error());}
:PS  public void Dispose(){for(int i=chain.Count-1;i>=0;i--)chain[i].Dispose();chain.Clear();}
:PS  public static string ShellSid(){uint pid;IntPtr hwnd=GetShellWindow();if(hwnd==IntPtr.Zero||GetWindowThreadProcessId(hwnd,out pid)==0||pid==0)throw new IOException("Unknown desktop user");IntPtr p=OpenProcess(0x1000,false,pid),t=IntPtr.Zero;if(p==IntPtr.Zero)throw new IOException("Unknown desktop user");
:PS   try{if(!OpenProcessToken(p,8,out t))throw new IOException("Unknown desktop user");using(var id=new WindowsIdentity(t))return id.User.Value;}finally{if(t!=IntPtr.Zero)CloseHandle(t);CloseHandle(p);}}
:PS  public static string Profile(IntPtr token){uint size=32768;var b=new StringBuilder((int)size);if(!GetUserProfileDirectoryW(token,b,ref size))throw new IOException("Unknown profile");return b.ToString();}
:PS  public static void DeleteRegistry(SafeRegistryHandle key,string expected){
:PS   uint n;NtQueryKey(key,3,IntPtr.Zero,0,out n);if(n<4||n>65536)throw new IOException("Unknown registry identity");
:PS   IntPtr p=Marshal.AllocHGlobal((int)n);try{uint count;if(NtQueryKey(key,3,p,n,out count)!=0)throw new IOException("Unknown registry identity");int len=Marshal.ReadInt32(p);if(len<0||len%2!=0||len>n-4||!String.Equals(Marshal.PtrToStringUni(IntPtr.Add(p,4),len/2),expected,StringComparison.OrdinalIgnoreCase))throw new IOException("Wrong registry identity");if(NtDeleteKey(key)!=0)throw new IOException("Registry removal incomplete");}finally{Marshal.FreeHGlobal(p);}
:PS  }
:PS }
:PS '@
:PS $script:systemSids=@('S-1-5-18','S-1-5-32-544')
:PS $script:trustedInstaller='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
:PS $script:profileFiles=@('profiles.dpapi','preferences.json','diagnostics.json','dashboard-panels.json','window-layout.json','site-editor-layout.json','profiles.previous.dpapi','preferences.previous.dpapi','profiles.rejected.dpapi','preferences.rejected.dpapi','settings.pre-update.dpapi','settings.pre-update.manual-archive.dpapi','settings.version.dpapi')
:PS $script:knownXray=@{
:PS  'xray.exe'='1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185'
:PS  'geoip.dat'='283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4'
:PS  'geosite.dat'='daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7'
:PS  'LICENSE'='1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5'
:PS  'README.md'='067de2af6dc3cfdd17e64ce8e9d47fd0dd4371570f0aa69938a9d51acd0143b3'
:PS }
:PS $script:historicHashes=@('f87125105b6305c5d3f0fcaab984dec42b9b3f76e52a961bb132da9619cc960e','544b2e4bbadee5d575d60e6b4aa9934681b46cd8dc10e04368f949b93f65e99a','41032e74f9954de06400cd955762aa7131117c4c9a871b0d4450c121ecb8711a','e2d5478e7e7b7fabb13d6e2fac3d677d1a2da53f8351f264f3def2467cdeba54','ea66b0132d47465de8c599f777b1a84946c484ba730756eb5f1a856f27a63b86','dd721083edb4ad3c38fe97fa67b24a688b330a064af716cf34bdcb1ee275c15a','6cd02a0e827c8f92f01b1071b3b939f6f2882d29a01edf4a4bfdd17a4ecd354f','c8654f9979d7997add3502dbae6d831ab06908f5b2222017fd47f223f708b32a','c17ace868232db8fb6c55995abe4c0f655e51d922b68f9dde4fabbc2540516fd','b9ee0101d518778468f29374f4a95a1c7f8893bfdff7dae253991f9b9c80dd97','ac50ec432cb0d09b0f4946b6c9091c1e102e67cedc08b135e5f05468c27bef4f','37345dc45de3e0ce92fd73936002f7bab1712524ce3ae80aff12e815c158c2c1','eb7d610ad73f86bd5ab12442bf8363af7f4d4d6a0fdc8a6081f708878e78c052','23e9d35986d5c173ca88a63d57ec78fd40f3defa2cbda20ab02a8813916fb63d','0186ad589027b9fe26eb2fbf6282704e0d251cb59d5db761571b4c5cb3e02482','ef995e7bb62c90dd9b0adfa21388f9bfb4ff5d7bff704a4ca53ae16e239b7a47','ca8ed6b00eb764ef6d35404ed47de8788ce187d5928c935421a74ca57ceefba7','bbba9875d555d340832edcaf4b019892530baf2a38ffda874ea16a31ee0073b3','c9a58bb2236a9e0891666e1a8aee8f8c2ccc43457a30f229c195e3a9d41f3a51','b531ef8525d7f064ea09a3283150f105e0d336967a3c62aad711679b84272e14')
:PS $script:historicVersionHashes=@{'0.7.14'='f87125105b6305c5d3f0fcaab984dec42b9b3f76e52a961bb132da9619cc960e';'0.7.15'='544b2e4bbadee5d575d60e6b4aa9934681b46cd8dc10e04368f949b93f65e99a';'0.7.16'='41032e74f9954de06400cd955762aa7131117c4c9a871b0d4450c121ecb8711a';'0.7.17'='e2d5478e7e7b7fabb13d6e2fac3d677d1a2da53f8351f264f3def2467cdeba54';'0.7.18'='ea66b0132d47465de8c599f777b1a84946c484ba730756eb5f1a856f27a63b86';'0.7.19'='dd721083edb4ad3c38fe97fa67b24a688b330a064af716cf34bdcb1ee275c15a';'0.7.20'='6cd02a0e827c8f92f01b1071b3b939f6f2882d29a01edf4a4bfdd17a4ecd354f';'0.7.21'='c8654f9979d7997add3502dbae6d831ab06908f5b2222017fd47f223f708b32a';'0.7.22'='c17ace868232db8fb6c55995abe4c0f655e51d922b68f9dde4fabbc2540516fd';'0.7.23'='b9ee0101d518778468f29374f4a95a1c7f8893bfdff7dae253991f9b9c80dd97';'0.7.24'='ac50ec432cb0d09b0f4946b6c9091c1e102e67cedc08b135e5f05468c27bef4f';'0.7.25'='37345dc45de3e0ce92fd73936002f7bab1712524ce3ae80aff12e815c158c2c1';'0.7.26'='eb7d610ad73f86bd5ab12442bf8363af7f4d4d6a0fdc8a6081f708878e78c052';'0.7.27'='23e9d35986d5c173ca88a63d57ec78fd40f3defa2cbda20ab02a8813916fb63d';'0.7.28'='0186ad589027b9fe26eb2fbf6282704e0d251cb59d5db761571b4c5cb3e02482';'0.7.29'='ef995e7bb62c90dd9b0adfa21388f9bfb4ff5d7bff704a4ca53ae16e239b7a47';'0.7.30'='ca8ed6b00eb764ef6d35404ed47de8788ce187d5928c935421a74ca57ceefba7';'0.7.31'='bbba9875d555d340832edcaf4b019892530baf2a38ffda874ea16a31ee0073b3';'0.7.32'='c9a58bb2236a9e0891666e1a8aee8f8c2ccc43457a30f229c195e3a9d41f3a51';'0.7.33'='b531ef8525d7f064ea09a3283150f105e0d336967a3c62aad711679b84272e14'}
:PS function Test-PrivateACL($sd,[string]$sid,[switch]$Parent,[switch]$Registry,[switch]$TaskRoot){
:PS  if(!$sd.Owner -or !$sd.DiscretionaryAcl){return $false}
:PS  $owners=@($script:systemSids)
:PS  if($sid){$owners+=@($sid)}
:PS  if($Parent){$owners+=@($script:trustedInstaller)}
:PS  if($owners -cnotcontains $sd.Owner.Value){return $false}
:PS  $mask=0x500d0156
:PS  if($Registry){$mask=0x500d003f}
:PS  if($TaskRoot){$mask=0x520d0156}
:PS  foreach($ace in $sd.DiscretionaryAcl){
:PS   if($ace -isnot [Security.AccessControl.CommonAce]){return $false}
:PS   if($ace.AceQualifier -ne 'AccessAllowed' -or ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -or ($ace.AccessMask -band $mask) -eq 0){continue}
:PS   if($owners -ccontains $ace.SecurityIdentifier.Value){continue}
:PS   # Exact stock Scheduler-root create-only grant, never accepted on a task leaf.
:PS   if($TaskRoot -and $ace.SecurityIdentifier.Value -cin @('S-1-5-11','S-1-5-19','S-1-5-20') -and $ace.AccessMask -eq 0x00120116 -and [int]$ace.AceFlags -eq 2){continue}
:PS   return $false
:PS  }
:PS  return $true
:PS }
:PS function Assert-Owned($h,[string]$sid){
:PS  if(!$h -or !(Test-PrivateACL ($h.Security()) $sid)){throw 'Unverified XProxy ownership'}
:PS }
:PS function Test-OrdinaryParents([string]$path){
:PS  for($p=[IO.DirectoryInfo]::new($path);$null -ne $p;$p=$p.Parent){
:PS   if(!$p.Exists -or ($p.Attributes -band [IO.FileAttributes]::ReparsePoint)){return $false}
:PS  }
:PS  return $true
:PS }
:PS function Initialize-Native([string]$pf){
:PS  # Add-Type compiles only the readable Win32 handle ownership helpers above,
:PS  # under a fresh admin/SYSTEM-only directory, never in user-writable TEMP.
:PS  # No encoded executable, download, shell extension or persistent helper.
:PS  if(!(Test-OrdinaryParents $pf)){throw 'Unverified Program Files'}
:PS  $sd=[Security.AccessControl.RawSecurityDescriptor]::new(([IO.Directory]::GetAccessControl($pf).GetSecurityDescriptorBinaryForm()),0)
:PS  if(!(Test-PrivateACL $sd '' -Parent)){throw 'Unverified Program Files ACL'}
:PS  $scratch=[IO.Path]::Combine($pf,('XProxyReset-native-'+[Guid]::NewGuid().ToString('N')))
:PS  $acl=[Security.AccessControl.DirectorySecurity]::new()
:PS  $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
:PS  $oldTemp=$env:TEMP;$oldTmp=$env:TMP
:PS  try{
:PS   if([IO.Directory]::Exists($scratch) -or [IO.File]::Exists($scratch)){throw 'Unexpected scratch path'}
:PS   [void][IO.Directory]::CreateDirectory($scratch,$acl)
:PS   $actual=[Security.AccessControl.RawSecurityDescriptor]::new(([IO.Directory]::GetAccessControl($scratch).GetSecurityDescriptorBinaryForm()),0)
:PS   if(!(Test-PrivateACL $actual '')){throw 'Unverified native scratch ACL'}
:PS   $env:TEMP=$scratch;$env:TMP=$scratch
:PS   Add-Type -TypeDefinition $script:NativeSource -Language CSharp
:PS  }finally{
:PS   $env:TEMP=$oldTemp;$env:TMP=$oldTmp
:PS   # Never recursively remove even the private scratch directory.
:PS   if([IO.Directory]::Exists($scratch)){[IO.Directory]::Delete($scratch,$false)}
:PS  }
:PS }
:PS function Get-Open([string]$path,[bool]$delete=$false,[bool]$read=$false){return [XpResetPath]::Open($path,$delete,$read)}
:PS function Test-ExistsNative([string]$path){
:PS  $h=Get-Open $path
:PS  if(!$h){return $false}
:PS  $h.Dispose();return $true
:PS }
:PS function Clear-OwnedFile([string]$path,[string]$sid,[string]$hash='', [string]$id=''){
:PS  $h=Get-Open $path $true $true
:PS  if(!$h){return}
:PS  try{
:PS   Assert-Owned $h $sid
:PS   if($h.Directory -or ($id -and $id -cne $h.Identity) -or ($hash -and $hash -cne $h.Hash())){throw 'File changed'}
:PS   $h.Delete()
:PS  }finally{$h.Dispose()}
:PS  if(Test-ExistsNative $path){throw 'File retained'}
:PS }
:PS function Clear-OwnedEmpty([string]$path,[string]$sid,[string]$id){
:PS  $h=Get-Open $path $true
:PS  if(!$h){return}
:PS  try{
:PS   Assert-Owned $h $sid
:PS   if(!$h.Directory -or ($id -and $id -cne $h.Identity) -or @([IO.Directory]::EnumerateFileSystemEntries($path)).Count -ne 0){throw 'Directory not empty'}
:PS   $h.Delete()
:PS  }finally{$h.Dispose()}
:PS  if(Test-ExistsNative $path){throw 'Directory retained'}
:PS }
:PS function Read-OwnedJSON([string]$path,[string]$sid,[int]$max=65536){
:PS  $h=Get-Open $path $false $true
:PS  if(!$h){return}
:PS  try{
:PS   Assert-Owned $h $sid
:PS   if($h.Directory){throw 'Unexpected data'}
:PS   $bytes=$h.Read($max)
:PS   try{return @{Object=([Text.Encoding]::UTF8.GetString($bytes)|ConvertFrom-Json);Id=$h.Identity;Hash=$h.Hash()}}finally{[Array]::Clear($bytes,0,$bytes.Length)}
:PS  }finally{$h.Dispose()}
:PS }
:PS function Read-StartupReceipt([string]$file,[string]$sid,[bool]$local){
:PS  $h=Get-Open $file $false $true
:PS  if(!$h){return}
:PS  try{
:PS   Assert-Owned $h ''
:PS   $encrypted=$h.Read(262144)
:PS   $plain=[Security.Cryptography.ProtectedData]::Unprotect($encrypted,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
:PS   try{$r=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json}finally{[Array]::Clear($plain,0,$plain.Length)}
:PS   if($r.SID -cne $sid -or $r.Origin -notmatch '^[A-Za-z]:\\[^:]+\.exe$'){throw 'Unverified startup receipt'}
:PS   # Origin is a data string only; never open, execute, move or delete it.
:PS   if($local){
:PS    if($r.Schema -ne 1 -or $r.Kind -cne 'xproxy-local-admin-enrolled-v1' -or $r.Version -notmatch '^0\.7\.[0-9]+$' -or !$r.VolumeSerialNumber -or !($r.FileIndexHigh -or $r.FileIndexLow)){throw 'Unknown local receipt'}
:PS    $hash=[string]$r.SHA256;$size=[long]$r.Size
:PS   }else{
:PS    if($r.Schema -notin @(1,2)){throw 'Unknown legacy receipt'}
:PS    $m=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$r.Manifest))|ConvertFrom-Json
:PS    if($m.repo -cne 'dany132/XProxy' -or $m.os -cne 'windows' -or $m.arch -cne 'amd64' -or $m.asset -cne ('XProxy-'+$m.version+'-x64.exe')){throw 'Unknown legacy manifest'}
:PS    $hash=[string]$m.sha256;$size=[long]$m.size
:PS   }
:PS   if($hash -cnotmatch '^[a-f0-9]{64}$' -or $size -lt 1024 -or $size -gt 268435456){throw 'Unknown helper digest'}
:PS   return @{Size=$size;SHA256=$hash;Id=$h.Identity;ReceiptHash=$h.Hash()}
:PS  }finally{$h.Dispose()}
:PS }
:PS function Clear-StartupFolder([string]$path,[string]$currentSid,[bool]$local){
:PS  $dir=Get-Open $path
:PS  if(!$dir){return}
:PS  try{
:PS   Assert-Owned $dir ''
:PS   if(!$dir.Directory){throw 'Unexpected startup directory'}
:PS   $id=$dir.Identity
:PS   $name=if($local){'local-origin.dpapi'}else{'portable-origin.dpapi'}
:PS   $receipt=Join-Path $path $name;$exe=Join-Path $path 'XProxy.exe'
:PS   # Exact directory layout. Save unknown files or a receipt of another SID.
:PS   foreach($n in [IO.Directory]::EnumerateFileSystemEntries($path)){
:PS    if([IO.Path]::GetFileName($n) -cnotin @('XProxy.exe',$name)){throw 'Unknown startup file'}
:PS   }
:PS   $proof=Read-StartupReceipt $receipt $currentSid $local
:PS   $h=Get-Open $exe $false $true
:PS   if($h){
:PS    try{
:PS     Assert-Owned $h ''
:PS     $sha=$h.Hash();$eid=$h.Identity
:PS     if($proof){if($proof.Size -ne $h.Length -or $proof.SHA256 -cne $sha){throw 'Helper changed'}}
:PS     elseif($local -or $script:historicHashes -cnotcontains $sha){throw 'Unsigned or unknown helper'}
:PS    }finally{$h.Dispose()}
:PS    Assert-NoTask
:PS    Clear-OwnedFile $exe '' $sha $eid
:PS   }
:PS   if($proof){
:PS    Assert-NoTask
:PS    if(Test-ExistsNative $exe){throw 'Helper still present'}
:PS    Clear-OwnedFile $receipt '' $proof.ReceiptHash $proof.Id
:PS   }
:PS  }finally{$dir.Dispose()}
:PS  Clear-OwnedEmpty $path '' $id
:PS }
:PS function Clear-CoreFolder([string]$path){
:PS  $dir=Get-Open $path
:PS  if(!$dir){return}
:PS  try{
:PS   Assert-Owned $dir ''
:PS   if(!$dir.Directory){throw 'Unexpected core directory'}
:PS   $id=$dir.Identity
:PS   $files=@([IO.Directory]::EnumerateFileSystemEntries($path))
:PS   $plan=@()
:PS   foreach($f in $files){
:PS    $name=[IO.Path]::GetFileName($f)
:PS    if(!$script:knownXray.ContainsKey($name)){throw 'Unknown core file'}
:PS    $h=Get-Open $f $false $true
:PS    if(!$h){throw 'Core changed'}
:PS    try{
:PS     Assert-Owned $h ''
:PS     if($h.Directory -or $h.Hash() -cne $script:knownXray[$name]){throw 'Core hash changed'}
:PS     $plan+=@(@{Path=$f;Hash=$script:knownXray[$name];Id=$h.Identity})
:PS    }finally{$h.Dispose()}
:PS   }
:PS   foreach($item in $plan){Clear-OwnedFile $item.Path '' $item.Hash $item.Id}
:PS  }finally{$dir.Dispose()}
:PS  Clear-OwnedEmpty $path '' $id
:PS }
:PS function Clear-Tree([string]$path,[string]$kind,[string]$sid,[string]$userSid){
:PS  $dir=Get-Open $path
:PS  if(!$dir){return}
:PS  try{
:PS   Assert-Owned $dir $sid
:PS   if(!$dir.Directory){throw 'Unexpected directory'}
:PS   $id=$dir.Identity
:PS   foreach($f in [IO.Directory]::EnumerateFileSystemEntries($path)){
:PS    $n=[IO.Path]::GetFileName($f)
:PS    try{
:PS     switch($kind){
:PS      'profile'{
:PS       if($script:profileFiles -ccontains $n){Clear-OwnedFile $f $sid}
:PS       else{$script:Incomplete=$true}
:PS      }
:PS      'main'{
:PS       switch -CaseSensitive ($n){
:PS        'startup'{Clear-StartupFolder $f $userSid $false}
:PS        'startup-local'{Clear-StartupFolder $f $userSid $true}
:PS        'App'{Clear-InstallFolder $f}
:PS        'Portable'{Clear-Tree $f 'startup-root' '' $userSid}
:PS        'runtime'{Clear-Tree $f 'runtime' '' $userSid}
:PS        'selected-xray-update.json'{Clear-OwnedFile $f ''}
:PS        default{
:PS         if($n -cin @('core-v26.11.9','core-update-v26.11.9-1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d')){Clear-CoreFolder $f}else{$script:Incomplete=$true}
:PS        }
:PS       }
:PS      }
:PS      'startup-root'{
:PS       if($n -ceq 'startup'){Clear-StartupFolder $f $userSid $false}else{$script:Incomplete=$true}
:PS      }
:PS      'runtime'{
:PS       if($n -cmatch '^run-[0-9]{1,20}$'){Clear-Tree $f 'run' '' $userSid}else{$script:Incomplete=$true}
:PS      }
:PS      'run'{
:PS       if($n -ceq 'config.json'){Clear-OwnedFile $f ''}else{$script:Incomplete=$true}
:PS      }
:PS      'cache'{
:PS       if($n -cmatch '^stage-[a-f0-9]{32}$'){Clear-CacheStage $f}else{$script:Incomplete=$true}
:PS      }
:PS      default {$script:Incomplete=$true}
:PS     }
:PS    }catch{$script:Incomplete=$true}
:PS   }
:PS  }finally{$dir.Dispose()}
:PS  try{Clear-OwnedEmpty $path $sid $id}catch{$script:Incomplete=$true}
:PS }
:PS function Clear-CacheStage([string]$path){
:PS  $dir=Get-Open $path
:PS  if(!$dir){return}
:PS  try{
:PS   Assert-Owned $dir ''
:PS   if(!$dir.Directory){throw 'Unexpected cache stage'}
:PS   $id=$dir.Identity
:PS   $manifest=Read-OwnedJSON (Join-Path $path 'xproxy-update-windows-amd64.json') ''
:PS   $m=$null
:PS   if($manifest){$m=$manifest.Object}
:PS   if($m -and ($m.repo -cne 'dany132/XProxy' -or $m.os -cne 'windows' -or $m.arch -cne 'amd64' -or $m.version -notmatch '^0\.7\.[0-9]+(?:-preview\.[0-9]+)?$' -or $m.asset -cne ('XProxy-'+$m.version+'-x64.exe') -or $m.sha256 -cnotmatch '^[a-f0-9]{64}$')){throw 'Unknown cache release'}
:PS   $plan=@()
:PS   foreach($f in [IO.Directory]::EnumerateFileSystemEntries($path)){
:PS    $n=[IO.Path]::GetFileName($f);$h=Get-Open $f $false $true
:PS    if(!$h){throw 'Cache changed'}
:PS    try{
:PS     Assert-Owned $h ''
:PS     if($h.Directory){throw 'Nested cache'}
:PS     $hash=$h.Hash()
:PS     if($n -cin @('payload.download','xproxy-update-windows-amd64.json','xproxy-update-windows-amd64.json.sig','origin-context.sha256')){}
:PS     elseif($m -and $n -ceq $m.asset -and $hash -ceq $m.sha256 -and $h.Length -eq [long]$m.size){}
:PS     else{throw 'Unverified cached binary'}
:PS     $plan+=@(@{Path=$f;Id=$h.Identity;Hash=$hash})
:PS    }finally{$h.Dispose()}
:PS   }
:PS   foreach($item in $plan){Clear-OwnedFile $item.Path '' $item.Hash $item.Id}
:PS  }finally{$dir.Dispose()}
:PS  Clear-OwnedEmpty $path '' $id
:PS }
:PS function Clear-InstallFolder([string]$path){
:PS  if($script:InstallBlocked){throw 'Unverified existing registration'}
:PS  # The exact protected installer directory, not arbitrary InstallLocation.
:PS  # A signed historical hash or the protected ARP record's exact binary digest
:PS  # anchors the executable. Unknown executables, setup intent, and shortcuts remain.
:PS  $dir=Get-Open $path
:PS  if(!$dir){return}
:PS  try{
:PS   Assert-Owned $dir ''
:PS   if(!$dir.Directory){throw 'Unexpected install root'}
:PS   $id=$dir.Identity
:PS   foreach($f in [IO.Directory]::EnumerateFileSystemEntries($path)){
:PS    $n=[IO.Path]::GetFileName($f)
:PS    try{
:PS     if($n -cnotin @('XProxy.exe','Uninstall.exe','XProxy.previous.exe')){throw 'Unknown install file'}
:PS     $h=Get-Open $f $false $true
:PS     if(!$h){throw 'Install changed'}
:PS     try{
:PS      Assert-Owned $h ''
:PS      $hash=$h.Hash();$fid=$h.Identity
:PS      if($script:historicHashes -cnotcontains $hash -and !($script:ArpProof -and $script:ArpProof.Base -ieq $path -and $script:ArpProof.Hash -ceq $hash -and $script:ArpProof.Size -eq $h.Length)){throw 'Unknown install binary'}
:PS     }finally{$h.Dispose()}
:PS     Clear-OwnedFile $f '' $hash $fid
:PS    }catch{$script:Incomplete=$true}
:PS   }
:PS  }finally{$dir.Dispose()}
:PS  try{Clear-OwnedEmpty $path '' $id}catch{$script:Incomplete=$true}
:PS }
:PS function Assert-NoTask{
:PS  if(!$script:TaskRoot){return}
:PS  foreach($candidate in $script:TaskRoot.GetTasks(1)){
:PS   if([string]$candidate.Name -ilike 'XProxy Logon*'){throw 'XProxy logon task still exists'}
:PS  }
:PS }
:PS function Read-ExactTask($root,[string]$sid){
:PS  $current=$null
:PS  foreach($candidate in $root.GetTasks(1)){
:PS   if([string]$candidate.Name -ilike 'XProxy Logon*'){
:PS    if([string]$candidate.Name -cne ('XProxy Logon '+$sid) -or [string]$candidate.Path -cne ('\XProxy Logon '+$sid) -or $current){throw 'Foreign or ambiguous XProxy startup task'}
:PS    $current=$candidate
:PS   }
:PS  }
:PS  return $current
:PS }
:PS function Confirm-Task($root,$task,[string]$sid,[string[]]$paths){
:PS  if(!$task){return ''}
:PS  if(!(Test-PrivateACL ([Security.AccessControl.RawSecurityDescriptor]::new([string]$root.GetSecurityDescriptor(5))) '' -TaskRoot) -or !(Test-PrivateACL ([Security.AccessControl.RawSecurityDescriptor]::new([string]$task.GetSecurityDescriptor(5))) '')){throw 'Unverified task ACL'}
:PS  if($task.GetInstances(0).Count -ne 0){throw 'Startup is running'}
:PS  $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing='Prohibit';$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=262144
:PS  $source=[IO.StringReader]::new([string]$task.Xml);$reader=[Xml.XmlReader]::Create($source,$settings)
:PS  try{$doc=[Xml.XmlDocument]::new();$doc.XmlResolver=$null;$doc.Load($reader)}finally{$reader.Dispose();$source.Dispose()}
:PS  $ns=[Xml.XmlNamespaceManager]::new($doc.NameTable);$ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
:PS  $actions=$doc.SelectNodes('/t:Task/t:Actions/*',$ns);$triggers=$doc.SelectNodes('/t:Task/t:Triggers/*',$ns);$principals=$doc.SelectNodes('/t:Task/t:Principals/*',$ns)
:PS  if($actions.Count -ne 1 -or $actions[0].LocalName -cne 'Exec' -or $triggers.Count -ne 1 -or $triggers[0].LocalName -cne 'LogonTrigger' -or $principals.Count -ne 1 -or $principals[0].LocalName -cne 'Principal'){throw 'Unexpected task schema'}
:PS  function One($node,[string]$name,[bool]$optional=$false){
:PS   $nodes=$node.SelectNodes(('t:'+$name),$ns)
:PS   if($optional -and $nodes.Count -eq 0){return ''}
:PS   if($nodes.Count -ne 1 -or $nodes[0].SelectSingleNode('*')){throw 'Unexpected task property'}
:PS   return [string]$nodes[0].InnerText
:PS  }
:PS  function Same-Sid([string]$account){
:PS   if($account -eq $sid){return $true}
:PS   return ([Security.Principal.NTAccount]::new($account)).Translate([Security.Principal.SecurityIdentifier]).Value -ceq $sid
:PS  }
:PS  $a=$actions[0];$t=$triggers[0];$p=$principals[0]
:PS  if($paths -inotcontains (One $a 'Command') -or (One $a 'Arguments') -cne '--startup' -or (One $a 'WorkingDirectory' $true)){throw 'Unexpected task command'}
:PS  if($a.SelectSingleNode('*[not(self::t:Command or self::t:Arguments or self::t:WorkingDirectory)]',$ns) -or $t.SelectSingleNode('*[not(self::t:UserId or self::t:Enabled)]',$ns) -or $p.SelectSingleNode('*[not(self::t:UserId or self::t:LogonType or self::t:RunLevel or self::t:DisplayName)]',$ns)){throw 'Unexpected task properties'}
:PS  $context=$a.ParentNode.GetAttribute('Context')
:PS  if(($context -and $context -cne $p.GetAttribute('id')) -or !(Same-Sid (One $t 'UserId')) -or !(Same-Sid (One $p 'UserId')) -or (One $p 'RunLevel') -cne 'HighestAvailable' -or ((One $p 'LogonType' $true) -and (One $p 'LogonType') -cne 'InteractiveToken') -or $task.Definition.Principal.LogonType -ne 3){throw 'Unexpected task account'}
:PS  $enabled=$doc.SelectNodes('/t:Task/t:Settings/t:Enabled',$ns)
:PS  if($enabled.Count -gt 1){throw 'Unexpected task settings'}
:PS  if($enabled.Count){[void]$enabled[0].ParentNode.RemoveChild($enabled[0])}
:PS  return ($doc.OuterXml+'|'+[string]$task.GetSecurityDescriptor(5)+'|'+[string]$root.GetSecurityDescriptor(5))
:PS }
:PS function Clear-OwnedTask([string]$sid,[string[]]$paths){
:PS  $scheduler=New-Object -ComObject 'Schedule.Service';$scheduler.Connect();$script:TaskRoot=$scheduler.GetFolder('\')
:PS  $task=Read-ExactTask $script:TaskRoot $sid
:PS  if(!$task){return}
:PS  $proof=Confirm-Task $script:TaskRoot $task $sid $paths
:PS  $fresh=Read-ExactTask $script:TaskRoot $sid
:PS  if(!$fresh -or (Confirm-Task $script:TaskRoot $fresh $sid $paths) -cne $proof){throw 'Task changed'}
:PS  if($fresh.Enabled){$fresh.Enabled=$false}
:PS  $fresh=Read-ExactTask $script:TaskRoot $sid
:PS  if(!$fresh -or $fresh.Enabled -or (Confirm-Task $script:TaskRoot $fresh $sid $paths) -cne $proof){throw 'Task changed'}
:PS  $script:TaskRoot.DeleteTask(('XProxy Logon '+$sid),0)
:PS  Assert-NoTask
:PS }
:PS function Read-ARP([string[]]$bases){
:PS  $path='SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\XProxy.{F89A7C80-F3A1-4CC3-B99A-3B6D64D3C42B}'
:PS  $key=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
:PS  try{
:PS   $r=$key.OpenSubKey($path,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,([Security.AccessControl.RegistryRights]::ReadKey -bor [Security.AccessControl.RegistryRights]::Delete))
:PS   if(!$r){return}
:PS   try{
:PS    $sd=[Security.AccessControl.RawSecurityDescriptor]::new($r.GetAccessControl().GetSecurityDescriptorBinaryForm(),0)
:PS    if(!(Test-PrivateACL $sd '' -Registry) -or $r.SubKeyCount -ne 0 -or $r.ValueCount -ne 9){throw 'Unverified registration'}
:PS    $fields=@('XProxyOwner','InstallLocation','UninstallString','DisplayName','DisplayVersion','StartLinkProof','Publisher','DisplayIcon','BinaryProof')
:PS    foreach($field in $r.GetValueNames()){if($fields -cnotcontains $field -or $r.GetValueKind($field) -ne [Microsoft.Win32.RegistryValueKind]::String){throw 'Unknown registration field'}}
:PS    $base=[string]$r.GetValue('InstallLocation','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
:PS    if($bases -inotcontains $base -or $r.GetValue('XProxyOwner') -cne 'dany132/XProxy:setup:v1' -or $r.GetValue('DisplayName') -cne 'XProxy' -or $r.GetValue('Publisher') -cne 'dany132'){throw 'Unexpected registration'}
:PS    $exe=Join-Path $base 'XProxy.exe';$version=[string]$r.GetValue('DisplayVersion')
:PS    if($version -notmatch '^0\.7\.[0-9]+$' -or $r.GetValue('DisplayIcon') -ine $exe -or $r.GetValue('UninstallString') -ine ('"'+$exe+'" --xproxy-uninstall')){throw 'Unexpected registration command'}
:PS    $raw=([string]$r.GetValue('BinaryProof')).Split(':')
:PS    if($raw.Count -ne 2 -or $raw[1] -cnotmatch '^[a-f0-9]{128}$'){throw 'Unknown registration proof'}
:PS    $raw[0]+=('='*((4-$raw[0].Length%4)%4))
:PS    $m=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($raw[0]))|ConvertFrom-Json
:PS    if($m.repo -cne 'dany132/XProxy' -or $m.os -cne 'windows' -or $m.arch -cne 'amd64' -or $m.version -cne $version -or $m.asset -cne ('XProxy-'+$version+'-x64.exe') -or $m.sha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Unknown registered release'}
:PS    # This standalone script has no Ed25519 verification provider. A protected
:PS    # registration's signature-shaped text is not proof. Only the exact old
:PS    # release digests pinned in the verified historical source are authority,
:PS    # and their live ordinary EXE must remain held through NtDeleteKey.
:PS    if(!$script:historicVersionHashes.ContainsKey($version) -or $script:historicVersionHashes[$version] -cne [string]$m.sha256){throw 'Release not independently pinned'}
:PS    $h=Get-Open $exe $false $true
:PS    if(!$h){throw 'No live registered binary anchor'}
:PS    try{
:PS     Assert-Owned $h ''
:PS     if($h.Hash() -cne [string]$m.sha256 -or $h.Length -ne [long]$m.size){throw 'Registered file changed'}
:PS     $proof=@{Base=$base;Hash=[string]$m.sha256;Size=[long]$m.size}
:PS     [XpResetPath]::DeleteRegistry($r.Handle,('\REGISTRY\MACHINE\'+$path))
:PS     return $proof
:PS    }finally{$h.Dispose()}
:PS   }finally{$r.Dispose()}
:PS  }finally{$key.Dispose()}
:PS }
:PS function Clear-UserRun([string]$sid,[string[]]$paths){
:PS  $key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run',$true)
:PS  if(!$key){return}
:PS  try{
:PS   if($key.GetValueNames() -inotcontains 'XProxy'){return}
:PS   $sd=[Security.AccessControl.RawSecurityDescriptor]::new($key.GetAccessControl().GetSecurityDescriptorBinaryForm(),0)
:PS   if(!(Test-PrivateACL $sd $sid -Registry)){throw 'Unverified user Run key'}
:PS   $v=[string]$key.GetValue('XProxy','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
:PS   $commands=@();foreach($p in $paths){$commands+=@('"'+$p+'" --startup','"'+$p+'"')}
:PS   if($commands -inotcontains $v){throw 'Unverified Run command'}
:PS   if([string]$key.GetValue('XProxy','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $v){throw 'Run value changed'}
:PS   $key.DeleteValue('XProxy',$false)
:PS  }finally{$key.Dispose()}
:PS }
:PS function Assert-NoRecovery([string[]]$roots,[string[]]$profiles){
:PS  foreach($root in $roots){
:PS   foreach($relative in @('session.json','filter-update-control\xproxy-filter-update.json','external-proxifyre-update\transaction.json','setup-install-v1.json','setup-remove-v1.json','App\setup-install-v1.json','App\setup-remove-v1.json')){
:PS    if(Test-ExistsNative (Join-Path $root $relative)){throw 'Recovery journal exists'}
:PS   }
:PS  }
:PS  foreach($root in $profiles){if(Test-ExistsNative (Join-Path $root 'browser-proxy-recovery.dpapi')){throw 'Browser recovery journal exists'}}
:PS }
:PS function Assert-IdleProcesses{
:PS  foreach($p in [Diagnostics.Process]::GetProcesses()){
:PS   try{if($p.ProcessName -match '^(XProxy(?:[-_.].*)?|XProxyCleanup|XProxySetup|XProxy-uninstall|xray|ProxiFyre(?:UI)?)$'){throw 'XProxy or network component running'}}
:PS   finally{$p.Dispose()}
:PS  }
:PS }
:PS function Invoke-XProxyQuietReset{
:PS  $script:Incomplete=$false;$script:TaskRoot=$null;$script:ArpProof=$null;$script:InstallBlocked=$false
:PS  $id=[Security.Principal.WindowsIdentity]::GetCurrent()
:PS  if(!([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or ![Environment]::Is64BitProcess){return 2}
:PS  $locks=@()
:PS  try{
:PS   foreach($name in @('Global\XProxy-Selective-Preview-v1','Global\XProxy-Distribution-v1')){
:PS    $fresh=$false;$m=[Threading.Mutex]::new($true,$name,[ref]$fresh)
:PS    if(!$fresh){$m.Dispose();return 2}
:PS    $locks+=@($m)
:PS   }
:PS   Assert-IdleProcesses
:PS   $pf=[Environment]::GetFolderPath('ProgramFiles')
:PS   if(!$pf){return 2}
:PS   Initialize-Native $pf
:PS   if([XpResetPath]::ShellSid() -cne $id.User.Value){return 2}
:PS   $sid=$id.User.Value;$profile=[XpResetPath]::Profile($id.Token)
:PS   $la=[Environment]::GetFolderPath('LocalApplicationData');$ra=[Environment]::GetFolderPath('ApplicationData');$pd=[Environment]::GetFolderPath('CommonApplicationData')
:PS   if(!$profile -or !$pd -or $la -ine (Join-Path $profile 'AppData\Local') -or $ra -ine (Join-Path $profile 'AppData\Roaming')){return 2}
:PS   $ph=Get-Open $profile
:PS   try{Assert-Owned $ph $sid;if(!$ph.Directory){return 2}}finally{if($ph){$ph.Dispose()}}
:PS   $main=Join-Path $pf 'XProxy';$old=Join-Path $pf 'XProxyApp';$startup=Join-Path $pf 'XProxyStartup';$cache=Join-Path $pf 'XProxyPortableDownloads';$data=Join-Path $pd 'XProxy'
:PS    $roaming=Join-Path $ra 'XProxy'
:PS   $profiles=@((Join-Path $la 'XProxy'))
:PS   # No authenticated ownership for arbitrary Roaming/ProgramData scope.
:PS   if((Test-ExistsNative $roaming) -or (Test-ExistsNative $data)){$script:Incomplete=$true}
:PS   $roots=@($main,$old,$startup,$cache,$data)
:PS   $paths=@((Join-Path $main 'startup\XProxy.exe'),(Join-Path $main 'startup-local\XProxy.exe'),(Join-Path $main 'Portable\startup\XProxy.exe'),(Join-Path $main 'App\XProxy.exe'),(Join-Path $old 'XProxy.exe'),(Join-Path $startup 'startup\XProxy.exe'))
:PS   Assert-NoRecovery $roots (@($profiles)+@($roaming))
:PS   Assert-IdleProcesses
:PS   Clear-OwnedTask $sid $paths
:PS   # The scheduler remains available for a fresh no-task check immediately
:PS   # before verified helper deletion. A foreign task blocks system cleanup.
:PS   try{Clear-UserRun $sid $paths}catch{$script:Incomplete=$true}
:PS   try{$script:ArpProof=Read-ARP @($old,(Join-Path $main 'App'))}catch{$script:Incomplete=$true;$script:InstallBlocked=$true}
:PS   Assert-NoTask;Assert-NoRecovery $roots (@($profiles)+@($roaming));Assert-IdleProcesses
:PS   foreach($r in $profiles){try{Clear-Tree $r 'profile' $sid $sid}catch{$script:Incomplete=$true}}
:PS   foreach($pair in @(@($main,'main'),@($startup,'startup-root'),@($cache,'cache'))){
:PS    try{Assert-NoTask;Assert-NoRecovery $roots (@($profiles)+@($roaming));Clear-Tree $pair[0] $pair[1] '' $sid}catch{$script:Incomplete=$true}
:PS   }
:PS   try{Clear-InstallFolder $old}catch{$script:Incomplete=$true}
:PS   if($script:Incomplete){return 1}
:PS   return 0
:PS  }catch{return 2}
:PS  finally{for($i=$locks.Count-1;$i -ge 0;$i--){$locks[$i].ReleaseMutex();$locks[$i].Dispose()};$id.Dispose()}
:PS }
::XPROXY-RESET-SOURCE-END
