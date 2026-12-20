/**
 * Built-in Windows confinement launcher (zero external dependencies).
 *
 * Runs a command inside a Job Object (kill-on-close, active-process limit, job memory limit, optional
 * hard CPU-rate cap) and an AppContainer (no capabilities => no network unless `allowNetwork`), using
 * Windows PowerShell + an embedded C# P/Invoke harness compiled with `Add-Type`:
 *
 *   CreateJobObjectW -> SetInformationJobObject -> CreateAppContainerProfile / DeriveAppContainerSidFromAppContainerName
 *   -> PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES + PROC_THREAD_ATTRIBUTE_HANDLE_LIST (stdio handles only)
 *   -> CreateProcessW(CREATE_SUSPENDED) -> AssignProcessToJobObject -> ResumeThread -> wait -> TerminateJobObject (reaps
 *   stragglers) -> DeleteAppContainerProfile (in the harness's `finally`, so the profile never outlives the run).
 *
 * Pre-confinement hardening: PowerShell is always `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` (never a
 * bare name resolved through PATH) and is spawned with cwd `%SystemRoot%\System32`, so nothing planted in the target
 * directory (DLLs, scripts) can load before confinement; the target cwd travels only inside the stdin payload.
 * `.bat` / `.cmd` programs are refused (CreateProcessW runs them through cmd.exe, whose argument parsing does not follow
 * the MSVCRT quoting rules: CVE-2024-24576 "BatBadBut").
 *
 * A low-integrity restricted token (`CreateRestrictedToken` + `CreateProcessAsUserW`) is used ONLY when
 * `allowFallbackToRestrictedToken` is set and the AppContainer path fails.
 *
 * AppContainer process creation requires `LOCALAPPDATA` (Windows redirects it to the container's own folder);
 * the harness adds it from the known-folder API when the scrubbed env lacks it.
 *
 * SECURITY INVARIANT: the PowerShell + C# sources are static constants. Nothing caller-controlled (command,
 * args, cwd, env, profile fields) is ever interpolated into them; the whole dynamic payload travels as
 * canonical JSON on the harness's stdin (`buildWindowsLauncherPayload`).
 *
 * FAILS CLOSED: off-Windows (unless an `execFn` is injected for tests), without PowerShell, or on any Win32
 * error the result is `{ ok: false, exitCode: 125, reason: 'os-sandbox-unavailable', diagnostics }`; the
 * command is never run on the bare host.
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { deflateRawSync } from 'node:zlib';
import type { ExecResult } from './process.js';
import type { WhichFn } from './os-sandbox.js';

/** Exit code used when the launcher itself could not confine the command. */
const UNAVAILABLE_EXIT = 125;
/** stderr marker preceding the harness's final diagnostics JSON line. */
export const WINDOWS_LAUNCHER_DIAG_MARKER = '@@WINJOB-DIAG@@';
/** Internet-client capability SID (granted only with `allowNetwork`). */
const INTERNET_CLIENT_SID = 'S-1-15-3-1';
const DEFAULT_MEMORY_MB = 2048;
const DEFAULT_ACTIVE_PROCESS_LIMIT = 64;
const DEFAULT_TIMEOUT_MS = 600_000;
/** Largest timeout the harness can wait for (`WaitForSingleObject` takes a DWORD; INFINITE is excluded). */
const MAX_TIMEOUT_MS = 2_147_483_647;

/** `%SystemRoot%` of the host (launcher binary + spawn cwd). Only drive-absolute/UNC values without quotes are accepted. */
export function resolveHostSystemRoot(systemRoot?: string): string {
  for (const v of [systemRoot, process.env.SystemRoot, process.env.windir]) {
    if (typeof v === 'string' && isWinAbsolute(v) && !v.includes('"') && !v.includes('\0')) return path.win32.normalize(v).replace(/[\\/]+$/, '');
  }
  return 'C:\\Windows';
}

/** The only PowerShell the launcher runs: `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`. */
export function windowsPowerShellPath(systemRoot?: string): string {
  return path.win32.join(resolveHostSystemRoot(systemRoot), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}

/** Working directory PowerShell is spawned in (`%SystemRoot%\System32`), never the untrusted target directory. */
export function windowsLauncherSpawnCwd(systemRoot?: string): string {
  return path.win32.join(resolveHostSystemRoot(systemRoot), 'System32');
}

/**
 * BatBadBut (CVE-2024-24576) guard: true when `command` names a `.bat` / `.cmd` script. Windows ignores surrounding
 * quotes, trailing dots/spaces and the `::$DATA` stream suffix when opening a file, so those are stripped first.
 */
export function isBatchScriptCommand(command: string): boolean {
  let c = command.trim().replace(/^"+|"+$/g, '');
  for (let prev = ''; prev !== c; ) {
    prev = c;
    c = c.replace(/[. ]+$/, '').replace(/::\$data$/i, '');
  }
  return /\.(bat|cmd)$/i.test(c);
}

export interface WindowsLauncherOptions {
  command: string;
  args?: readonly string[];
  /** Absolute working directory (granted MODIFY to the AppContainer SID unless `grantCwd: false`). */
  cwd: string;
  /** Exact environment for the confined process (already scrubbed by the caller). */
  env?: Record<string, string>;
  /** Default false: the AppContainer gets no capabilities, so it has no network. */
  allowNetwork?: boolean;
  /** Job memory limit in MiB (default 2048). */
  memoryMb?: number;
  /** Hard CPU-rate cap, 1..100 percent of total CPU (default: none). */
  cpuPercent?: number;
  /** Job active-process limit (default 64). */
  activeProcessLimit?: number;
  /** AppContainer profile name, `[A-Za-z0-9._-]{1,64}` (default derived from `cwd`). */
  appContainerName?: string;
  /** Opt-in: fall back to a low-integrity restricted token if AppContainer setup fails. Default false. */
  allowFallbackToRestrictedToken?: boolean;
  /** Grant the AppContainer SID MODIFY on `cwd` for the duration of the run (revoked afterwards). Default true. */
  grantCwd?: boolean;
  /**
   * Absolute paths the confined process must not reach (e.g. `plan.windowsProfile.aclDeny[].path`). Every one that lies
   * inside `cwd` and exists gets an explicit DENY ACE for the AppContainer SID before launch (fail closed if any cannot be
   * applied); both the denies and the `cwd` grant are removed after the run.
   */
  aclDeny?: readonly string[];
  /** Milliseconds, integer 1..2147483647. Default 600000. */
  timeoutMs?: number;
  /** `%USERPROFILE%` for the cwd safety check. Default: `env.USERPROFILE`, then the host env, then `os.homedir()`. */
  userProfileDir?: string;
  /**
   * `%SystemRoot%` for the cwd safety check (default: `env.SystemRoot`, then the host env, then `C:\\Windows`), and for the
   * absolute PowerShell path + its `System32` spawn cwd (default: the host env, then `C:\\Windows`).
   */
  systemRoot?: string;
  /** Host platform override (tests). Default `process.platform`. */
  hostPlatform?: NodeJS.Platform;
  whichFn?: WhichFn;
}

export interface WindowsLauncherCapabilities {
  available: boolean;
  hostPlatform: NodeJS.Platform;
  /** Resolved PowerShell executable, or null. */
  powershell: string | null;
  /** Why the launcher is unavailable (null when available). */
  reason: string | null;
  /** Win32 primitives the harness drives. */
  primitives: readonly string[];
}

export interface WindowsLauncherDiagnostics {
  launcher: 'builtin-powershell';
  hostPlatform: NodeJS.Platform;
  powershell: string | null;
  /** True only when the harness confirmed the command ran confined. */
  ok: boolean;
  /** Last harness stage reached (e.g. `job-limits`, `appcontainer-profile`, `launch-appcontainer`, `done`). */
  stage: string;
  win32Error: number | null;
  confinement: 'appcontainer' | 'restricted-token' | null;
  appContainerName: string;
  appContainerSid: string | null;
  /** True when no network capability was granted to an AppContainer; false for restricted-token fallback. */
  networkBlocked: boolean | null;
  cwdGrant: 'ok' | 'failed' | 'skipped' | null;
  /** Deny ACEs applied for `aclDeny` paths inside `cwd`: `ok`, `failed` (run refused) or `skipped` (none existed). */
  aclDeny: 'ok' | 'failed' | 'skipped' | null;
  /** Removal of the temporary grant + deny ACEs after the run. */
  aclCleanup: 'ok' | 'failed' | 'skipped' | null;
  /** `DeleteAppContainerProfile` on teardown: `ok`, `failed`, or `skipped` (no profile was created). */
  profileCleanup: 'ok' | 'failed' | 'skipped' | null;
  job: { killOnJobClose: true; activeProcessLimit: number; memoryLimitBytes: number; cpuRatePercent: number | null };
  timedOut: boolean;
  message: string | null;
}

export interface WindowsLauncherResult {
  ok: boolean;
  exitCode: number;
  reason: 'os-sandbox-unavailable' | 'timeout' | 'nonzero-exit' | null;
  stdout: string;
  stderr: string;
  diagnostics: WindowsLauncherDiagnostics;
}

export type WindowsLauncherExecFn = (
  cmd: string,
  args: readonly string[],
  opts: { stdin: string; cwd: string; env: Record<string, string>; timeoutMs: number },
) => Promise<ExecResult>;

/** Static C# P/Invoke harness (C# 5: compiles under Windows PowerShell 5.1 and PowerShell 7). */
const HARNESS_CSHARP = String.raw`using System;using System.ComponentModel;using System.Runtime.InteropServices;using System.Text;
public static class WinJobHarness{
public static string Stage="init";public static string Confinement=null;public static bool TimedOut=false;
[StructLayout(LayoutKind.Sequential)]struct BasicLimit{public long PerProcessTime;public long PerJobTime;public uint LimitFlags;public UIntPtr MinWs;public UIntPtr MaxWs;public uint ActiveProcessLimit;public UIntPtr Affinity;public uint PriorityClass;public uint SchedulingClass;}
[StructLayout(LayoutKind.Sequential)]struct IoCounters{public ulong A,B,C,D,E,F;}
[StructLayout(LayoutKind.Sequential)]struct ExtLimit{public BasicLimit Basic;public IoCounters Io;public UIntPtr ProcessMemoryLimit;public UIntPtr JobMemoryLimit;public UIntPtr PeakProcess;public UIntPtr PeakJob;}
[StructLayout(LayoutKind.Sequential)]struct CpuRate{public uint ControlFlags;public uint Rate;}
[StructLayout(LayoutKind.Sequential)]struct SidAttr{public IntPtr Sid;public uint Attributes;}
[StructLayout(LayoutKind.Sequential)]struct SecCaps{public IntPtr AppContainerSid;public IntPtr Capabilities;public uint CapabilityCount;public uint Reserved;}
[StructLayout(LayoutKind.Sequential)]struct StartupInfo{public int cb;public IntPtr lpReserved,lpDesktop,lpTitle;public int dwX,dwY,dwXSize,dwYSize,dwXCountChars,dwYCountChars,dwFillAttribute,dwFlags;public short wShowWindow,cbReserved2;public IntPtr lpReserved2,hStdInput,hStdOutput,hStdError;}
[StructLayout(LayoutKind.Sequential)]struct StartupInfoEx{public StartupInfo Si;public IntPtr AttributeList;}
[StructLayout(LayoutKind.Sequential)]struct ProcInfo{public IntPtr hProcess,hThread;public int Pid,Tid;}
[DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)]static extern IntPtr CreateJobObjectW(IntPtr a,string n);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool SetInformationJobObject(IntPtr j,int c,ref ExtLimit i,int s);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool SetInformationJobObject(IntPtr j,int c,ref CpuRate i,int s);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool SetInformationJobObject(IntPtr j,int c,ref uint i,int s);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool AssignProcessToJobObject(IntPtr j,IntPtr p);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool TerminateJobObject(IntPtr j,uint c);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool TerminateProcess(IntPtr p,uint c);
[DllImport("kernel32.dll",SetLastError=true)]static extern uint ResumeThread(IntPtr t);
[DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr h,uint ms);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool GetExitCodeProcess(IntPtr h,out uint c);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetStdHandle(int n);
[DllImport("kernel32.dll")]static extern IntPtr GetCurrentProcess();
[DllImport("kernel32.dll",SetLastError=true)]static extern bool InitializeProcThreadAttributeList(IntPtr l,int n,int f,ref IntPtr s);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool UpdateProcThreadAttribute(IntPtr l,uint f,IntPtr a,IntPtr v,IntPtr s,IntPtr p,IntPtr r);
[DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)]static extern bool CreateProcessW(string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref StartupInfoEx si,out ProcInfo pi);
[DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]static extern bool CreateProcessAsUserW(IntPtr tok,string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref StartupInfoEx si,out ProcInfo pi);
[DllImport("userenv.dll",CharSet=CharSet.Unicode)]static extern int CreateAppContainerProfile(string n,string d,string desc,IntPtr caps,uint count,out IntPtr sid);
[DllImport("userenv.dll",CharSet=CharSet.Unicode)]static extern int DeriveAppContainerSidFromAppContainerName(string n,out IntPtr sid);
[DllImport("userenv.dll",CharSet=CharSet.Unicode)]static extern int DeleteAppContainerProfile(string n);
[DllImport("kernel32.dll",SetLastError=true)]static extern bool SetHandleInformation(IntPtr h,uint m,uint f);
[DllImport("kernel32.dll")]static extern void DeleteProcThreadAttributeList(IntPtr l);
[DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]static extern bool ConvertStringSidToSidW(string s,out IntPtr sid);
[DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]static extern bool ConvertSidToStringSidW(IntPtr sid,out IntPtr s);
[DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t);
[DllImport("advapi32.dll",SetLastError=true)]static extern bool CreateRestrictedToken(IntPtr t,uint f,uint nd,IntPtr d,uint np,IntPtr p,uint nr,IntPtr r,out IntPtr nt);
[DllImport("advapi32.dll",SetLastError=true)]static extern bool SetTokenInformation(IntPtr t,int c,ref SidAttr i,int s);
[DllImport("advapi32.dll")]static extern int GetLengthSid(IntPtr sid);
static void Check(bool ok,string stage){if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error(),stage);}
static IntPtr Sid(string s){IntPtr p;Check(ConvertStringSidToSidW(s,out p),"sid");return p;}
public static string EnsureProfile(string name){Stage="appcontainer-profile";IntPtr sid;int hr=CreateAppContainerProfile(name,name,name,IntPtr.Zero,0,out sid);
if(hr==unchecked((int)0x800700B7))hr=DeriveAppContainerSidFromAppContainerName(name,out sid);if(hr!=0)throw new Win32Exception(hr,Stage);
IntPtr s;Check(ConvertSidToStringSidW(sid,out s),Stage);return Marshal.PtrToStringUni(s);}
public static int DeleteProfile(string name){return DeleteAppContainerProfile(name);}
static string Quote(string a){if(a.Length>0&&a.IndexOfAny(new char[]{' ','\t','\n','\v','"'})<0)return a;var sb=new StringBuilder("\"");int bs=0;
foreach(char c in a){if(c=='\\'){bs++;continue;}if(c=='"')sb.Append('\\',bs*2+1);else sb.Append('\\',bs);bs=0;sb.Append(c);}
sb.Append('\\',bs*2);sb.Append('"');return sb.ToString();}
static StartupInfoEx BaseSi(bool ext){var si=new StartupInfoEx();si.Si.cb=ext?Marshal.SizeOf(typeof(StartupInfoEx)):Marshal.SizeOf(typeof(StartupInfo));si.Si.dwFlags=0x100;
si.Si.hStdInput=GetStdHandle(-10);si.Si.hStdOutput=GetStdHandle(-11);si.Si.hStdError=GetStdHandle(-12);return si;}
static IntPtr[] StdHandles(StartupInfoEx si){var l=new System.Collections.Generic.List<IntPtr>();
foreach(var h in new IntPtr[]{si.Si.hStdInput,si.Si.hStdOutput,si.Si.hStdError}){if(h==IntPtr.Zero||h==new IntPtr(-1)||l.Contains(h))continue;Check(SetHandleInformation(h,1,1),"handle-list");l.Add(h);}return l.ToArray();}
static IntPtr AttrList(IntPtr scp,int scSize,IntPtr[] hs){int n=(scp!=IntPtr.Zero?1:0)+(hs.Length>0?1:0);if(n==0)return IntPtr.Zero;
IntPtr size=IntPtr.Zero;InitializeProcThreadAttributeList(IntPtr.Zero,n,0,ref size);IntPtr list=Marshal.AllocHGlobal(size);
Check(InitializeProcThreadAttributeList(list,n,0,ref size),"attribute-list");
if(scp!=IntPtr.Zero)Check(UpdateProcThreadAttribute(list,0,new IntPtr(0x00020009),scp,new IntPtr(scSize),IntPtr.Zero,IntPtr.Zero),"security-capabilities");
if(hs.Length>0){IntPtr hb=Marshal.AllocHGlobal(IntPtr.Size*hs.Length);Marshal.Copy(hs,0,hb,hs.Length);
Check(UpdateProcThreadAttribute(list,0,new IntPtr(0x00020002),hb,new IntPtr(IntPtr.Size*hs.Length),IntPtr.Zero,IntPtr.Zero),"handle-list");}
return list;}
static ProcInfo LaunchAppContainer(string cmd,string cwd,IntPtr env,string acSid,string[] caps){Stage="launch-appcontainer";
var sc=new SecCaps();sc.AppContainerSid=Sid(acSid);sc.CapabilityCount=(uint)caps.Length;
if(caps.Length>0){int sz=Marshal.SizeOf(typeof(SidAttr));sc.Capabilities=Marshal.AllocHGlobal(sz*caps.Length);
for(int i=0;i<caps.Length;i++){var sa=new SidAttr();sa.Sid=Sid(caps[i]);sa.Attributes=4;Marshal.StructureToPtr(sa,new IntPtr(sc.Capabilities.ToInt64()+i*sz),false);}}
IntPtr scp=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecCaps)));Marshal.StructureToPtr(sc,scp,false);
var si=BaseSi(true);var hs=StdHandles(si);si.AttributeList=AttrList(scp,Marshal.SizeOf(typeof(SecCaps)),hs);ProcInfo pi;
Check(CreateProcessW(null,new StringBuilder(cmd),IntPtr.Zero,IntPtr.Zero,hs.Length>0,0x4|0x400|0x80000,env,cwd,ref si,out pi),Stage);DeleteProcThreadAttributeList(si.AttributeList);Confinement="appcontainer";return pi;}
static ProcInfo LaunchRestricted(string cmd,string cwd,IntPtr env){Stage="restricted-token";IntPtr tok,rt;
Check(OpenProcessToken(GetCurrentProcess(),0x8B,out tok),Stage);Check(CreateRestrictedToken(tok,0x1|0x4,0,IntPtr.Zero,0,IntPtr.Zero,0,IntPtr.Zero,out rt),Stage);
var tml=new SidAttr();tml.Sid=Sid("S-1-16-4096");tml.Attributes=0x20;Check(SetTokenInformation(rt,25,ref tml,Marshal.SizeOf(typeof(SidAttr))+GetLengthSid(tml.Sid)),Stage);
Stage="launch-restricted-token";var si=BaseSi(true);var hs=StdHandles(si);si.AttributeList=AttrList(IntPtr.Zero,0,hs);uint fl=0x4|0x400;
if(si.AttributeList!=IntPtr.Zero)fl|=0x80000;else si.Si.cb=Marshal.SizeOf(typeof(StartupInfo));ProcInfo pi;
Check(CreateProcessAsUserW(rt,null,new StringBuilder(cmd),IntPtr.Zero,IntPtr.Zero,hs.Length>0,fl,env,cwd,ref si,out pi),Stage);
if(si.AttributeList!=IntPtr.Zero)DeleteProcThreadAttributeList(si.AttributeList);Confinement="restricted-token";return pi;}
public static int Run(string[] argv,string cwd,string[] env,string acSid,string[] caps,bool allowFallback,long memBytes,uint procLimit,uint cpuPercent,uint timeoutMs){
Stage="job-create";IntPtr job=CreateJobObjectW(IntPtr.Zero,null);Check(job!=IntPtr.Zero,Stage);
Stage="job-limits";var ext=new ExtLimit();ext.Basic.LimitFlags=0x2000|0x8|0x400|(memBytes>0?0x200u:0u);ext.Basic.ActiveProcessLimit=procLimit;ext.JobMemoryLimit=new UIntPtr((ulong)memBytes);
Check(SetInformationJobObject(job,9,ref ext,Marshal.SizeOf(typeof(ExtLimit))),Stage);
Stage="job-ui";uint ui=0xE8;Check(SetInformationJobObject(job,4,ref ui,4),Stage);
if(cpuPercent>0){Stage="job-cpu";var cr=new CpuRate();cr.ControlFlags=0x1|0x4;cr.Rate=cpuPercent*100;Check(SetInformationJobObject(job,15,ref cr,8),Stage);}
var cmd=new StringBuilder();foreach(var a in argv){if(cmd.Length>0)cmd.Append(' ');cmd.Append(Quote(a));}
bool lad=false;foreach(var e in env){if(e.StartsWith("LOCALAPPDATA=",StringComparison.OrdinalIgnoreCase))lad=true;}
if(!lad&&acSid!=null){var l=new System.Collections.Generic.List<string>(env);l.Add("LOCALAPPDATA="+Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));env=l.ToArray();}
IntPtr envBlock=Marshal.StringToHGlobalUni(string.Join("\0",env)+"\0\0");ProcInfo pi=new ProcInfo();bool started=false;
if(acSid!=null){try{pi=LaunchAppContainer(cmd.ToString(),cwd,envBlock,acSid,caps);started=true;}catch(Win32Exception){if(!allowFallback)throw;}}
if(!started){if(!allowFallback)throw new Win32Exception(5,"appcontainer-unavailable");pi=LaunchRestricted(cmd.ToString(),cwd,envBlock);}
Stage="job-assign";if(!AssignProcessToJobObject(job,pi.hProcess)){int e=Marshal.GetLastWin32Error();TerminateProcess(pi.hProcess,125);throw new Win32Exception(e,Stage);}
Stage="resume";if(ResumeThread(pi.hThread)==0xFFFFFFFF){int e=Marshal.GetLastWin32Error();TerminateJobObject(job,125);throw new Win32Exception(e,Stage);}
Stage="wait";uint w=WaitForSingleObject(pi.hProcess,timeoutMs==0?0xFFFFFFFF:timeoutMs);uint code;
if(w==0x102){TimedOut=true;TerminateJobObject(job,124);WaitForSingleObject(pi.hProcess,5000);code=124;}
else{if(w!=0){int e=Marshal.GetLastWin32Error();TerminateJobObject(job,125);throw new Win32Exception(e,Stage);}Check(GetExitCodeProcess(pi.hProcess,out code),"exit-code");}
TerminateJobObject(job,code);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);CloseHandle(job);Stage="done";return unchecked((int)code);}
}`;

/**
 * Static PowerShell bootstrap. `__HARNESS_CSHARP_B64__` is replaced once by the base64 of the raw-deflated static
 * {@link HARNESS_CSHARP} constant (keeps `-EncodedCommand` under the 32 KiB command-line limit) — never by
 * anything derived from a run's options.
 */
const HARNESS_POWERSHELL = String.raw`$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$d=[ordered]@{ok=$false;stage='read-payload';win32Error=$null;confinement=$null;appContainerSid=$null;cwdGrant='skipped';aclDeny='skipped';aclCleanup='skipped';profileCleanup='skipped';timedOut=$false;message=$null}
$code=125
$ic=Join-Path ([Environment]::SystemDirectory) 'icacls.exe'
$sid=$null;$granted=$false;$denied=New-Object Collections.Generic.List[string];$orig=@{};$kill=@()
function Get-Fsi($x){if(Test-Path -LiteralPath $x -PathType Container){[IO.DirectoryInfo]$x}else{[IO.FileInfo]$x}}
function Get-Dacl($x){$i=Get-Fsi $x;if($i.PSObject.Methods['GetAccessControl']){$i.GetAccessControl('Access')}else{[IO.FileSystemAclExtensions]::GetAccessControl($i,[Security.AccessControl.AccessControlSections]'Access')}}
function Set-Dacl($x,$s){$i=Get-Fsi $x;$a=$(if($i -is [IO.DirectoryInfo]){New-Object Security.AccessControl.DirectorySecurity}else{New-Object Security.AccessControl.FileSecurity});$a.SetSecurityDescriptorSddlForm($s,'Access')
if($i.PSObject.Methods['SetAccessControl']){$i.SetAccessControl($a)}else{[IO.FileSystemAclExtensions]::SetAccessControl($i,$a)}}
function Test-AcAce($x){foreach($r in (Get-Dacl $x).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($kill -contains $r.IdentityReference.Value -and [string]$r.AccessControlType -eq 'Allow'){return $true}};return $false}
function Invoke-Acl($a){$o=$ErrorActionPreference;$ErrorActionPreference='Continue';& $ic @a 2>&1|Out-Null;$r=$LASTEXITCODE;$ErrorActionPreference=$o;return ($r -eq 0)}
try{
$p=[Console]::In.ReadToEnd()|ConvertFrom-Json
if($p.v -ne 1){throw 'unsupported payload version'}
$d.stage='compile'
$z=New-Object IO.Compression.DeflateStream((New-Object IO.MemoryStream(,[Convert]::FromBase64String('__HARNESS_CSHARP_B64__'))),[IO.Compression.CompressionMode]::Decompress)
Add-Type -TypeDefinition ((New-Object IO.StreamReader($z,[Text.Encoding]::UTF8)).ReadToEnd()) -Language CSharp
try{$sid=[WinJobHarness]::EnsureProfile([string]$p.appContainerName)}catch{if(-not $p.allowFallbackToRestrictedToken){throw};$d.message=$_.Exception.Message}
$d.appContainerSid=$sid
$deny=@(@($p.aclDeny)|Where-Object{$_ -and (Test-Path -LiteralPath ([string]$_))})
if($deny.Count -gt 0 -and -not $sid){[WinJobHarness]::Stage='acl-deny';$d.aclDeny='failed';throw 'acl-deny requires an AppContainer SID'}
$fb=[bool]$p.allowFallbackToRestrictedToken -and $deny.Count -eq 0
if($sid -and $p.grantCwd){$granted=$true;$d.cwdGrant=$(if(Invoke-Acl @([string]$p.cwd,'/grant',('*'+$sid+':(OI)(CI)M'),'/Q')){'ok'}else{'failed'})}
if($deny.Count -gt 0){[WinJobHarness]::Stage='acl-deny';$d.aclDeny='failed';$kill=@($sid,'S-1-15-2-1','S-1-15-2-2')
foreach($x in $deny){$x=[string]$x;$orig[$x]=(Get-Dacl $x).GetSecurityDescriptorSddlForm('Access');$denied.Add($x)
$perm=$(if(Test-Path -LiteralPath $x -PathType Container){'(OI)(CI)F'}else{'F'})
if(-not ((Invoke-Acl @($x,'/inheritance:d','/Q')) -and (Invoke-Acl @($x,'/remove:g',('*'+$sid),'*S-1-15-2-1','*S-1-15-2-2','/Q')) -and (Invoke-Acl @($x,'/deny',('*'+$sid+':'+$perm),'/Q')))){throw ('acl-deny failed: '+$x)}
if(Test-AcAce $x){throw ('acl-deny failed: '+$x)}}
$d.aclDeny='ok'}
$code=[WinJobHarness]::Run([string[]]@($p.argv),[string]$p.cwd,[string[]]@($p.env),$sid,[string[]]@($p.capabilities),$fb,[long]$p.memoryLimitBytes,[uint32]$p.activeProcessLimit,[uint32]$p.cpuRatePercent,[uint32]$p.timeoutMs)
$d.ok=$true
}catch{$e=$_.Exception;while($e.InnerException){$e=$e.InnerException}
if($e -is [ComponentModel.Win32Exception]){$d.win32Error=$e.NativeErrorCode};$d.message=$e.Message;$code=125}
finally{if($granted -or $denied.Count -gt 0){$c='ok'
foreach($x in $denied){try{Set-Dacl $x $orig[$x]}catch{$c='failed'}
if(-not (Invoke-Acl @($x,'/remove:d',('*'+$sid),'/Q'))){$c='failed'}}
if($granted -and -not (Invoke-Acl @([string]$p.cwd,'/remove:g',('*'+$sid),'/Q'))){$c='failed'}
foreach($x in @(@([string]$p.cwd)+$denied)){try{$h=$false;foreach($r in (Get-Dacl $x).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.IdentityReference.Value -eq $sid){$h=$true}};if($h){$c='failed'}}catch{$c='failed'}}
$d.aclCleanup=$c}
if($sid){try{$d.profileCleanup=$(if([WinJobHarness]::DeleteProfile([string]$p.appContainerName) -eq 0){'ok'}else{'failed'})}catch{$d.profileCleanup='failed'}}}
try{$d.stage=[WinJobHarness]::Stage;$d.confinement=[WinJobHarness]::Confinement;$d.timedOut=[WinJobHarness]::TimedOut}catch{}
if($d.timedOut){$d.ok=$false}
[Console]::Error.Write("` + '`n' + String.raw`@@WINJOB-DIAG@@"+($d|ConvertTo-Json -Compress)+"` + '`n' + String.raw`")
exit $code
`;

let harnessB64: string | null = null;

/** Base64 (UTF-16LE) of the static harness, ready for `powershell -EncodedCommand`. Deterministic. */
export function buildWindowsJobHarnessBase64(): string {
  harnessB64 ??= Buffer.from(
    HARNESS_POWERSHELL.replace('__HARNESS_CSHARP_B64__', deflateRawSync(Buffer.from(HARNESS_CSHARP, 'utf8'), { level: 9 }).toString('base64')),
    'utf16le',
  ).toString('base64');
  return harnessB64;
}

/** Fixed PowerShell argv (the only thing on the command line besides the static harness). */
export function windowsHarnessArgs(): string[] {
  return ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', buildWindowsJobHarnessBase64()];
}

/** Stable AppContainer profile name for a working directory. */
export function defaultAppContainerName(cwd: string): string {
  return `sandbox.${Buffer.from(cwd.toLowerCase()).toString('base64url').slice(0, 32)}`;
}

/** JSON with sorted object keys and every non-ASCII code unit escaped (`\uXXXX`): byte-stable, codepage-proof. */
function canonicalJson(value: unknown): string {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    if (v && typeof v === 'object') {
      return Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, sort((v as Record<string, unknown>)[k])]));
    }
    return v;
  };
  return JSON.stringify(sort(value)).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

function assertNoNul(label: string, v: string): void {
  if (v.includes('\0')) throw new Error(`${label} contains a NUL character`);
}

/** Drive-absolute (`C:\\…`) or UNC (`\\\\server\\share…`); device paths (`\\\\?\\`, `\\\\.\\`) are not accepted. */
const isWinAbsolute = (p: string) => /^[A-Za-z]:[\\/]/.test(p) || /^[\\/]{2}[^\\/?.]/.test(p);
/** Normalized, case-folded, no trailing separator: the key used for ancestor comparisons. */
const winKey = (p: string) => path.win32.normalize(p).replace(/[\\/]+$/, '').toLowerCase();
const isSameOrUnder = (child: string, ancestor: string) => child === ancestor || child.startsWith(`${ancestor}\\`);

function envLookup(env: Record<string, string> | undefined, name: string): string | undefined {
  const key = env ? Object.keys(env).find((k) => k.toUpperCase() === name.toUpperCase()) : undefined;
  return key ? env![key] : undefined;
}

function resolveTimeoutMs(t: number | undefined): number {
  const v = t ?? DEFAULT_TIMEOUT_MS;
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > MAX_TIMEOUT_MS) {
    throw new Error(`invalid timeoutMs: ${v} (expected an integer 1..${MAX_TIMEOUT_MS})`);
  }
  return v;
}

/**
 * The working directory is granted MODIFY for the run, so it must never be a drive/share root, `%SystemRoot%` or
 * `%USERPROFILE%` (or an ancestor of either). Every candidate value of those locations is checked.
 */
function assertSafeCwd(opts: WindowsLauncherOptions): string {
  const cwd = opts.cwd;
  if (typeof cwd !== 'string' || !isWinAbsolute(cwd)) throw new Error(`cwd must be an absolute Windows path: ${JSON.stringify(cwd)}`);
  if (cwd.includes('"')) throw new Error('cwd must not contain a double quote');
  const key = winKey(cwd);
  if (key === winKey(path.win32.parse(path.win32.normalize(cwd)).root)) throw new Error(`refusing a drive or share root as cwd: ${cwd}`);
  const candidates = (vals: (string | undefined)[]) => vals.filter((v): v is string => typeof v === 'string' && isWinAbsolute(v)).map(winKey);
  for (const p of candidates([opts.userProfileDir, envLookup(opts.env, 'USERPROFILE'), process.env.USERPROFILE, homedir()])) {
    if (isSameOrUnder(p, key)) throw new Error(`refusing cwd ${cwd}: it is %USERPROFILE% or one of its ancestors`);
  }
  for (const p of candidates([opts.systemRoot, envLookup(opts.env, 'SystemRoot'), process.env.SystemRoot, process.env.windir, 'C:\\Windows'])) {
    if (isSameOrUnder(p, key)) throw new Error(`refusing cwd ${cwd}: it is %SystemRoot% or one of its ancestors`);
  }
  return path.win32.normalize(cwd).replace(/[\\/]+$/, '');
}

/**
 * Deny paths the harness must enforce: those inside `cwd` (the only place the AppContainer is granted access).
 * Refuses a `cwd` that itself lies inside a denied path. Sorted, de-duplicated, no trailing separators.
 */
function resolveAclDeny(cwd: string, aclDeny: readonly string[] | undefined): string[] {
  const cwdKey = winKey(cwd);
  const out = new Map<string, string>();
  for (const [i, raw] of (aclDeny ?? []).entries()) {
    if (typeof raw !== 'string') throw new Error(`aclDeny[${i}] must be a string`);
    assertNoNul(`aclDeny[${i}]`, raw);
    if (raw.includes('"') || !isWinAbsolute(raw)) throw new Error(`aclDeny[${i}] must be an absolute Windows path: ${JSON.stringify(raw)}`);
    const k = winKey(raw);
    if (isSameOrUnder(cwdKey, k)) throw new Error(`refusing cwd ${cwd}: it lies inside the denied path ${raw}`);
    if (isSameOrUnder(k, cwdKey)) out.set(k, path.win32.normalize(raw).replace(/[\\/]+$/, ''));
  }
  return [...out.keys()].sort().map((k) => out.get(k)!);
}

interface ResolvedLimits {
  memoryLimitBytes: number;
  activeProcessLimit: number;
  cpuRatePercent: number | null;
  appContainerName: string;
}

function resolveLimits(opts: WindowsLauncherOptions): ResolvedLimits {
  const memoryMb = opts.memoryMb ?? DEFAULT_MEMORY_MB;
  if (!Number.isInteger(memoryMb) || memoryMb < 1 || memoryMb > 1024 * 1024) throw new Error(`invalid memoryMb: ${memoryMb}`);
  const activeProcessLimit = opts.activeProcessLimit ?? DEFAULT_ACTIVE_PROCESS_LIMIT;
  if (!Number.isInteger(activeProcessLimit) || activeProcessLimit < 1 || activeProcessLimit > 4096) throw new Error(`invalid activeProcessLimit: ${activeProcessLimit}`);
  const cpu = opts.cpuPercent;
  if (cpu !== undefined && (!Number.isInteger(cpu) || cpu < 1 || cpu > 100)) throw new Error(`invalid cpuPercent: ${cpu} (expected 1..100)`);
  const appContainerName = opts.appContainerName ?? defaultAppContainerName(opts.cwd);
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(appContainerName)) throw new Error(`invalid appContainerName: ${JSON.stringify(appContainerName)}`);
  return { memoryLimitBytes: memoryMb * 1024 * 1024, activeProcessLimit, cpuRatePercent: cpu ?? null, appContainerName };
}

/** The canonical JSON payload written to the harness's stdin. Throws on invalid options. */
export function buildWindowsLauncherPayload(opts: WindowsLauncherOptions): string {
  if (typeof opts.command !== 'string' || opts.command.length === 0) throw new Error('command is required');
  if (isBatchScriptCommand(opts.command)) throw new Error(`refusing a .bat/.cmd command (BatBadBut, CVE-2024-24576): ${JSON.stringify(opts.command)}`);
  if (opts.command.includes('"')) throw new Error('command must not contain a double quote');
  const argv = [opts.command, ...(opts.args ?? [])];
  argv.forEach((a, i) => assertNoNul(`argv[${i}]`, a));
  assertNoNul('cwd', opts.cwd);
  const cwd = assertSafeCwd(opts);
  const aclDeny = resolveAclDeny(cwd, opts.aclDeny);
  const timeoutMs = resolveTimeoutMs(opts.timeoutMs);
  const env = Object.entries(opts.env ?? {}).map(([k, v]) => {
    if (k.length === 0 || k.slice(1).includes('=')) throw new Error(`invalid env name: ${JSON.stringify(k)}`);
    assertNoNul(`env ${k}`, k);
    assertNoNul(`env ${k}`, v);
    return `${k}=${v}`;
  });
  env.sort((a, b) => (a.toUpperCase() < b.toUpperCase() ? -1 : a.toUpperCase() > b.toUpperCase() ? 1 : 0));
  const limits = resolveLimits(opts);
  return canonicalJson({
    v: 1,
    argv,
    cwd,
    aclDeny,
    env,
    capabilities: opts.allowNetwork ? [INTERNET_CLIENT_SID] : [],
    allowFallbackToRestrictedToken: opts.allowFallbackToRestrictedToken === true,
    grantCwd: opts.grantCwd !== false,
    appContainerName: limits.appContainerName,
    memoryLimitBytes: limits.memoryLimitBytes,
    activeProcessLimit: limits.activeProcessLimit,
    cpuRatePercent: limits.cpuRatePercent ?? 0,
    timeoutMs,
  });
}

/** Detects whether the built-in launcher can run on this host. Never throws; never spawns. */
export function probeWindowsLauncherCapabilities(opts: { hostPlatform?: NodeJS.Platform; whichFn?: WhichFn; systemRoot?: string } = {}): WindowsLauncherCapabilities {
  const hostPlatform = opts.hostPlatform ?? process.platform;
  const primitives = [
    'CreateJobObjectW', 'SetInformationJobObject', 'CreateAppContainerProfile', 'DeriveAppContainerSidFromAppContainerName',
    'PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES', 'PROC_THREAD_ATTRIBUTE_HANDLE_LIST', 'CreateProcessW(CREATE_SUSPENDED)',
    'AssignProcessToJobObject', 'ResumeThread', 'DeleteAppContainerProfile',
  ];
  if (hostPlatform !== 'win32') return { available: false, hostPlatform, powershell: null, reason: `host platform is ${hostPlatform}, not win32`, primitives };
  // The executable is ALWAYS the absolute %SystemRoot% path; an injected `whichFn` only gates availability (a PATH hit is
  // never executed). Without one, the absolute path itself must exist.
  const canonical = windowsPowerShellPath(opts.systemRoot);
  let present: boolean;
  if (opts.whichFn) {
    let found: string | null = null;
    try {
      found = opts.whichFn('powershell');
    } catch {
      found = null;
    }
    present = typeof found === 'string' && found.length > 0;
  } else {
    present = existsSync(canonical);
  }
  return present
    ? { available: true, hostPlatform, powershell: canonical, reason: null, primitives }
    : { available: false, hostPlatform, powershell: null, reason: `Windows PowerShell not found at ${canonical}`, primitives };
}

/** Default exec: spawns PowerShell directly (no shell), writes the payload to stdin, kills the tree on timeout. */
export const defaultWindowsLauncherExec: WindowsLauncherExecFn = (cmd, args, opts) =>
  new Promise((resolve) => {
    const started = Date.now();
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let spawnError: string | null = null;
    const child = spawn(cmd, [...args], { cwd: opts.cwd, env: opts.env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, shell: false });
    child.stdout.setEncoding('utf8').on('data', (d: string) => { stdout += d; });
    child.stderr.setEncoding('utf8').on('data', (d: string) => { stderr += d; });
    child.stdin.on('error', () => {});
    child.stdin.end(opts.stdin);
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid !== undefined) spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true });
    }, opts.timeoutMs);
    child.on('error', (e) => { spawnError = e.message; });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ exitCode: timedOut ? null : code, timedOut, spawnError, stdout, stderr, wallClockMs: Date.now() - started });
    });
  });

type HarnessDiag = Partial<Pick<WindowsLauncherDiagnostics, 'ok' | 'stage' | 'win32Error' | 'confinement' | 'appContainerSid' | 'cwdGrant' | 'aclDeny' | 'aclCleanup' | 'profileCleanup' | 'timedOut' | 'message'>>;

/** Splits the harness's trailing diagnostics line off stderr (the LAST marker wins: it is written after the job is terminated). */
export function splitHarnessDiagnostics(stderr: string): { stderr: string; diag: HarnessDiag | null } {
  const at = stderr.lastIndexOf(`\n${WINDOWS_LAUNCHER_DIAG_MARKER}`);
  const start = at === -1 ? (stderr.startsWith(WINDOWS_LAUNCHER_DIAG_MARKER) ? 0 : -1) : at;
  if (start === -1) return { stderr, diag: null };
  const lineStart = start + (at === -1 ? 0 : 1) + WINDOWS_LAUNCHER_DIAG_MARKER.length;
  const eol = stderr.indexOf('\n', lineStart);
  const json = stderr.slice(lineStart, eol === -1 ? undefined : eol).trim();
  let diag: HarnessDiag | null = null;
  try {
    const raw = JSON.parse(json) as Record<string, unknown>;
    const str = (v: unknown) => (typeof v === 'string' ? v : null);
    const confinement = raw.confinement === 'appcontainer' || raw.confinement === 'restricted-token' ? raw.confinement : null;
    const tri = (v: unknown) => (v === 'ok' || v === 'failed' || v === 'skipped' ? v : null);
    const cwdGrant = tri(raw.cwdGrant);
    diag = {
      ok: raw.ok === true,
      stage: str(raw.stage) ?? 'unknown',
      win32Error: typeof raw.win32Error === 'number' ? raw.win32Error : null,
      confinement,
      appContainerSid: str(raw.appContainerSid),
      cwdGrant,
      aclDeny: tri(raw.aclDeny),
      aclCleanup: tri(raw.aclCleanup),
      profileCleanup: tri(raw.profileCleanup),
      timedOut: raw.timedOut === true,
      message: str(raw.message),
    };
  } catch {
    diag = null;
  }
  return { stderr: stderr.slice(0, start) + (eol === -1 ? '' : stderr.slice(eol + 1)), diag };
}

/**
 * Runs `command` confined by a Job Object + AppContainer through the built-in PowerShell harness.
 * FAILS CLOSED (exit 125, `os-sandbox-unavailable`) whenever confinement cannot be confirmed.
 */
export async function runWindowsConfined(opts: WindowsLauncherOptions, execFn?: WindowsLauncherExecFn): Promise<WindowsLauncherResult> {
  const hostPlatform = opts.hostPlatform ?? process.platform;
  const caps = probeWindowsLauncherCapabilities({
    hostPlatform: execFn ? 'win32' : hostPlatform,
    ...(opts.whichFn ? { whichFn: opts.whichFn } : {}),
    ...(opts.systemRoot !== undefined ? { systemRoot: opts.systemRoot } : {}),
  });
  let limits: ResolvedLimits | null = null;
  let payload: string | null = null;
  let invalidReason: string | null = null;
  try {
    limits = resolveLimits(opts);
    payload = buildWindowsLauncherPayload(opts);
  } catch (e) {
    invalidReason = e instanceof Error ? e.message : String(e);
  }
  const diagnostics: WindowsLauncherDiagnostics = {
    launcher: 'builtin-powershell',
    hostPlatform,
    powershell: caps.powershell,
    ok: false,
    stage: 'probe',
    win32Error: null,
    confinement: null,
    appContainerName: limits?.appContainerName ?? '',
    appContainerSid: null,
    networkBlocked: null,
    cwdGrant: null,
    aclDeny: null,
    aclCleanup: null,
    profileCleanup: null,
    job: {
      killOnJobClose: true,
      activeProcessLimit: limits?.activeProcessLimit ?? 0,
      memoryLimitBytes: limits?.memoryLimitBytes ?? 0,
      cpuRatePercent: limits?.cpuRatePercent ?? null,
    },
    timedOut: false,
    message: null,
  };
  const unavailable = (message: string, stdout = '', stderr = ''): WindowsLauncherResult => ({
    ok: false,
    exitCode: UNAVAILABLE_EXIT,
    reason: 'os-sandbox-unavailable',
    stdout,
    stderr: `${stderr}os-sandbox-unavailable: ${message}; refusing to run on the bare host\n`,
    diagnostics: { ...diagnostics, ok: false, message: diagnostics.message ?? message },
  });

  if (!execFn && hostPlatform !== 'win32') return unavailable(caps.reason ?? `host platform is ${hostPlatform}`);
  if (!caps.available || !caps.powershell) return unavailable(caps.reason ?? 'PowerShell not found');
  if (invalidReason !== null || payload === null) {
    diagnostics.stage = 'payload';
    return unavailable(`invalid launcher options: ${invalidReason}`);
  }

  const timeoutMs = resolveTimeoutMs(opts.timeoutMs);
  diagnostics.stage = 'spawn';
  let res: ExecResult;
  try {
    // PowerShell itself needs only the scrubbed env; the confined child gets exactly `opts.env` via the payload.
    // Spawned from %SystemRoot%\System32 (never the target cwd, which reaches the child only through the payload).
    res = await (execFn ?? defaultWindowsLauncherExec)(caps.powershell, windowsHarnessArgs(), {
      stdin: payload,
      cwd: windowsLauncherSpawnCwd(opts.systemRoot),
      env: { ...(opts.env ?? {}) },
      timeoutMs: timeoutMs + 30_000,
    });
  } catch (e) {
    return unavailable(`launcher spawn failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (res.spawnError !== null) return unavailable(`launcher spawn failed: ${res.spawnError}`, res.stdout, res.stderr);

  const { stderr, diag } = splitHarnessDiagnostics(res.stderr);
  if (diag) {
    Object.assign(diagnostics, diag);
    diagnostics.networkBlocked =
      diag.confinement === 'appcontainer' ? !opts.allowNetwork : diag.confinement === 'restricted-token' ? false : null;
  }
  if (res.timedOut || res.exitCode === null || diagnostics.timedOut) {
    diagnostics.timedOut = true;
    diagnostics.ok = false;
    return { ok: false, exitCode: 124, reason: 'timeout', stdout: res.stdout, stderr, diagnostics };
  }
  if (!diag) {
    diagnostics.stage = 'no-diagnostics';
    return unavailable('the launcher exited without confirming confinement', res.stdout, stderr);
  }
  if (!diag.ok || diagnostics.confinement === null) {
    return unavailable(`confinement failed at stage ${diagnostics.stage}${diagnostics.win32Error !== null ? ` (win32 error ${diagnostics.win32Error})` : ''}`, res.stdout, stderr);
  }
  const warn =
    (diagnostics.aclCleanup === 'failed' ? 'os-sandbox: warning: could not remove the temporary AppContainer ACEs; inspect the cwd and deny paths with icacls\n' : '') +
    (diagnostics.profileCleanup === 'failed' ? `os-sandbox: warning: could not delete the AppContainer profile ${diagnostics.appContainerName}\n` : '');
  return { ok: res.exitCode === 0, exitCode: res.exitCode, reason: res.exitCode === 0 ? null : 'nonzero-exit', stdout: res.stdout, stderr: stderr + warn, diagnostics };
}
