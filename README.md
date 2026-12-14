# pwrshlexec (psremoting) — PsExec-style remote execution over WinRM

PowerShell-only reimplementation of the PsExec workflow for use as a drop-in
inside [BatchPatch](https://www.batchpatch.com) where real PsExec is
policy-blocked. It uses **only** PowerShell Remoting (WinRM) + native Task
Scheduler — **no service is ever installed or created** (not even temporarily).

Ships as:

| File | Purpose |
|---|---|
| `psremoting.ps1` | The tool. Windows PowerShell 5.1 and PowerShell 7 compatible. |
| `psremoting.cmd` | Wrapper so you can type `psremoting ...` / point BatchPatch at a `.cmd`. |
| `README.md` | This file. |

## Quick start

```
psremoting "\\SRV1,SRV2" -u DOMAIN\admin -p 'pass' -s -c -d C:\files\agent.msi /qn
psremoting @hosts.txt -u admin -p pass ipconfig /all
psremoting "\\SRV1" -c -r C:\deploy mytool.exe --install
```

## PsExec flag → WinRM mapping

| PsExec flag | Supported | What psremoting does |
|---|---|---|
| `\\host1,host2` | ✔ | One `New-PSSession` per host, comma-separated. |
| `@hostsfile` | ✔ | One host per line. `#` lines are comments (skipped, counted and echoed under `-v`); blank lines skipped. Every remaining line must be a **valid host token** (a leading `\` is stripped; then letters/digits/`.`/`_`/`-`, at least one letter/digit) — anything else (backslash-only, `//`, a lone `.`, quotes, inner whitespace, `;` lines) is an **actionable refusal with the LINE NUMBER only — never the line content** (a hosts line can be credential-shaped). A file yielding no hosts is refused too. psexec hosts files have NO comment syntax — `#` skipping is our documented extension; `;` is NOT a comment here (it is refused, never silently skipped or connected to). |
| `-u USER` `-p PASS` | ✔ | Builds a `PSCredential` (DOMAIN\user form works; WinRM negotiates NTLM/Kerberos). Password source precedence: **`-pfile` > `$env:PWRSHLEXEC_PASS` > `-p`**. The glued forms `-p=<value>` and `-pVALUE` are also accepted (value masked everywhere), and the credential-shape normalization recognizes the p/pw/pwd/pass/password/passwd stems in every form (glued, `=`, space-separated, slash, multi-dash, tab) — captured values are masked everywhere, and a credential-shaped **slash** token in flag position is refused (never captured as a command). A `-p` value starting with `-` is rejected and **the value is never echoed anywhere** (use `-pfile`/`PWRSHLEXEC_PASS` for such passwords). `-u` with NO password source is an **actionable refusal (rc 2)** — the tool never prompts unless `-prompt` is given (see that row). `-p` puts the password on the command line — prefer `-pfile`/`PWRSHLEXEC_PASS` (see the credential note under Caveats). |
| `-prompt` | + (extra) | **Humans only.** Explicitly permits the interactive `Get-Credential` prompt when `-u` was given without a password source. Without it, `-u` without a password is a loud rc 2 refusal (`no password source for -u; use -pfile / PWRSHLEXEC_PASS / -p or interactive -prompt`) — a headless prompt exits 0 at the prompt (a silent no-op success signal), so `-prompt` additionally requires an interactive console (redirected stdin is refused too). **Never use `-prompt` in BatchPatch jobs** (see BatchPatch setup). |
| `-s` | ✔ | Runs as SYSTEM via **native Task Scheduler**: a one-shot task (`Register-ScheduledTask -User SYSTEM`) wraps the payload in a generated `.bat` that redirects output to a temp file which is tailed back over the session. The task is unregistered in the worker's `finally` (best-effort: a worker wedged past the bounded wait is reaped by the 24h stale sweep on the next run). **No service, ever.** |
| `-i` (bare) | ~ | Treated as a plain non-interactive run. |
| `-i n` | ✖ | Interactive sessions are impossible over WinRM; prints a psexec-shaped error naming this tool. |
| `-d` | ✔ | Don't wait: per-host `Invoke-Command -AsJob`; the remote child (grandchild process / task) outlives the session. |
| `-c` | ✔ | Copies the **following** file argument to the target using `Copy-Item -ToSession` (WinRM transport; no ADMIN$ drive mapping) as `C:\ProgramData\pwrshlexec\pwl-<guid8>-<name>`, runs it from there, deletes the copy afterwards. |
| `-c -r <remotedir>` | ✔ | After `-c`, an `-r` value containing `\` or `:` = remote directory (default `C:\ProgramData\pwrshlexec`, auto-created; a fixed, allowlist-friendly path — deliberately not `%TEMP%`). |
| `-r <servicename>` | **IGNORED** | Accepted silently, never used: **no service is ever created** — this is the core of the PsExec replacement. |
| `-w workdir` | ✔ | Resolves the `-c` source file relative to it, and is passed as remote working directory (`Start-Process -WorkingDirectory` / task action `-WorkingDirectory`). |
| `-h` | **IGNORED** | Accepted (elevated-by-default under admin credentials anyway). |
| `-x` | **IGNORED** | Accepted (no shutdown sequences exist in this tool). |
| `-nobanner` | ✔ | Suppresses the tool banner. |
| `-accepteula` | **IGNORED** | Accepted silently (nothing to accept). |
| `-high` / `-low` / `-priority v` | ~ | Best-effort `Start-Process -PriorityClass` mapping (RealTime/High/AboveNormal/Normal/BelowNormal/Idle). Ignored on the `-s` task path (tasks set priority in XML; not modeled). |
| `-timeout secs` | ✔ | Sets WinRM session `OperationTimeout`/`IdleTimeout` and the remote wait loop + task `ExecutionTimeLimit`. Default 600 s. |
| `-v` | + (extra) | Verbose echo of the mapped actions per host. |
| `-keep` | + (extra) | Keep the `-c` remote copy instead of deleting it. |
| `-ssl` / `-http` | + (extra) | Force transport. Default `auto`: try HTTPS 5986 then fall back to HTTP 5985. **HTTPS validates the server certificate strictly (CA + CN) by default**, and the negotiated transport is printed after connect. |
| `-pfile <path>` | + (extra) | Read the password from a file (raw bytes; a trailing CRLF/LF/CR is ignored). Precedence: `-pfile` > `PWRSHLEXEC_PASS` > `-p`. Keeps the password off the command line. A UNC path is refused **unconditionally — even with `-allowunc`** (credential files are never fetched from a remote share), and a world-writable file (Everyone/Users/AuthUsers holding a write ACE) is refused too. |
| `-insecuressl` | + (extra) | Opt out of TLS CA/CN certificate validation on 5986 (warns loudly). Lab/testing against test certificates only. Since v1.4 the opt-in also carries a dedicated audit record: event 190 + a trace line, once per host, at session-open. |
| `-allowunc` | + (extra) | Permit UNC paths for the `-c` source, `@file`, `-w`, and a UNC `-r` remote dir (with or without `-s`). Without it those are refused (SMB egress / NTLM coercion risk). Paths are slash-normalized before the test, so both `\server\share` and `//server/share` leading forms count as UNC. **Never** applies to `-pfile` (that refusal is unconditional). |
| `-s`+cmd args, bare `cmd args...` | ✔ | Everything after the flags is the command line; first token = program, rest = args. |
| unknown `-flag` | — | **Warning, then skipped** — never a hard fail (BatchPatch compatibility). |

Slash-flag aliases (v1.5): the known flag set also accepts `/flag`
spellings, case-insensitive — `/s` `/c` `/d` `/i` `/u` `/p` `/r` `/w` `/h`
`/x` `/v` `/nobanner` `/accepteula` `/ssl` `/http` `/insecuressl`
`/allowunc` `/pfile` `/keep` `/priority` `/timeout` (`/p` also takes
`=value`), same handling as the dash forms. A `/token` is a flag ONLY when
it exactly matches a known flag name — everything else (`/qn` `/quiet`
`/norestart` `/VERYSILENT` passed to the payload) stays a payload argument.
Flags parse only BEFORE the first command token: after the command starts,
every token — dash or slash — is a payload argument (documented psexec
behavior: `cmd /c "..."` keeps `/c` as a command argument). Since v1.6 a
credential-shaped SLASH token in flag position (a `/token` that normalizes
to a password stem — p/pw/pwd/pass/password/passwd after stripping the
leading `/` run — e.g. `/pVALUE`, `/p=<value>`) is refused rc 2 and is NEVER
captured as a command; exact flag names (`/p`, `/pfile`, `/priority`, …)
are unaffected.

## Output format

```
pwrshlexec v1.7 (WinRM) — replaces PsExec usage for BatchPatch
Connecting to SRV1...
\\SRV1: connected via WinRM over HTTPS (5986)
<raw remote stdout/stderr, streamed live>
agent.exe exited on SRV1 with error code 0.
Process exited on SRV1 with exit code 0.
```

Per host, BOTH completion lines are emitted (they are result lines, not
banners — `-nobanner` keeps both):

- `agent.exe exited on SRV1 with error code 0.` — the documented psexec
  completion shape `"<command> exited on <host> with error code <n>."`
  (command = exe basename only, sanitized; printed for every completion
  including exit 0), so BatchPatch-style parsers keyed on psexec
  transcripts match.
- `Process exited on SRV1 with exit code 0.` — our existing human line.

Tool-level failures print `pwrshlexec exited with error <N>: <msg>`
naming this tool. Honesty note: no fetched psexec source contains an
"exited with error N" line — the documented psexec completion shape is
`"<command> exited [on <host>] with error code <n>."` (now emitted above on
success); our error line is this tool's own shape, not a psexec mirror.
Script exit code = first non-zero remote exit code; 53 = host/session failure.

The connect line names the transport actually used. On the HTTP fallback it reads
`\\SRV1: connected via WinRM over HTTP (5985) - traffic not encrypted`, because
**5985 gives NTLM integrity/authentication but NO confidentiality** — only 5986
(HTTPS, strict certificate validation) encrypts the session.

## Windows Event Log (v1.2)

The tool writes its own audit trail to a **custom Windows event log channel**:

- **Log (channel) name:** `pwrshlexec`
- **Source:** `pwrshlexec`
- **Where:** on the machine running psremoting (the patch server), never on
  the targets. Targets only ever see the standard WinRM/Task Scheduler
  telemetry described in the "Honesty" section.

**One-time admin note:** creating a custom event log requires elevation. The
**first run as admin creates the channel + source automatically** (lazy init on
the first event write). If event logging is unavailable (no elevation yet, or a
platform without the API), the tool prints ONE warning and continues — it
**never fails a patch job** because logging is unavailable. Provider metadata
(LogRetention etc.) is left at system defaults; this tool never limits,
retunes, or clears the log.

Manual creation (equivalent of what the first elevated run does), 2 lines:

```powershell
New-EventLog -LogName pwrshlexec -Source 'pwrshlexec'
Get-EventLog -LogName pwrshlexec -Newest 5    # verify the channel is readable
```

### Event ID table

All entries are sanitized before writing, in a fixed order: **(1)** credential-ish
`key=value` / `key:value` forms are regex-masked — the ENTIRE remainder of the
line after the separator becomes `***`, key name and separator preserved (keys:
pass(word\|wd), passwd, pw, pwd, pass, secret, token, bearer, apikey,
api_key/api-key, key, credential(s), authorization, proxy-authorization —
case-insensitive, `=` or `:` separator; multi-word value tails and
`Bearer`/`Basic` credential tokens can no longer leak past the first token);
**(2)** the actual credential values (`-p` / `-p=*** / `-pfile` / `PWRSHLEXEC_PASS`)
are replaced with `***` wherever they appear; **(3)** CR/LF are replaced
with the visible escapes `\r` `\n` so every entry is a single line; **(4)**
messages are truncated at 4000 chars (`PwlScrub`). The secret itself is
never logged — event 160 records the credential SOURCE only.

| ID | Level | Event | Fields |
|---|---|---|---|
| 100 | Information | launch | tool version, calling identity (`UserName@UserDomainName`), machine, sanitized flag list, host count |
| 101 | Information | connect | host, negotiated transport (`HTTPS5986` / `HTTP5985`) |
| 102 | Warning | host-fail | host, sanitized error line |
| 110 | Information | copy | host, local path -> remote path, bytes, SHA256 of payload |
| 120 | Information | task-reg | host, task name, `SYSTEM=yes/no` (`no` = no task, direct `Start-Process`) |
| 121 | Information | task-remove | host, task name, cleanup reason (`-d` detach defers removal to the worker's `finally`) |
| 130 | Information | run | host, target exe, sanitized arg string, priority, workdir |
| 140 | Information | exit | host, exit code, duration (sec) |
| 150 | Information | sweep | host, stale tasks/files removed count |
| 155 | Information | acl | dir path, action (`created-hardened` / `exists-ok` / `refused-loose` / `icacls-failed` / `check-failed`), detail. The existing-dir check is a trusted-SID **allowlist**: any Allow write ACE outside {SYSTEM, Administrators} is `refused-loose`. |
| 160 | Information | config | debug-trace state, credential source used (`-p` \| `-pfile` \| `PWRSHLEXEC_PASS` \| `prompt` \| `none` — never the secret); a second 160 line is emitted whenever debug trace is enabled at startup — together with the `Debug trace: <path>` stdout line, which prints unconditionally (not suppressed by `-nobanner`) |
| 190 | Warning | warning | generic tool-branded warning; since v1.4 also the dedicated `-insecuressl` audit record: `cert validation disabled by -insecuressl for <host>`, fired exactly once per host at session-open when the flag is in effect |
| 199 | Error | error | generic tool-branded error (fatal refusals: UNC egress, bad `-p`, missing `-pfile`, control character in an argument, credential-shaped slash token, `-u` without a password source, `@file` hygiene) |

## Debug file trace (v1.2 — registry-gated, SAME single script)

Owner decision (2026-12-12): there is **one** script — no `psremoting-debug.*`
variant exists. The debug file trace is gated by the registry and off by
default:

- Gate: `HKLM:\SOFTWARE\pwrshlexec` value `Debug` (REG_DWORD) `1` enables; if the
  HKLM key is missing, `HKCU:\SOFTWARE\pwrshlexec` value `Debug` is consulted.
  Any error, missing value, or non-Windows platform => **disabled, silent,
  zero overhead**. An explicit HKLM `Debug` value — including `0`, a
  deliberate admin control — is final: the harness-only `PWRSHLEXEC_DEBUG_TEST=1`
  test hook can only enable tracing where NO explicit HKLM `Debug` value
  exists; it can never override an admin's `Debug=0`.
- Log dir: `HKLM:\SOFTWARE\pwrshlexec` value `LogPath` (REG_SZ), else the default
  `%ProgramData%\pwrshlexec\Logs`. File: `pwl-YYYYMMDD.log` (UTC date); the dir is
  created if missing and **locked at creation** with the same ACL recipe as
  the remote drop dir (`icacls /inheritance:r /grant
  *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F` — SYSTEM + Administrators
  only). If creation/hardening fails (the classic case: a non-admin writer
  against a pre-hardened default dir), the tool falls back to
  `%LOCALAPPDATA%\pwrshlexec\Logs` with the same treatment and NOTES the fallback
  in the notice line. Lines: `UTC ISO8601 | PID | TID | LEVEL | area | message`
  with the message passed through `PwlScrub` (same masking as the event log).
- When a trace file is being written, the tool prints its path once —
  **unconditionally**: the notice fires at the gate decision, so it prints
  even with `-nobanner` and even if a later trace write fails (event 160
  fires at the same point).
- When enabled, traced: argv (scrubbed), every flag decision, transport
  attempt order + result per host, session option values, copy ops + SHA256,
  the task action/argument (scrubbed), worker dispatch/completion (the tail
  loop itself runs remotely and is traced from the orchestrator side), exit
  code capture, cleanup steps, and errors with stack info. Since v1.4, with
  `-insecuressl` each host also traces
  `host=<host> cert-validation=DISABLED-by-insecuressl (HTTPS SkipCACheck/SkipCNCheck)`
  at session-open (alongside event 190).
- **Size cap + rotation:** before each append, if the file exceeds the cap
  (`HKLM:\SOFTWARE\pwrshlexec` value `LogMaxBytes`, REG_DWORD bytes; default
  5242880 = 5 MiB) it is renamed to `pwl-YYYYMMDD.log.old-YYYYMMDDHHMM`
  (overwriting any previous `.old` from the same minute) and a fresh file
  is started. `.old` files are NEVER auto-deleted — **manual cleanup**:
  delete or archive old `pwl-*.log` / `*.old-*` files as your disk policy
  requires.
- Troubleshooting must never break production: every trace write failure is
  swallowed.

Enable / disable / set the log path (run from an elevated prompt):

```bat
reg add HKLM\SOFTWARE\pwrshlexec /v Debug   /t REG_DWORD /d 1 /f
reg add HKLM\SOFTWARE\pwrshlexec /v LogPath /t REG_SZ    /d "D:\pwrshlexecLogs" /f
reg delete HKLM\SOFTWARE\pwrshlexec /v Debug /f
```

Per-user testing without touching HKLM (user-scope gate):

```bat
reg add HKCU\SOFTWARE\pwrshlexec /v Debug /t REG_DWORD /d 1 /f
```

## BatchPatch setup

1. Copy `psremoting.ps1` + `psremoting.cmd` to a folder, e.g.
   `C:\Program Files\pwrshlexec\` (alongside where you had `psexec.exe`).
2. In BatchPatch → the application/deployment's *Run Program* (or "Program
   to run"), replace the psexec.exe path with:
   `C:\Program Files\pwrshlexec\psremoting.exe` (see exe note below) **or**
   `C:\Program Files\pwrshlexec\psremoting.cmd`
   and keep **the exact same argument string** you used for psexec, e.g.
   `"\\HOST1,HOST2" -u DOMAIN\admin -p pass -s -c -d C:\files\agent.msi /qn`.
3. Test once from an admin PowerShell on the patch server:
   `.\psremoting.cmd "\\TARGET" -u DOMAIN\admin -p pass -v ipconfig /all`.
4. Requirements: WinRM reachable from the patch server to targets
   (`winrm quickconfig` / GPO on targets; firewall 5985 or 5986), and the
   `-u` account must be a local admin on targets (that's what gives write
   access to `C$\Windows\Temp` for `-c` and rights to `Register-ScheduledTask`).
   Task Scheduler cmdlets need Windows 8 / Server 2012+ targets.
5. **Never use `-prompt` in jobs.** `-prompt` exists for humans at an
   interactive console only: BatchPatch runs headless, and a headless
   credential prompt is exactly the silent-no-op trap this tool refuses.
   Jobs must supply a password source: `-pfile` (preferred), `PWRSHLEXEC_PASS`,
   or `-p`. Without one, `-u` fails loudly (rc 2) instead of hanging or
   faking success.

### Making an `.exe` (optional)

`psremoting.cmd` works directly. If BatchPatch or a GPO insists on `.exe`,
pack the wrapper with any cmd-to-exe tool (e.g. `cmd2exe`, IExpress, or
Bat To Exe Converter) using this command line inside the stub:
`cmd.exe /c ""%~dp0psremoting.cmd" %*"`. Keep `psremoting.ps1` next to the
stub. Alternatively install an alias on the patch server:
`Set-Alias psremoting C:\Program Files\pwrshlexec\psremoting.cmd` (put it in your
`$PROFILE`); note aliases don't apply to BatchPatch's `CreateProcess` path —
use the `.cmd`/`.exe` there.

## Honesty: what target hosts will see

This section exists so nobody is surprised by their SIEM. This tool does not
hide; it changes *which* native Windows telemetry is produced.

**No longer produced (vs. real PsExec):**
- No `PSEXESVC` service is ever created, started, or deleted → no
  Service Control Manager 7045 "service installed" events.
- No `PSEXESVC.exe` binary dropped into `C:\Windows`.
- No `\\HOST\ADMIN$` `svcctl` service-creation over SMB named pipes; no
  `pipe\PSEXESVC*` pipe activity (the copy rides WinRM on 5986/5985 instead,
  or your `-r` dir). **5985 (HTTP) does NOT encrypt** — it provides NTLM
  integrity/authentication only, no confidentiality; only 5986 (HTTPS, strict
  certificate validation) encrypts the session.

**Natively produced anyway (standard Windows admin telemetry — expected from
any patch tool, and indistinguishable from a sysadmin doing this by hand):**
- WinRM: connections are logged on targets in the Microsoft-Windows-WinRM
  operational channel (listener logon/session events) whenever anything uses
  PowerShell Remoting, `Enter-PSSession`, or remote WMI-compatible stacks.
- PowerShell engine/operational logs; **ScriptBlock logging ETW channels
  (events 4103/4104) if enabled by policy** will record the command lines
  this tool invokes remotely (they are plain `Start-Process` /
  `Register-ScheduledTask` calls).
- Security **4688** process-creation events (if command-line auditing is on)
  for `cmd.exe`, your payload, `schtasks`-free — the task is registered via
  PowerShell cmdlets, not schtasks.exe.
- Task Scheduler operational channel: **106** (task registered), **200/201**
  (action started/completed), **140/141** (created/deleted) for each one-shot
  `pwl-<guid>` task, plus 4672/4673-adjacent privilege events for the
  registering admin. Tasks are unregistered in the worker's `finally`
  (best-effort: a worker wedged past the bounded wait is reaped by the 24h
  stale sweep on the next run).
- Normal logon events (4624 type 3/9 as applicable) for the WinRM connection
  under the `-u` account.

**Recommendation:** register the tool path (`C:\Program Files\pwrshlexec\*`), the
fixed remote work dir (`C:\ProgramData\pwrshlexec\*` on targets) and the task-name
prefix (`pwl-*`) in your EDR/SIEM allowlist — and, better, a code-signing
certificate you control — the same way you'd allowlist your other deployment
tooling. Do not try to
suppress, tamper with, or clear any of the above; nothing in this tool does,
and trying would take you outside legitimate patch management.

## Caveats / known deviations

- Orphaned children (rare, bounded): if the patch-server process is killed
  hard mid-run, or a remote worker stays wedged past the bounded wait, an
  orphaned remote child / one-shot task can briefly outlive its session —
  the self-healing sweep on the next run to that target (stale `pwl-*`
  tasks + files older than 24 h) reaps it.
- This tool was authored and verified offline (Linux, real PowerShell 7.4 AST
  parser, and internal test harnesses that are NOT part of this repository).
  Before fleet rollout, run one smoke test on a real Windows host pair: a
  WinRM session, the `-s` SYSTEM path, live `icacls`/`Get-Acl` behavior, and
  real event-channel creation (first elevated run creates the `pwrshlexec`
  channel). The interactive `-prompt` path can only be exercised at a real
  console.
- v1.7 rebrand (no behavior change): the tool is **pwrshlexec** at every
  anchor — event channel `pwrshlexec`, registry gate `HKLM:\SOFTWARE\pwrshlexec`
  (values Debug/LogPath/LogMaxBytes), drop dir `C:\ProgramData\pwrshlexec`,
  task/temp/trace prefixes `pwl-*`. Environment variables use the
  `PWRSHLEXEC_*` family: `PWRSHLEXEC_PASS` (password source), and
  `PWRSHLEXEC_DEBUG_TEST` / `PWRSHLEXEC_MOCK_EVENTS` / `PWRSHLEXEC_PWSH`
  (test-only hooks). No aliases are kept.
- v1.7.1 (no behavior change): regex-free string ops — every pattern
  site in the shipped script is now plain string operations (StartsWith /
  IndexOf / Substring / .Replace / char loops); behavior identical, all
  harnesses re-green.
- The shipped script intentionally avoids regex entirely (owner directive,
  v1.7.1): predictable, linear-time string scanning for the next maintainer.
  The dev/ harnesses may use regex internally — the no-regex rule applies
  to psremoting.ps1 only.
- `-c` with `-s` writes the copy under the (local-to-target) remote dir path
  like `C:\Windows\Temp` — fine for absolute drive paths, not for UNC
  remotedirs (SYSTEM tasks + UNC + no network creds = known Windows pain).
- `%` characters in command args are expanded by cmd.exe on the `-s` path
  (batch semantics — same limitation real psexec batches have).
- Interactive stdin (`-i n`) is architecturally impossible over WinRM; use
  `-s` or a `/IT` task if you truly need user-session execution.
- The `.cmd` wrapper launches `powershell.exe -File` (NOT `-Command`), so `%*`
  reaches the script as raw argv with the cmd-level quoting layer intact: a
  quoted argument survives as ONE token even when it contains spaces, `;` or
  `&`, and nothing in `%*` is ever re-parsed as PowerShell. (The old
  `-Command "& '<script>' %*"` form re-parsed `%*` as source — statement
  injection on the patch server plus quoted-arg corruption.) The exact original
  quoting still can't be fully recovered after the native parse; args whose
  *own* text contains spaces must arrive as single tokens.
- `-priority` is best-effort and skipped on the `-s` task path.

## Security behavior (v1.1)

- **UNC egress controls:** a UNC `-c` source, `@file` host list, `-w` work
  dir, or `-r` remote dir (with or without `-s`) are refused unless
  `-allowunc` is given. These would make the patch server (or, for `-r`, the
  target's session account — the SYSTEM machine account under `-s`, the `-u`
  account otherwise) authenticate *out* to an attacker-named SMB share (NTLM
  coercion / hash capture). Paths are slash-normalized before the test, so
  both `\server\share` and `//server/share` leading forms count as UNC.
  `-pfile` is stricter still: a UNC `-pfile` is refused **unconditionally**
  (even with `-allowunc`) — a credential file is never fetched from a remote
  share, and the file's contents would otherwise become the password
  presented to every target. Positional resolution (v1.5, matches the
  documented psexec grammar — computer spec FIRST, command LAST): a leading
  `\host` / `@file` token is a host list; a UNC-looking token AFTER `-c` is
  the `-c` SOURCE and reaches this gate in BOTH `\server\share` and
  `//server/share` forms (before v1.5 a backslash-UNC `-c` source was
  misread as a host, which made the gate unreachable for that form).
  `-allowunc` lifts the `-c`/`-w`/`@file`/`-r` gates (never `-pfile`).
- **Credentials:** password precedence is `-pfile` > `$env:PWRSHLEXEC_PASS` > `-p`
  (`-p=<value>` and `-pVALUE` glued forms accepted, value masked everywhere);
  a `-p` value starting with `-` is
  rejected and **never echoed** (the error names the token only), so a
  rejected value cannot persist in job output; every plaintext copy is
  zeroed once the `PSCredential` is built. A `-pfile` that is
  world-writable (Everyone/Users/AuthUsers write ACE) is refused before it
  is read. **Operational note:** on a host with 4688 command-line auditing
  or Sysmon EID 1, treat any password ever passed via `-p` as exposed (it
  also persists in the BatchPatch job store) — rotate it and move jobs to
  `-pfile`/`PWRSHLEXEC_PASS`.
- **v1.6 echo-class controls:**
  * **Control characters:** any argument containing a raw CR/LF (or
    U+2028/U+2029) is refused rc 2 `control character in argument` BEFORE
    any parse/trace/echo runs — the refusal carries the argument POSITION
    only, never the token (such tokens defeat newline-blind credential
    regexes and would land raw in warning/trace paths).
  * **Credential-shape normalization:** every argument is normalized
    (strip the leading `-`/`/` run, case-fold, split the stem at the first
    TAB/space/`=`, or match the glued stem prefix) BEFORE classification
    and masking; anything that normalizes to a credential stem
    (p/pw/pwd/pass/password/passwd) has its remainder captured into the
    mask list pre-trace — in EVERY form: glued, `=`, space-separated,
    slash, multi-dash, tab. Exclusions are exact flag NAMES only
    (`-pfile`, `-priority`, `-prompt`), so near-miss glue like
    `-pRiorityx` still captures. The warning guard
    (Scrub-PwlPassTokens) covers the same shapes (`[-/]{1,}` prefixes,
    TAB/`=` glue) for any string that echoes a token.
  * **Credential-shaped slash tokens are never command-captured:** a
    `/token` in flag position that normalizes to a password stem is an
    actionable rc 2 refusal (the family-S rule), closing the
    command-capture trace-echo route at the source.
  * **Headless credential policy:** `-u` without a password source never
    prompts — actionable rc 2 refusal unless the explicit `-prompt` flag
    is given, and `-prompt` itself only prompts at an interactive console
    (redirected stdin is refused). The headless rc-0 exit-at-the-prompt
    silent no-op is eliminated on both paths.
  * **`@file` strictness:** see the `@hostsfile` mapping row — strict
    host-token validation, line-number-only refusals, loud
    contains-no-hosts refusal, zero connects to garbage/empty hosts.
- **Transport:** HTTPS (5986) validates the server certificate strictly (CA +
  CN) by default; `-insecuressl` is an explicit, loudly-warned opt-out. The
  negotiated transport is printed after connect; HTTP 5985 does NOT encrypt.
- **Drop-dir ACL:** the remote work dir is created with inheritance stripped
  and granted ONLY to SYSTEM + Administrators (`icacls /inheritance:r /grant
  *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F`), and the create call is
  terminating (`-ErrorAction Stop`) so a lost race cannot fall through into
  the harden step on someone else's dir. The existing-dir check (default or
  `-r`) is a **trusted-SID allowlist**, not a blocklist: ANY Allow write ACE
  whose SID is not {SYSTEM, Administrators} — Domain Users, INTERACTIVE,
  Power Users, CREATOR OWNER, your own user SID, any custom group — makes
  the tool FAIL CLOSED and abort that host (event 155) rather than run tasks
  out of it. Inherited read-only grants (stock `Users:RX`) are not flagged.
- **Debug-trace hygiene:** the trace dir is locked at creation (same ACL
  recipe), falls back to `%LOCALAPPDATA%\pwrshlexec\Logs` when the default dir is
  not writable (noted in the notice line), is size-capped with `.old`
  rotation, and the `Debug trace: <path>` notice prints unconditionally
  (see the Debug file trace section).
- **Cleanup hygiene:** each host run starts by sweeping stale `pwl-*`
  scheduled tasks and `pwl-*` files (>24 h old) from the work dir (logged to
  stderr, skips Running tasks / recent files). `-d` detach jobs are now waited
  on so the remote worker's cleanup `finally` runs before the job object is
  removed, and `-d` sessions get a generous 6-hour idle timeout.
- **`.bat` generation:** args are quoted for cmd.exe (whitespace — space or
  tab — groups; `& | < > ^ ( )` inert) and args containing a newline/CR are
  rejected; the `.bat` is written `-Encoding OEM` (the code page cmd.exe
  reads), so args are encoded in that code page — characters outside it
  still convert.
