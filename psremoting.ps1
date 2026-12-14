#Requires -Version 5.1
<#
================================================================================
 psremoting.ps1 - pwrshlexec v1.7.1
 PsExec-style remote execution over Windows PowerShell Remoting (WinRM): a
 drop-in replacement for the PsExec command lines used by patch-management
 tools such as BatchPatch, for environments where installing the real PsExec
 service is policy-blocked. This tool NEVER creates a Windows service - -s
 runs the payload as SYSTEM through the native Task Scheduler instead.

 WHAT IT DOES
 Given a host list (\\host1,host2 or @hostsfile), a credential and a command,
 it opens a WinRM session per host, runs the command (as the credentialed
 user, or as SYSTEM via a one-shot scheduled task under -s), streams the
 remote stdout/stderr back live, and reports the child's exit code. With -c
 it first copies a local file to the target over the same session
 (Copy-Item -ToSession). Exit codes: 2 = usage/refusal before any host work,
 53 = host/session-level failure, 1 = per-host unsupported request (e.g. -i n),
 otherwise the first non-zero remote exit code.

 HOW TO RUN
   powershell -ExecutionPolicy Bypass -File psremoting.ps1 \\SRV1 -u DOMAIN\user -p pass ipconfig /all
 The psremoting.cmd wrapper beside this script forwards a raw command line
 unchanged. README.md documents the full flag mapping, the event-log and
 debug-trace setup, and the "Honesty" section (what target hosts log).
 Change history and security-review history live in docs/ (docs/audit/),
 not in this file.

 EDITING RULES (constraints a fixer must not break)
 - Targets Windows PowerShell 5.1 AND PowerShell 7. Therefore:
     * NO New-PSDrive -Persist          (6.0+ only)
     * NO ternary ( ? : ) or null-coalescing ( ?? ) operators  (7.0+ only)
     * NO ConvertFrom-Json -AsHashtable (6.0+ only)
     * ONLY cmdlets present in 5.1 (ScheduledTasks module needs Win8/2012+).
 - Keep the UTF-8 BOM: Windows PowerShell 5.1 misreads the non-ASCII banner
   character without it.
 - The -c copy uses Copy-Item -ToSession, which rides the existing WinRM
   session. Do NOT switch to the "New-PSDrive scoped to the session mapping
   ADMIN$" trick: it needs per-host drive letters, only works with explicit
   credentials, and leaks a mapped drive on failure paths.
 - ErrorAction policy: session-open attempts use -ErrorAction Stop inside
   try/catch so the HTTPS -> HTTP fallback is deterministic. Per-host
   failures NEVER stop the script: each host is isolated in its own try/catch,
   the error is written to stderr, and we continue with the next host.
 - Logging must never fail a job: the event-log channel ("pwrshlexec",
   lazy-init, needs elevation once to create it) and the registry-gated
   debug file trace both degrade silently on platforms without the API or
   without elevation.
 - Every string written to the event log or the debug trace passes through
   PwlScrub first (masks credential values and credential-shaped key/value
   patterns). Never scrub remote payload output - it must pass through
   verbatim.
 - This tool never creates a Windows service, never clears or retunes any
   log, and contains no obfuscation and no AMSI/ETW tampering. Keep it that
   way.
================================================================================
#>
# NOTE: deliberately NO param() block and NO [CmdletBinding()]. An advanced
# script (even just [Parameter(ValueFromRemainingArguments)] alone promotes
# it) binds psexec-style flags against common-parameter abbreviations and
# dies: '-p' -> -ProgressAction/-PipelineVariable "ambiguous", '-v' ->
# -Verbose, '-c' -> -Confirm, etc. The automatic $args array receives EVERY
# raw token untouched, and this script pre-tokenizes the command line itself
# (Get-ScriptArgv below). Do not add param()/CmdletBinding() without
# re-testing the full flag surface: advanced binding eats -p/-v/-c as
# common-parameter abbreviations. PS 5.1 behaves identically for unbound
# args in a script.

$script:Version    = '1.7.1'
$script:OrigArgv   = @($args)   # capture script-level automatic $args NOW:
                                # inside functions $args rebinds to the
                                # function's own arguments.
$script:ToolName   = 'pwrshlexec'
$script:BannerText = 'pwrshlexec v1.7.1 (WinRM) — replaces PsExec usage for BatchPatch'
$script:Banner     = $true
$script:Verbose2   = $false   # -v mapped-action echo
$script:OverallExit = 0

# ---------------------------------------------------------------------------
# Command-line tokenization
# ---------------------------------------------------------------------------
function Split-WindowsCommandLine {
    # Minimal Win32-style splitter: splits on whitespace outside double
    # quotes; double quotes are consumed as grouping. Backslash-escaped
    # quotes (\") are NOT re-processed because powershell.exe -File / -Command
    # have already consumed the native quoting layer once. Caveat documented
    # in README: args containing literal spaces need to arrive as one token.
    param([string]$Line)
    $tokens = New-Object System.Collections.Generic.List[string]
    $sb = New-Object System.Text.StringBuilder
    $inQ = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $c = $Line[$i]
        if ($c -eq '"') { $inQ = -not $inQ; continue }
        if (-not $inQ -and ($c -eq ' ' -or $c -eq "`t")) {
            if ($sb.Length -gt 0) { [void]$tokens.Add($sb.ToString()); [void]$sb.Clear() }
            continue
        }
        [void]$sb.Append($c)
    }
    if ($sb.Length -gt 0) { [void]$tokens.Add($sb.ToString()) }
    , $tokens.ToArray()
}

function Get-ScriptArgv {
    # Rebuild the psexec-style token list the user actually typed.
    $toks = $null
    try {
        # .NET Core / PowerShell 7 only; throws PropertyNotFound on 5.1.
        $raw = [Environment]::CommandLine
        if ($raw) {
            # Only trust the raw line if it actually contains OUR script path
            # (powershell.exe -File psremoting.ps1 ...). Cutting at an
            # arbitrary .ps1 token would misfire when another script invokes
            # us via & 'other.ps1'-style calls (raw line names the OUTER ps1).
            $leaf = ''
            try { if ($PSCommandPath) { $leaf = [System.IO.Path]::GetFileName($PSCommandPath) } } catch { }
            if (-not $leaf) { $leaf = 'psremoting.ps1' }
            $all = Split-WindowsCommandLine $raw
            $idx = -1
            for ($j = 0; $j -lt $all.Count; $j++) {
                if ($all[$j] -like ('*' + $leaf)) { $idx = $j; break }
            }
            if ($idx -ge 0 -and $idx -lt ($all.Count - 1)) {
                $toks = @($all[($idx + 1)..($all.Count - 1)])
            }
        }
    } catch { $toks = $null }
    if (-not $toks) {
        # Fallback: the automatic $args array (engine-parsed tokens as the
        # launcher delivered them). Drop any leading launcher tokens up to
        # and including our script path, if present.
        $toks = @()
        $seen = $false
        # Strip the leading launcher token ONLY when it is actually our script (an
        # exact case-insensitive filename match), not anything ending in .ps1 - a
        # loose suffix match once ate a "-w C:\x\run.ps1" value and shifted every
        # later argument.
        $scriptLeaf = 'psremoting.ps1'
        try { if ($PSCommandPath) { $scriptLeaf = [System.IO.Path]::GetFileName($PSCommandPath) } } catch { }
        foreach ($a in $script:OrigArgv) {
            if (-not $seen) {
                if ($null -ne $a) {
                    $aT = ([string]$a).Trim('"')
                    $aLeaf = $aT
                    try { $aLeaf = [System.IO.Path]::GetFileName($aT) } catch { }
                    if ($aT -ieq $scriptLeaf -or $aLeaf -ieq $scriptLeaf) { $seen = $true; continue }
                }
            }
            if ($null -eq $a) { continue }
            $toks += $a
        }
        if (-not $seen) { $toks = @($script:OrigArgv | Where-Object { $null -ne $_ }) }
    }
    , $toks
}

# ---------------------------------------------------------------------------
# Logging infrastructure: credential sanitizer (PwlScrub), Windows Event Log
# (channel "pwrshlexec", lazy-init, NEVER fatal), and the registry-gated
# debug file trace. All three degrade silently on platforms without the API
# (e.g. the Linux pwsh used by the dev/ harnesses) or without elevation.
# None of them may ever fail a patch job.
# ---------------------------------------------------------------------------
$script:PwlSecrets    = @()    # actual credential values (-p/-pfile/password env var); masked in every event/trace string
$script:CredSource     = 'none' # source tiers: -p | -pfile | password env var | prompt | none (event 160 field; NEVER the secret)
$script:EventLogTried  = $false
$script:EventLogOk     = $false
$script:EventLogWarned = $false
$script:DebugTraceOn   = $false
$script:DebugTraceFile = $null
$script:DebugTraceMaxBytes = 0   # size cap from HKLM LogMaxBytes (default 5 MiB)

function PwlScrub {
    # Shared sanitizer. Applied to EVERY event string, every trace line, and
    # stdout-safe tool-composed strings (never to remote payload output, which
    # must pass through verbatim). FIXED pipeline order:
    #  1. KEY MASK: a deterministic scanner masks credential-ish key=value /
    #     key:value forms - keys: pass(word|wd), passwd, pw, pwd, pass,
    #     secret, token, bearer, apikey, api_key/api-key, key, credential(s),
    #     authorization, proxy-authorization - case-insensitive, '=' or ':'
    #     separator with optional surrounding whitespace. The ENTIRE remainder
    #     of the line after the
    #     separator becomes *** (key name + original separator preserved):
    #     multi-word value tails ('password: foo bar baz') and scheme +
    #     credential header forms ('authorization: Bearer <jwt>',
    #     'Authorization: Basic <b64>') can no longer leak past the first
    #     token. The value tail is masked to END-OF-LINE - deliberately NOT
    #     stopped at ; & ) delimiters: a delimiter-limited mask would still
    #     leak multi-word secrets, end-of-line is the simplest and safest
    #     rule for log strings. The word boundary is checked via the neighbor
    #     character (not a pattern), which keeps longer words like 'monkey='
    #     from matching the 'key' alternative.
    #  2. LITERAL VALUE MASK: any occurrence of an ACTUAL credential value
    #     held in script state (from -p / -p=<value> / -pfile / the password
    #     env var) becomes ***. Runs AFTER the key mask; it still catches
    #     values that appear outside any key=value form (e.g. 'auth for
    #     <secret> done').
    #  3. SINGLE-LINE guarantee: CR/LF become the VISIBLE escapes \r \n AFTER
    #     masking, so every event/trace string stays ONE physical line - no
    #     forged trace lines.
    #  4. TRUNCATION at 4000 chars.
    # The key mask is a single forward string scan - no patterns, no
    # backtracking possible by construction (4000-char adversarial lines
    # verified fast in dev/parse.ps1 case (k)). Never throws.
    param([string]$s)
    if ($null -eq $s) { return '' }
    try {
        # KEY MASK - deterministic scanner (string ops only). One forward
        # pass: at each ASCII-letter position with a clean word boundary in
        # front, try the fixed key list (case-insensitive). A hit needs the
        # separator structure (optional whitespace, ':' or '=', optional
        # whitespace, at least one non-space char); on a hit the key and the
        # separator are preserved verbatim and everything from the first
        # non-space char to end-of-line becomes ***.
        $keys = @('password','passwd','pwd','pass','pw','secret','token','bearer',
                  'apikey','api_key','api-key','key','credential','credentials',
                  'authorization','proxy-authorization')
        $asciiLetters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
        $len = $s.Length
        $sb = New-Object System.Text.StringBuilder
        $i = 0
        while ($i -lt $len) {
            $c = $s[$i]
            $masked = $false
            # Keys all start with an ASCII letter, so only letter positions
            # can begin a match (ordinal IndexOf - no culture folding).
            if ($asciiLetters.IndexOf($c) -ge 0) {
                # Word-boundary check via the neighbor char: the character
                # before the key must NOT be a word character (letters/digits/
                # '_' plus the Unicode mark/connector classes that count as
                # word characters). This is what keeps 'monkey=' from matching
                # the 'key' alternative.
                $boundary = ($i -eq 0)
                if (-not $boundary) {
                    $p = $s[$i - 1]
                    $boundary = -not (($p -eq '_') -or [char]::IsLetterOrDigit($p) -or
                        ([char]::GetUnicodeCategory($p) -eq [System.Globalization.UnicodeCategory]::NonSpacingMark) -or
                        ([char]::GetUnicodeCategory($p) -eq [System.Globalization.UnicodeCategory]::ConnectorPunctuation))
                }
                if ($boundary) {
                    foreach ($key in $keys) {
                        if (($i + $key.Length) -gt $len) { continue }
                        $seg = $s.Substring($i, $key.Length)
                        # Case-insensitive matching folds exactly two non-ASCII
                        # chars onto letters (verified over the whole BMP):
                        # U+0130 (dotted capital I) -> 'i' and U+212A (Kelvin
                        # sign) -> 'k'. Mirror that fold so the key match stays
                        # exact with plain string ops.
                        if ($seg.IndexOf([char]0x0130) -ge 0) { $seg = $seg.Replace([char]0x0130, 'i') }
                        if ($seg.IndexOf([char]0x212A) -ge 0) { $seg = $seg.Replace([char]0x212A, 'k') }
                        if (-not [string]::Equals($seg, $key, [StringComparison]::OrdinalIgnoreCase)) { continue }
                        # Separator: optional whitespace, then ':' or '=', then
                        # optional whitespace.
                        $j = $i + $key.Length
                        $k = $j
                        while (($k -lt $len) -and [char]::IsWhiteSpace($s[$k])) { $k++ }
                        if (($k -ge $len) -or (($s[$k] -ne ':') -and ($s[$k] -ne '='))) { continue }
                        $k++
                        $q = $k
                        while (($q -lt $len) -and [char]::IsWhiteSpace($s[$q])) { $q++ }
                        if ($q -ge $len) { continue }   # no value char after the separator
                        # Mask from the first non-space char ($q) to END OF
                        # LINE - just before the next LF (a CR inside the tail
                        # is part of the masked span, matching the old
                        # end-of-line rule). Key + separator preserved verbatim.
                        $mEnd = $s.IndexOf("`n", $q)
                        if ($mEnd -lt 0) { $mEnd = $len }
                        [void]$sb.Append($s.Substring($i, $j - $i))
                        [void]$sb.Append($s.Substring($j, $q - $j))
                        [void]$sb.Append('***')
                        $i = $mEnd
                        $masked = $true
                        break
                    }
                }
            }
            if ($masked) { continue }
            [void]$sb.Append($c)
            $i++
        }
        $s = $sb.ToString()
    } catch { }
    foreach ($sec in $script:PwlSecrets) {
        if ($sec) { $s = $s.Replace($sec, '***') }
    }
    # Single-line guarantee: CR/LF become literal \r \n escapes here - AFTER
    # masking, so an escaped secret cannot reappear.
    $s = $s.Replace("`r", '\r').Replace("`n", '\n')
    if ($s.Length -gt 4000) { $s = $s.Substring(0, 4000) }
    return $s
}

function Scrub-PwlPassTokens {
    # GENERAL guard for warning / error strings that echo user tokens. Any
    # token starting with a password-flag prefix gets its glued VALUE
    # replaced by *** - the flag NAME is preserved, the value tail never
    # reaches job output or logs. Covers multi-dash and SLASH prefixes (a
    # leading run of one or more '-'/'/' characters, so '--p<value>' and
    # '/p<value>' shapes are included), TAB and '=' glue separators (a TAB
    # between the stem and the value is glue INSIDE one token, not a word
    # break; a SPACE still ends the match so bare '-p' and '-p <word>' prose
    # survive), and the pass/passwd stems. Known flag NAMES are deliberately
    # NOT masked: the exact names -pfile, -priority and -prompt protect the
    # static '-pfile'/'-priority'/'-prompt' text inside this tool's own
    # refusal messages from being eaten; -pfileX/-priorityX/-promptX-style
    # NON-exact forms still mask (they are not flag names). Exclusions stay
    # EXACT-NAME only - never stem-prefix exclusions. Complements PwlScrub,
    # which masks KNOWN secret values + key=value forms: this guard
    # structurally masks glued -p<value>-shaped tokens even when the value is
    # not (yet) in the mask list. -u glue is NOT masked on purpose: -u values
    # are user names, not secrets.
    # Implementation: a deterministic scanner (string ops only, no patterns,
    # no backtracking traps) - leading '-'/'/' run, stem set matched
    # longest-first (password, passwd, pwd, pass, pw, then bare p with the
    # exact-name exclusions), a TAB/'=' glue run, then the value: masking
    # requires at least one non-space char after the glue run. Never throws.
    param([string]$s)
    if ([string]::IsNullOrEmpty($s)) { return $s }
    try {
        $len = $s.Length
        $sb = New-Object System.Text.StringBuilder
        $i = 0
        while ($i -lt $len) {
            $c = $s[$i]
            $masked = $false
            if (($c -eq '-') -or ($c -eq '/')) {
                # Leading run of '-'/'/' characters (the flag-prefix class).
                $j = $i
                while (($j -lt $len) -and (($s[$j] -eq '-') -or ($s[$j] -eq '/'))) { $j++ }
                # Stems longest-first (the old alternation order). The bare
                # 'p' stem carries the exact-name exclusions.
                foreach ($stem in @('password','passwd','pwd','pass','pw','p')) {
                    if (($j + $stem.Length) -gt $len) { continue }
                    if (-not [string]::Equals($s.Substring($j, $stem.Length), $stem, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    if ($stem -eq 'p') {
                        # Exact-name exclusions: 'p' directly followed by
                        # 'file' / 'riority' / 'rompt' (the words AFTER the
                        # stem p) with NO further ASCII letter
                        # (end-of-string counts) is a flag NAME, not a
                        # glued password. '-pfileX'-style non-exact forms stay
                        # maskable (a trailing letter defeats the exclusion).
                        $excluded = $false
                        $asciiLetters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
                        foreach ($ex in @('file','riority','rompt')) {
                            if (($j + 1 + $ex.Length) -gt $len) { continue }
                            $exSeg = $s.Substring($j + 1, $ex.Length)
                            # Same two fold chars mirrored (U+0130 -> 'i',
                            # U+212A -> 'k') so the name match stays exact.
                            if ($exSeg.IndexOf([char]0x0130) -ge 0) { $exSeg = $exSeg.Replace([char]0x0130, 'i') }
                            if ($exSeg.IndexOf([char]0x212A) -ge 0) { $exSeg = $exSeg.Replace([char]0x212A, 'k') }
                            if (-not [string]::Equals($exSeg, $ex, [StringComparison]::OrdinalIgnoreCase)) { continue }
                            $after = $j + 1 + $ex.Length
                            if ($after -ge $len) { $excluded = $true; break }
                            # The "no further letter" check: under case-
                            # insensitive matching the letter class is A-Z, a-z
                            # PLUS the two fold chars U+0130 and U+212A (verified
                            # over the whole BMP). Anything else is not a letter.
                            $ac = $s[$after]
                            if (($asciiLetters.IndexOf($ac) -ge 0) -or ($ac -eq [char]0x0130) -or ($ac -eq [char]0x212A)) { continue }   # -pfileX: not exact
                            $excluded = $true
                            break
                        }
                        if ($excluded) { continue }
                    }
                    # Glue run: zero or more TAB/'=' characters.
                    $stemEnd = $j + $stem.Length
                    $r = $stemEnd
                    while (($r -lt $len) -and (($s[$r] -eq "`t") -or ($s[$r] -eq '='))) { $r++ }
                    # The value must start with a non-space char. When the
                    # glue run ends at whitespace (or the string ends), the
                    # run gives back its last chars: the glue chars are
                    # themselves non-space, so scanning the run backwards for
                    # the first non-space char reproduces the old backtracking
                    # behavior exactly.
                    $q = -1
                    if (($r -lt $len) -and -not [char]::IsWhiteSpace($s[$r])) { $q = $r }
                    else {
                        for ($p = $r - 1; $p -ge $stemEnd; $p--) {
                            if (-not [char]::IsWhiteSpace($s[$p])) { $q = $p; break }
                        }
                    }
                    if ($q -lt 0) { continue }
                    # Value tail: the whole non-space run starting at $q.
                    $mEnd = $q
                    while (($mEnd -lt $len) -and -not [char]::IsWhiteSpace($s[$mEnd])) { $mEnd++ }
                    # Prefix (dash/slash run + stem) preserved verbatim + ***.
                    [void]$sb.Append($s.Substring($i, $stemEnd - $i))
                    [void]$sb.Append('***')
                    $i = $mEnd
                    $masked = $true
                    break
                }
            }
            if ($masked) { continue }
            [void]$sb.Append($c)
            $i++
        }
        return $sb.ToString()
    } catch { return $s }
}

function Test-PwlArgControlChar {
    # HARD-RULE scanner. Returns the index of the first raw CR (0x0D) / LF
    # (0x0A) / U+2028 / U+2029 character in a string, or -1 when there is
    # none. Such tokens would split a log line (or forge a second trace
    # line) and land raw in warning/trace paths, so they are refused BEFORE
    # any classification/trace runs and the refusal message carries the
    # POSITION index only - never the token content. Never throws.
    param([string]$s)
    if ([string]::IsNullOrEmpty($s)) { return -1 }
    for ($i = 0; $i -lt $s.Length; $i++) {
        $c = $s[$i]
        if ($c -eq "`n" -or $c -eq "`r" -or $c -eq ([char]0x2028) -or $c -eq ([char]0x2029)) { return $i }
    }
    return -1
}

function Test-PwlAllDigits {
    # True when $s is non-empty and EVERY character is a digit (the
    # [char]::IsDigit class - the same character set the old ^\d+$ check
    # used, so the -i <n> acceptance is unchanged). Never throws.
    param([string]$s)
    if ([string]::IsNullOrEmpty($s)) { return $false }
    for ($di = 0; $di -lt $s.Length; $di++) {
        if (-not [char]::IsDigit($s[$di])) { return $false }
    }
    return $true
}

function Test-PwlHostToken {
    # Host-token validation for @file lines (string ops only): true when
    # EVERY character is from the allowed host set (ASCII letters, digits,
    # '.', '_', '-') AND at least one letter/digit is present. Never throws.
    param([string]$s)
    if ([string]::IsNullOrEmpty($s)) { return $false }
    $allowed = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._-'
    $alnum = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    $hasAlnum = $false
    foreach ($hc in $s.ToCharArray()) {
        if ($allowed.IndexOf($hc) -lt 0) { return $false }
        if ($alnum.IndexOf($hc) -ge 0) { $hasAlnum = $true }
    }
    return $hasAlnum
}

function Get-PwlCredRemainder {
    # Classify ONE argv token as a credential-shaped flag token. Returns the
    # password remainder ('' =
    # credential-shaped but carries no value), or $null when the token is
    # NOT credential-shaped. Normalization: strip the leading run of '-'
    # and '/' characters, case-fold, then
    #   (1) delimiter form: split the stem at the first TAB/space/'=' -
    #       when the stem is a credential stem, the token is a credential
    #       token in that form and the remainder follows the delimiter;
    #   (2) glued form (no delimiter present): the LONGEST credential-stem
    #       prefix (password/passwd/pwd/pass/pw/p); remainder = the rest.
    # Credential stems: p, pw, pwd, pass, password, passwd. Exclusions are
    # EXACT-NAME only (pfile, priority, prompt - never stem-prefix
    # exclusions, so -pRiorityx-style glue keeps capturing as credentials;
    # -prompt is a flag name and is unaffected). Tokens that do not start
    # with '-' or '/' are never credential tokens (payload words stay
    # payload words). Never throws.
    param([string]$t)
    if ([string]::IsNullOrEmpty($t)) { return $null }
    if (-not ($t.StartsWith('-') -or $t.StartsWith('/'))) { return $null }
    $t2 = $t.TrimStart([char[]]@('-','/'))
    if (-not $t2) { return $null }
    $tf = $t2.ToLower()
    # Exact-name exclusions only (flag names, not credential stems).
    if ($tf -eq 'pfile' -or $tf -eq 'priority' -or $tf -eq 'prompt') { return $null }
    # (1) Delimiter form: stem = everything before the first TAB/space/'='.
    $dIx = $t2.IndexOf([char]9)
    $spIx = $t2.IndexOf(' ')
    $eqIx = $t2.IndexOf('=')
    $first = $dIx
    if ($spIx -ge 0 -and ($first -lt 0 -or $spIx -lt $first)) { $first = $spIx }
    if ($eqIx -ge 0 -and ($first -lt 0 -or $eqIx -lt $first)) { $first = $eqIx }
    if ($first -ge 0) {
        $stem = $t2.Substring(0, $first).ToLower()
        foreach ($cs in @('p','pw','pwd','pass','password','passwd')) {
            if ($stem -eq $cs) { return $t2.Substring($first + 1) }
        }
        return $null
    }
    # (2) Glued form: longest credential-stem prefix (order matters).
    foreach ($cs in @('password','passwd','pwd','pass','pw','p')) {
        if ($tf.StartsWith($cs)) { return $t2.Substring($cs.Length) }
    }
    return $null
}

function Initialize-PwlEventLog {
    # Lazy one-time init of the "pwrshlexec" custom channel + "pwrshlexec"
    # source. Creating a custom log needs elevation: the FIRST run as admin
    # creates it (README has the manual 2-line snippet). Any failure (no
    # admin, non-Windows, API/cmdlet missing) degrades to NO event logging -
    # with exactly ONE Write-Warning - and the tool NEVER fails a patch job
    # over it. Provider metadata (LogRetention etc.) is deliberately left at
    # system defaults; this tool never limits, retunes, or clears the log.
    if ($script:EventLogTried) { return $script:EventLogOk }
    $script:EventLogTried = $true
    try {
        if (-not [System.Diagnostics.EventLog]::Exists('pwrshlexec')) {
            if (-not (Get-Command New-EventLog -ErrorAction SilentlyContinue)) {
                throw 'New-EventLog cmdlet not available'
            }
            New-EventLog -LogName 'pwrshlexec' -Source 'pwrshlexec' -ErrorAction Stop
        }
        if (-not [System.Diagnostics.EventLog]::SourceExists('pwrshlexec')) {
            # Channel exists but our source is not registered with it yet.
            try { [void][System.Diagnostics.EventLog]::CreateEventSource('pwrshlexec', 'pwrshlexec') } catch { }
        }
        $script:EventLogOk = $true
    } catch {
        $script:EventLogOk = $false
    }
    if (-not $script:EventLogOk -and -not $script:EventLogWarned) {
        $script:EventLogWarned = $true
        Write-Warning 'pwrshlexec: Windows event log unavailable (channel "pwrshlexec" not created/verified - the first run needs elevation; see README). Continuing WITHOUT event logging; patching is unaffected.'
    }
    return $script:EventLogOk
}

function Write-PwlEvent {
    # One sanitized entry to the pwrshlexec channel. Never throws: a logging
    # failure disables further event writes and the job continues.
    param([int]$Id, [string]$Message, [string]$EntryType = 'Information')
    if (-not (Initialize-PwlEventLog)) { return }
    try {
        [System.Diagnostics.EventLog]::WriteEntry('pwrshlexec', (PwlScrub $Message), [System.Diagnostics.EventLogEntryType]$EntryType, $Id)
    } catch {
        $script:EventLogOk = $false   # degrade once, then stay silent
    }
}

function Initialize-PwlDebugTrace {
    # Debug file trace. Gate: HKLM:\SOFTWARE\pwrshlexec\Debug
    # (DWORD) == 1 enables; if the HKLM key is missing, fall back to
    # HKCU:\SOFTWARE\pwrshlexec\Debug. Any error, missing value, or non-Windows
    # platform => disabled, silent, zero-overhead (Write-PwlTrace checks one
    # boolean and returns).
    # Log dir: HKLM:\SOFTWARE\pwrshlexec LogPath (string), else %ProgramData%\pwrshlexec\Logs.
    # File: pwl-YYYYMMDD.log (UTC date); dir created if missing.
    # A newly created log dir is locked down with the same icacls recipe as
    # the remote drop dir (inheritance stripped; SYSTEM + Administrators full
    # control). If creation/hardening fails (the classic case: a non-admin
    # writer against a pre-hardened default dir), we fall back to
    # %LOCALAPPDATA%\pwrshlexec\Logs with the same treatment and NOTE it in
    # the notice line. A size cap (HKLM LogMaxBytes, default 5242880) rolls
    # an over-cap file to <name>.old-YYYYMMDDHHMM before appending (see
    # Write-PwlTrace); .old files are never auto-deleted - clean them per your
    # disk policy (README).
    # The gate is REGISTRY-FIRST: an explicit HKLM Debug value - including
    # Debug=0, a deliberate admin control - is final; the test hook below may
    # only enable tracing where HKLM has NO explicit Debug value.
    # HARNESS-ONLY TEST HOOK: the debug-test env var checked in the elseif
    # below forces the gate ON where the registry API is unavailable (used by
    # dev/parse.ps1 case (g) on Linux). It bypasses ONLY the registry read -
    # nothing else - and is not a product feature.
    try {
        $on = $false
        $v = $null
        try { $v = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\pwrshlexec' -Name Debug -ErrorAction Stop).Debug } catch { $v = $null }
        if ($null -ne $v) {
            # Explicit HKLM value present (admin control) - the registry decides;
            # the test hook may NOT override it.
            if (([string]$v) -eq '1') { $on = $true }
        } elseif ($env:PWRSHLEXEC_DEBUG_TEST -eq '1') {
            $on = $true   # HARNESS-ONLY TEST HOOK (no explicit HKLM Debug value)
        } else {
            try { $v = (Get-ItemProperty -Path 'HKCU:\SOFTWARE\pwrshlexec' -Name Debug -ErrorAction Stop).Debug } catch { $v = $null }
            if ($null -ne $v -and ([string]$v) -eq '1') { $on = $true }
        }
        if (-not $on) { return }
        # Size cap: HKLM LogMaxBytes (bytes), default 5 MiB.
        $script:DebugTraceMaxBytes = 5242880
        try {
            $mb = $null
            try { $mb = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\pwrshlexec' -Name LogMaxBytes -ErrorAction Stop).LogMaxBytes } catch { $mb = $null }
            if ($null -ne $mb) { $mbL = [long]$mb; if ($mbL -gt 0) { $script:DebugTraceMaxBytes = $mbL } }
        } catch { }
        $logDir = $null
        try {
            $lp = $null
            try { $lp = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\pwrshlexec' -Name LogPath -ErrorAction Stop).LogPath } catch { $lp = $null }
            if ($lp) { $logDir = [string]$lp }
        } catch { $logDir = $null }
        if (-not $logDir) {
            $pd = [string]$env:ProgramData
            if ($pd) { $logDir = [System.IO.Path]::Combine($pd, 'pwrshlexec', 'Logs') }
        }
        if (-not $logDir) { return }   # cannot resolve a path => stay disabled
        # Create the dir and lock its ACL at creation. If that fails (non-admin
        # writer, pre-existing hardened dir, ...), fall back to
        # %LOCALAPPDATA%\pwrshlexec\Logs with the same treatment and note it.
        # Where icacls is unavailable (non-Windows harness hosts) the ACL step
        # is skipped - tracing stays a debug aid, never a job breaker.
        $fname = 'pwl-' + (Get-Date).ToUniversalTime().ToString('yyyyMMdd') + '.log'
        $fallbackDir = $null
        if ($env:LOCALAPPDATA) { $fallbackDir = [System.IO.Path]::Combine([string]$env:LOCALAPPDATA, 'pwrshlexec', 'Logs') }
        $note = ''
        $chosen = $null
        foreach ($tryDir in @($logDir, $fallbackDir)) {
            if (-not $tryDir) { continue }
            try {
                $isNew = $false
                if (-not (Test-Path -LiteralPath $tryDir)) {
                    New-Item -ItemType Directory -Path $tryDir -Force -ErrorAction Stop | Out-Null
                    $isNew = $true
                }
                if ($isNew) {
                    $icacls = $null
                    try { if ($env:SystemRoot) { $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe' } } catch { }
                    if ($icacls -and (Test-Path -LiteralPath $icacls)) {
                        & $icacls $tryDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
                        if ($LASTEXITCODE -ne 0) { throw ('icacls exit ' + $LASTEXITCODE) }
                    }
                }
                $chosen = $tryDir
                if ($tryDir -ne $logDir) { $note = ' (default log dir unavailable - fell back)' }
                break
            } catch { }
        }
        if (-not $chosen) { return }   # neither the configured nor the fallback dir worked => disabled
        $script:DebugTraceFile = [System.IO.Path]::Combine($chosen, $fname)
        $script:DebugTraceOn = $true
        # The notice is emitted HERE - at the gate decision - so it is truly
        # unconditional: not suppressed by -nobanner, and printed even if a
        # later trace-file creation/write fails. Event 160 fires at the same
        # point.
        Write-Output ('Debug trace: ' + $script:DebugTraceFile + $note)
        Write-PwlEvent 160 ('debug-trace ENABLED at startup; file=' + $script:DebugTraceFile + $note)
    } catch {
        # Any failure => disabled, silent (troubleshooting must never break production).
        $script:DebugTraceOn = $false
        $script:DebugTraceFile = $null
    }
}

function Write-PwlTrace {
    # Best-effort append: UTC ISO8601 | PID | TID | LEVEL | area | scrubbed msg.
    # Every failure is swallowed. The gate check is the first line: when the
    # debug trace is off this is a silent no-op (zero-overhead path).
    param([string]$Area, [string]$Message, [string]$Level = 'TRACE')
    if (-not $script:DebugTraceOn) { return }
    try {
        # Size cap with rotation. Before appending, if the file exceeds the cap
        # (HKLM LogMaxBytes, default 5 MiB), rename it to
        # <name>.old-YYYYMMDDHHMM (overwriting any previous .old from the same
        # minute) and start fresh. .old files are NEVER auto-deleted - clean
        # them up per your disk policy (documented in README).
        if ($script:DebugTraceMaxBytes -gt 0 -and [System.IO.File]::Exists($script:DebugTraceFile)) {
            $len = (New-Object System.IO.FileInfo($script:DebugTraceFile)).Length
            if ($len -gt $script:DebugTraceMaxBytes) {
                $oldPath = $script:DebugTraceFile + '.old-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmm')
                if ([System.IO.File]::Exists($oldPath)) { [System.IO.File]::Delete($oldPath) }
                [System.IO.File]::Move($script:DebugTraceFile, $oldPath)
            }
        }
        $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $tid = '0'
        # CurrentManagedThreadId works on Windows 5.1/pwsh; degrade quietly
        # where the property is unavailable (some sandboxed hosts).
        try { $mt = [System.Threading.Thread]::CurrentManagedThreadId; if ($null -ne $mt) { $tid = [string]$mt } } catch { }
        $line = $ts + ' | ' + $PID + ' | ' + $tid + ' | ' + $Level + ' | ' + $Area + ' | ' + (PwlScrub $Message)
        [System.IO.File]::AppendAllText($script:DebugTraceFile, $line + [Environment]::NewLine, [System.Text.Encoding]::UTF8)
    } catch { }
}

# ---------------------------------------------------------------------------
# Option parsing (psexec flag surface)
# ---------------------------------------------------------------------------
function Show-Usage {
    Write-Output "Usage: psremoting \\host1>[,<host2>...] | @hostsfile [-u USER] [-p PASS] [-prompt] [-s] [-i [n]] [-d] [-c] [-r DIR] [-w WORKDIR] [-timeout SECS] [-high|-low|-priority V] [-v] [-keep] [-ssl|-http] [-nobanner] [-accepteula] <command> [args...]"
    Write-Output "Flags ignored for compatibility (accepted, no-op): -h -x -accepteula -r <servicename> (no service is ever created)."
    Write-Output "Unknown flags produce a warning and are skipped (BatchPatch compat). See README.md for the full mapping table."
    Write-Output "The known flags also accept the slash form (/flag, case-insensitive); any other /token is a payload argument. Flags parse only before the first command token. -p accepts the glued forms -p=<value> and -pVALUE (value masked everywhere)."
}
function Write-StdErr { param([string]$Msg) [Console]::Error.WriteLine($Msg) }

function Test-PwlUncPath {
    # UNC detection that NORMALIZES SLASHES FIRST. The Win32 path layer treats
    # a leading '//' as UNC, so a literal StartsWith('\') check misses
    # '//server/share' (and mixed variants like '/\...' / '\\//...').
    # Normalize '/' -> '\' once, then test for a leading '\\'. Used by EVERY
    # UNC-gated path: -c source, @file, -w, -r, -pfile.
    param([string]$p)
    if ([string]::IsNullOrEmpty($p)) { return $false }
    $norm = $p.Replace('/', '\')
    return $norm.StartsWith('\\')
}

function Test-PwlPfileWorldWritable {
    # Decide whether a -pfile password file carries a world-writable Allow ACE
    # (Everyone / Users / Authenticated Users holding any write-capable right).
    # A world-writable password file lets ANY local user swap the password the
    # tool then presents to every target. Returns:
    #   'world-writable' - refuse to read the file;
    #   'ok'             - no world-writable grant found;
    #   'unavailable'    - no ACL API on this platform (Get-Acl is Windows-only)
    #                      or inspection failed; degrade with a trace note.
    #                      On Windows Get-Acl always exists, so the check is
    #                      enforced exactly where it matters.
    param([string]$Path)
    try {
        if (-not (Get-Command Get-Acl -ErrorAction SilentlyContinue)) { return 'unavailable' }
        # Write-capable bits ONLY (same mask as the drop-dir check): deliberately
        # excludes the Modify composite so a read-only grant is not flagged.
        $F = [System.Security.AccessControl.FileSystemRights]
        $writeBits = 0
        $bitNames = @('CreateFiles','AppendData','WriteAttributes','WriteExtendedAttributes','Delete','DeleteSubdirectoriesAndFiles','ChangePermissions','TakeOwnership')
        foreach ($bn in $bitNames) { $writeBits = $writeBits -bor [int][System.Enum]::Parse($F, $bn) }
        $worldSids = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11')   # Everyone, Users, Authenticated Users
        $acl = Get-Acl -LiteralPath $Path
        foreach ($rule in @($acl.Access)) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if ($worldSids -notcontains $rule.SecurityIdentifier.Value) { continue }
            if ((([int]$rule.FileSystemRights) -band $writeBits) -ne 0) { return 'world-writable' }
        }
        return 'ok'
    } catch { return 'unavailable' }
}

$optHosts      = @()
$optUser       = $null
$optPass       = $null
$optPrompt     = $false    # -prompt explicitly permits the interactive credential prompt (humans only; never in BatchPatch jobs)
$script:AtFileCommentSkips = 0   # '@file' comment-line ('#') skip counter (echoed under -v)
$optSystem     = $false
$optInteract   = $null      # $null = plain; $true = bare -i (treated plain); number = interactive session n (unsupported)
$optDetach     = $false
$optCopy       = $false
$optRemoteDir  = 'C:\ProgramData\pwrshlexec'
$optWorkDir    = $null
$optPriority   = $null
$optTimeout    = 600
$optKeep       = $false
$optSslMode    = 'auto'     # auto | https | http
$optInsecureSsl = $false    # -insecuressl: opt in to relaxed TLS cert validation
$optAllowUnc   = $false     # -allowunc: opt in to UNC -c/@file/-w/-r paths
$optPassFile   = $null      # -pfile <path>: password file
$cmdTokens     = @()

$toks = Get-ScriptArgv
if (-not $toks -or $toks.Count -eq 0) { Show-Usage; exit 2 }

# --- HARD-RULE control-char scan ---
# Runs BEFORE trace init, before pre-capture, before ANY echo: an argument
# containing a raw CR/LF (or U+2028/U+2029) is refused rc 2 'control
# character in argument'. The refusal echoes NOTHING of the token beyond
# its position index - such tokens would split a log line (or forge a
# second trace line) and land raw in warning/trace paths.
for ($ci = 0; $ci -lt $toks.Count; $ci++) {
    if ((Test-PwlArgControlChar ([string]$toks[$ci])) -ge 0) {
        Write-StdErr (Scrub-PwlPassTokens ('pwrshlexec: refusing: control character in argument at token position ' + $ci + ' (0-based). CR/LF/U+2028/U+2029 characters cannot be carried safely in a single argument (job logs would split or mangle it); re-run with every argument on one line, no embedded line breaks.'))
        exit 2
    }
}

# --- logging init (before anything worth tracing) ---
Initialize-PwlDebugTrace
# Credential-stem normalization pass - runs before the FIRST trace write.
# Any token that normalizes to a credential stem (p/pw/pwd/pass/password/
# passwd, after stripping the leading run of '-'/'/' and case-folding;
# exact-name exclusions pfile/priority/prompt) has its remainder captured
# into the mask list - in EVERY form: glued, =, space-separated, slash,
# multi-dash, tab. Over-masking is acceptable; leaking is not.
foreach ($t0 in $toks) {
    $rem0 = Get-PwlCredRemainder ([string]$t0)
    if ($rem0 -and $script:PwlSecrets -notcontains $rem0) { $script:PwlSecrets += $rem0 }
}
# Provisional credential pre-capture: the -p value and the password env var
# are the only secrets knowable before full parsing; masking them from the
# start keeps even the earliest argv trace/event secret-free. The resolved
# value is re-captured in the credential block below (over-masking is
# acceptable; leaking is not).
for ($pi = 0; $pi -lt $toks.Count; $pi++) {
    $pt = [string]$toks[$pi]
    if (($pt -ieq '-p' -or $pt -ieq '/p') -and ($pi + 1) -lt $toks.Count) {
        # The /p slash alias consumes its value exactly like -p.
        $pv0 = [string]$toks[$pi + 1]
        if ($pv0 -and $script:PwlSecrets -notcontains $pv0) { $script:PwlSecrets += $pv0 }
    } elseif ($pt.StartsWith('-p=', [StringComparison]::OrdinalIgnoreCase)) {
        # -p=<value> is the -p glued form; capture its value here too so it
        # is masked from the very first trace/event string.
        $pv0 = $pt.Substring(3)
        if ($pv0 -and $script:PwlSecrets -notcontains $pv0) { $script:PwlSecrets += $pv0 }
    } elseif ($pt.StartsWith('-p', [StringComparison]::OrdinalIgnoreCase) -and $pt.Length -ge 3 -and $pt[2] -ne '=' -and $pt -ine '-pfile' -and $pt -ine '-priority') {
        # The glued -pVALUE form (no '='): -p<anything> is the password flag,
        # value = the remainder. Known flag NAMES are excluded (-pfile,
        # -priority): their tokens are flags, not glued passwords - capturing
        # e.g. 'rriority' as a "secret" would corrupt unrelated trace lines.
        # The value is captured for masking from the very first trace/event
        # string, exactly like -p / -p=<value>.
        $pv0 = $pt.Substring(2)
        if ($pv0 -and $script:PwlSecrets -notcontains $pv0) { $script:PwlSecrets += $pv0 }
    } elseif ($pt.StartsWith('/p=', [StringComparison]::OrdinalIgnoreCase)) {
        # The /p=<value> slash alias carries a password too.
        $pv0 = $pt.Substring(3)
        if ($pv0 -and $script:PwlSecrets -notcontains $pv0) { $script:PwlSecrets += $pv0 }
    }
}
if ($env:PWRSHLEXEC_PASS -and $script:PwlSecrets -notcontains $env:PWRSHLEXEC_PASS) { $script:PwlSecrets += $env:PWRSHLEXEC_PASS }
Write-PwlTrace 'argv' ($toks -join ' ')

# Pre-scan for -allowunc so the UNC path validation below is order-independent
# (an @file may appear before -allowunc on the command line). The /allowunc
# slash alias counts exactly like the dash form.
$optAllowUnc = $false
foreach ($pre in $toks) { if (([string]$pre) -ieq '-allowunc' -or ([string]$pre) -ieq '/allowunc') { $optAllowUnc = $true; break } }

$priMap = @{
    'realtime'    = 'RealTime'
    'high'        = 'High'
    'abovenormal' = 'AboveNormal'
    'above normal'= 'AboveNormal'
    'normal'      = 'Normal'
    'belownormal' = 'BelowNormal'
    'below normal'= 'BelowNormal'
    'idle'        = 'Idle'
    'low'         = 'Idle'
}

$seenCopy = $false
$seenRemotedir = $false
# -c seen but its source (the first bare token) not yet assigned. While
# pending, a leading '\' / '@' token is NOT classified as a host list - the
# -c following-token rule takes precedence (the token becomes the -c source
# and reaches the UNC gate instead of silently becoming a host).
$copyPending = $false
# The known flag set accepted in SLASH form (/flag, case-insensitive) with
# the same handling as the dash forms. /p additionally takes '=value' (like
# -p=<value>). Any /token outside this set is a payload argument, never a
# flag (exact-name rule).
$script:PwlSlashFlags = @('s', 'c', 'd', 'i', 'u', 'p', 'r', 'w', 'h', 'x', 'v',
    'nobanner', 'accepteula', 'ssl', 'http', 'insecuressl', 'allowunc', 'pfile',
    'keep', 'priority', 'timeout')
$i = 0
while ($i -lt $toks.Count) {
    $t = [string]$toks[$i]
    # Slash-flag aliases for the KNOWN flag set (case-insensitive). A /token
    # is a FLAG only on an exact known-name match (optionally '=value' for
    # /p only); everything else (/qn /quiet /norestart /VERYSILENT passed to
    # the payload) stays a payload argument. Flags parse ONLY before the
    # first bare command token: the loop breaks at the first bare token, so
    # every token after the command starts - dash OR slash - is a payload
    # argument (documented psexec behavior: 'cmd /c "..."' - /c stays a
    # command argument; see docs/PARITY-EXPECTATIONS.md 'cmd /c' row).
    if ($t.Length -gt 1 -and $t.StartsWith('/')) {
        $slAll = $t.Substring(1).ToLower()
        $slEq = $slAll.IndexOf('=')
        $slName = $slAll
        if ($slEq -gt 0) { $slName = $slAll.Substring(0, $slEq) }
        if ($slName -eq 'p' -and $slEq -gt 0) {
            $t = '-p=' + $t.Substring($slEq + 2)
        } elseif ($slEq -lt 0 -and $script:PwlSlashFlags -contains $slName) {
            $t = '-' + $slName
        }
    }
    # A SLASH token in flag position that normalizes to a credential stem
    # (p/pw/pwd/pass/password/passwd after stripping the leading '/' run +
    # case-fold; exact-name exclusions pfile/priority/prompt; KNOWN flag
    # aliases matched above and never reach here) is NEVER command-captured
    # and never a payload token: actionable rc 2 refusal. The token content
    # is never echoed (it can carry a password).
    if ($t.StartsWith('/')) {
        $crem = Get-PwlCredRemainder $t
        if ($null -ne $crem) {
            Write-StdErr (Scrub-PwlPassTokens ('pwrshlexec: refusing credential-shaped slash token at token position ' + $i + ' (0-based): a /token that normalizes to a password flag is never captured as a command. Supply passwords with -pfile, PWRSHLEXEC_PASS or -p; payload arguments belong after the command.'))
            Write-PwlEvent 199 ('refused credential-shaped slash token at position ' + $i + ' (content not echoed - defensive)') 'Error'
            exit 2
        }
    }
    $n = $t.ToLower()
    # A leading '\' / '@' token is a HOST LIST per the documented psexec
    # positional grammar (computer spec FIRST, cmd LAST) - EXCEPT when -c is
    # pending: the -c following-token rule takes precedence, so '-c
    # \\build\share\file.exe' reads the file argument as the -c SOURCE (it
    # then reaches the UNC gate below in BOTH backslash and slash forms;
    # -allowunc escape semantics unchanged) instead of silently becoming a
    # host. Value-taking options (-u/-p/-pfile/-w/-r/-timeout/-priority/-i)
    # already consume their value token inside their own branch (before this
    # classification runs), so option values never reach the host-list branch.
    if (-not $copyPending -and ($n.StartsWith('\\') -or $n.StartsWith('@'))) {
        # \\HOST1,HOST2  or  @file.txt
        if ($n.StartsWith('@')) {
            $hf = $t.Substring(1)
            if ((Test-PwlUncPath $hf) -and -not $optAllowUnc) {
                # Slash-normalized test: '//server/share' forms are UNC on
                # Windows too and are refused as well.
                Write-StdErr (Scrub-PwlPassTokens "pwrshlexec: refusing UNC host-list path '$hf' (the patch server would authenticate out to it over SMB - NTLM coercion risk). Re-run with -allowunc or use a local file.")
                Write-PwlEvent 199 ('refused UNC host-list path: ' + $hf) 'Error'
                exit 2
            }
            if (Test-Path -LiteralPath $hf) {
                # STRICT reader. Trim the line; skip blanks; '#' lines are
                # comments (counted - echoed under -v; psexec hosts files have
                # NO comment syntax, this is our documented extension - ';' is
                # NOT a comment here: psexec has no comment syntax to extend,
                # so a ';' line is refused, never silently skipped or connected
                # to). Every remaining line must be a valid host token: a
                # leading '\' is stripped (documented behavior), then the
                # remainder must be letters/digits/./_/- with at least one
                # letter/digit. Invalid lines are refused with the LINE NUMBER
                # only - never the raw line content (a hosts line can be
                # credential-shaped; defensive). Zero connects to garbage or
                # empty hosts.
                $lnNo = 0
                $hostsBefore = $optHosts.Count
                foreach ($ln in (Get-Content -LiteralPath $hf)) {
                    $lnNo++
                    $ln = $ln.Trim()
                    if (-not $ln) { continue }                                        # blank line
                    if ($ln.StartsWith('#')) { $script:AtFileCommentSkips++; continue }  # comment (counted)
                    $cand = $ln.TrimStart('\')
                    if (-not (Test-PwlHostToken $cand)) {
                        Write-StdErr (Scrub-PwlPassTokens ("pwrshlexec: '@hosts' file '$hf' line ${lnNo}: invalid host token (no valid host characters); refusing. Expected: one host name or IP per line; a leading '#' starts a comment."))
                        Write-PwlEvent 199 ("@hosts invalid host token at line $lnNo (content not echoed - defensive)") 'Error'
                        exit 2
                    }
                    $optHosts += $cand
                }
                if ($optHosts.Count -eq $hostsBefore) {
                    # Empty after filters (empty file, or comments/blanks only):
                    # refuse loudly - never proceed with zero hosts from this file.
                    Write-StdErr (Scrub-PwlPassTokens ("pwrshlexec: '@hosts' file '$hf' contains no hosts (empty, or only comment/blank lines); refusing."))
                    Write-PwlEvent 199 ("@hosts file contains no hosts: '$hf'") 'Error'
                    Show-Usage
                    exit 2
                }
            } else {
                # The not-found error passes through the token guard.
                Write-Error (Scrub-PwlPassTokens "pwrshlexec: host list file not found: $hf")
            }
        } else {
            foreach ($h in ($t.Substring(2) -split ',')) {
                if ($h.Trim()) { $optHosts += $h.Trim() }
            }
        }
        Write-PwlTrace 'parse' ('hostlist -> ' + $optHosts.Count + ' host(s): ' + ($optHosts -join ','))
        $i = $i + 1; continue
    }
    if ($n -eq '-u')  { if ($i + 1 -lt $toks.Count) { $optUser = $toks[$i + 1]; Write-PwlTrace 'parse' '-u accepted (user name)'; $i += 2 } else { Write-Warning '-u requires a value'; $i++ }; continue }
    # -prompt EXPLICITLY permits the interactive credential prompt (humans
    # only - never in BatchPatch jobs; README). The prompt itself is
    # additionally gated on interactive stdin in the credential block below:
    # a headless prompt exits 0 AT the prompt (silent no-op).
    if ($n -eq '-prompt') { $optPrompt = $true; Write-PwlTrace 'parse' '-prompt -> interactive credential prompt permitted (humans only)'; $i++; continue }
    if ($n -eq '-p')  {
        # Reject -p values that look like flags: a password must not start
        # with '-'. Use -pfile or the password env var for such passwords.
        if ($i + 1 -ge $toks.Count) { Write-Warning '-p requires a value'; $i++; continue }
        $pv = [string]$toks[$i + 1]
        if ($pv.StartsWith('-')) {
            # NEVER echo the rejected value - it would persist in BatchPatch
            # job output/logs. Print the token name only.
            Write-StdErr "pwrshlexec: -p value rejected: it starts with '-' (looks like a flag); password treated as missing. Passwords must not start with '-' - use -pfile <path> or the PWRSHLEXEC_PASS environment variable instead."
            Write-PwlEvent 199 '-p value rejected: it starts with - (looks like a flag); password treated as missing' 'Error'
            exit 2
        }
        $optPass = $pv; Write-PwlTrace 'parse' '-p accepted (value masked)'; $i += 2; continue
    }
    # Accept the -p=<value> glued form as the -p form. The value is
    # pre-captured into the mask list before any trace runs, and is NEVER
    # echoed anywhere (rejection errors name the token only).
    if ($t.StartsWith('-p=', [StringComparison]::OrdinalIgnoreCase)) {
        $pv = $t.Substring(3)
        if ($pv.StartsWith('-')) {
            Write-StdErr "pwrshlexec: -p value rejected: it starts with '-' (looks like a flag); password treated as missing. Passwords must not start with '-' - use -pfile <path> or the PWRSHLEXEC_PASS environment variable instead."
            Write-PwlEvent 199 '-p value rejected: it starts with - (looks like a flag); password treated as missing' 'Error'
            exit 2
        }
        $optPass = $pv; Write-PwlTrace 'parse' '-p= accepted (value masked)'; $i++; continue
    }
    if ($n -eq '-pfile') {
        if ($i + 1 -lt $toks.Count) { $optPassFile = $toks[$i + 1]; Write-PwlTrace 'parse' ("-pfile " + $optPassFile); $i += 2 } else { Write-Warning '-pfile requires a value'; $i++ }
        continue
    }
    if ($n -eq '-s')  { $optSystem = $true; Write-PwlTrace 'parse' '-s -> SYSTEM task path'; $i++; continue }
    if ($n -eq '-d')  { $optDetach = $true; Write-PwlTrace 'parse' '-d -> detach (AsJob)'; $i++; continue }
    if ($n -eq '-c')  { $optCopy = $true; $seenCopy = $true; $copyPending = $true; Write-PwlTrace 'parse' '-c -> copy payload via WinRM'; $i++; continue }
    if ($n -eq '-keep'){ $optKeep = $true; Write-PwlTrace 'parse' '-keep -> keep remote copy'; $i++; continue }
    if ($n -eq '-v')  { $script:Verbose2 = $true; Write-PwlTrace 'parse' '-v -> verbose echo'; $i++; continue }
    if ($n -eq '-nobanner')   { $script:Banner = $false; Write-PwlTrace 'parse' '-nobanner'; $i++; continue }
    if ($n -eq '-accepteula') { Write-PwlTrace 'parse' '-accepteula ignored (nothing to accept)'; $i++; continue }
    if ($n -eq '-h' -or $n -eq '-x') { Write-PwlTrace 'parse' "$n ignored (compat)"; $i++; continue }   # accepted, ignored
    if ($n -eq '-w')  { if ($i + 1 -lt $toks.Count) { $optWorkDir = $toks[$i + 1]; Write-PwlTrace 'parse' ("-w " + $optWorkDir); $i += 2 } else { Write-Warning '-w requires a value'; $i++ }; continue }
    if ($n -eq '-timeout') {
        if ($i + 1 -lt $toks.Count) {
            $tv = $toks[$i + 1] -as [int]
            if ($tv -and $tv -gt 0) { $optTimeout = $tv; Write-PwlTrace 'parse' ("-timeout " + $optTimeout + "s"); $i += 2 } else { Write-Warning (PwlScrub (Scrub-PwlPassTokens "-timeout value '$($toks[$i+1])' is not a number; ignored")); Write-PwlTrace 'parse' (Scrub-PwlPassTokens ("-timeout value rejected: " + $toks[$i+1])); $i += 2 }
        } else { Write-Warning '-timeout requires a value'; $i++ }
        continue
    }
    if ($n -eq '-priority') {
        if ($i + 1 -lt $toks.Count) {
            $pv = $toks[$i + 1].ToLower()
            if ($priMap.ContainsKey($pv)) { $optPriority = $priMap[$pv]; Write-PwlTrace 'parse' ("-priority " + $optPriority) } else { Write-Warning (PwlScrub (Scrub-PwlPassTokens "Unknown -priority value '$($toks[$i+1])'; using default")); Write-PwlTrace 'parse' (Scrub-PwlPassTokens ("-priority value rejected: " + $toks[$i+1])) }
            $i += 2
        } else { $i++ }
        continue
    }
    if ($n -eq '-high') { $optPriority = 'High'; Write-PwlTrace 'parse' '-high -> High'; $i++; continue }
    if ($n -eq '-low')  { $optPriority = 'Idle'; Write-PwlTrace 'parse' '-low -> Idle'; $i++; continue }
    if ($n -eq '-ssl')  { $optSslMode = 'https'; Write-PwlTrace 'parse' '-ssl -> force HTTPS 5986'; $i++; continue }
    if ($n -eq '-http') { $optSslMode = 'http';  Write-PwlTrace 'parse' '-http -> force HTTP 5985'; $i++; continue }
    if ($n -eq '-insecuressl') { $optInsecureSsl = $true; Write-PwlTrace 'parse' '-insecuressl -> relaxed TLS cert validation (opt-in)'; $i++; continue }
    if ($n -eq '-allowunc')   { $optAllowUnc = $true; Write-PwlTrace 'parse' '-allowunc -> UNC paths permitted (opt-in)'; $i++; continue }
    if ($n -eq '-?' -or $n -eq '-help' -or $n -eq '--help') { Show-Usage; exit 0 }
    if ($n -eq '-i') {
        # -i [n] : bare -i -> plain non-interactive run; -i <n> -> interactive
        # session n, which WinRM cannot do (see host loop for the message).
        if ($i + 1 -lt $toks.Count -and (Test-PwlAllDigits ([string]$toks[$i + 1]))) { $optInteract = [int]$toks[$i + 1]; Write-PwlTrace 'parse' ("-i " + $optInteract + " -> interactive request (unsupported over WinRM)"); $i += 2 }
        else { $optInteract = $true; Write-PwlTrace 'parse' '-i bare -> plain run'; $i++ }
        continue
    }
    if ($n -eq '-r') {
        # Ambiguous by design (psexec uses -r servicename; this tool reuses it
        # for the remote copy dir after -c). Disambiguate heuristically: after
        # -c, a value containing ':', '\' or '/' => remote directory ('/' joins
        # the class so a forward-slash UNC -r value is routed here and reaches
        # the UNC gate - Test-PwlUncPath then refuses it; Windows service names
        # cannot contain '/', so no legit value regresses). Anything else =>
        # psexec service name => accepted and IGNORED (this tool never creates
        # a service). First -r wins for remotedir.
        if ($i + 1 -ge $toks.Count) { Write-Warning '-r requires a value'; $i++; continue }
        $rv = $toks[$i + 1]
        if ($seenCopy -and -not $seenRemotedir -and (([string]$rv).IndexOfAny([char[]]@(':','\','/')) -ge 0)) {
            $optRemoteDir = $rv; $seenRemotedir = $true
            Write-PwlTrace 'parse' ("-r as remote dir: " + $optRemoteDir)
        } else {
            Write-PwlTrace 'parse' ("-r '" + $rv + "' as service name -> ignored (no service is ever created)")
            if ($script:Verbose2) { Write-Output (PwlScrub "-r '$rv' accepted as service name and ignored: pwrshlexec never creates a Windows service (uses WinRM + Task Scheduler).") }
        }
        $i += 2; continue
    }
    # The glued -pVALUE form (no '='): -p<anything> is the password flag,
    # value = the remainder. Same masking rules as -p=<value> (the value is
    # pre-captured into the mask list before the first trace; rejection errors
    # name the token only) and the SAME credential tier as -p / -p=*** the
    # hierarchy -pfile > password env var > -p is applied in the credential
    # block below. PLACEMENT IS LOAD-BEARING: this branch sits AFTER every
    # exact-name flag branch (-p / -p=*** -pfile / -priority) and IMMEDIATELY
    # BEFORE the unknown-flag branch, so known flags always win and only
    # genuinely unknown -p* tokens are read as glued passwords (never a known
    # flag name like -priority).
    if ($t.StartsWith('-p', [StringComparison]::OrdinalIgnoreCase) -and $t.Length -ge 3 -and $t[2] -ne '=') {
        $tRem = $t.Substring(2)
        # The old pattern's (?!file$) guard: the remainder must NOT be exactly
        # 'file' (case-insensitive, with the same two fold chars mirrored:
        # U+0130 -> 'i', U+212A -> 'k'). '-pfile' is the flag name; '-pfileX'
        # is not and stays a glued password.
        $tRemFold = $tRem
        if ($tRemFold.IndexOf([char]0x0130) -ge 0) { $tRemFold = $tRemFold.Replace([char]0x0130, 'i') }
        if ($tRemFold.IndexOf([char]0x212A) -ge 0) { $tRemFold = $tRemFold.Replace([char]0x212A, 'k') }
        if (-not [string]::Equals($tRemFold, 'file', [StringComparison]::OrdinalIgnoreCase)) {
            $pv = $tRem
            if ($pv.StartsWith('-')) {
                Write-StdErr "pwrshlexec: -p value rejected: it starts with '-' (looks like a flag); password treated as missing. Passwords must not start with '-' - use -pfile <path> or the PWRSHLEXEC_PASS environment variable instead."
                Write-PwlEvent 199 '-p value rejected: it starts with - (looks like a flag); password treated as missing' 'Error'
                exit 2
            }
            $optPass = $pv; Write-PwlTrace 'parse' '-p (glued form) accepted (value masked)'; $i++; continue
        }
    }
    if ($n.StartsWith('-')) {
        # Print the TOKEN NAME only - never anything glued after '=' (an
        # unknown -whatever=<secret> must not leak into the warning, the
        # trace, or job output). General token guard on top: any
        # -p/-pw/-pwd/-password prefixed token in the warning gets its glued
        # value replaced with *** (flag name preserved, value never echoed).
        # -p* tokens are normally consumed as password forms before this
        # branch; the guard covers any other path that could land here.
        $tokName = $t
        $eqIx = $t.IndexOf('=')
        if ($eqIx -gt 0) { $tokName = $t.Substring(0, $eqIx) }
        Write-Warning (PwlScrub (Scrub-PwlPassTokens "Unknown flag '$tokName' ignored (BatchPatch compatibility)."))
        Write-PwlTrace 'parse' (Scrub-PwlPassTokens ("unknown flag '" + $tokName + "' -> skipped"))
        $i++; continue
    }
    # First bare token: command + everything after it = argv.
    $cmdTokens = @($toks[$i..($toks.Count - 1)])
    Write-PwlTrace 'parse' ('command line: ' + $cmdTokens.Count + ' token(s), exe=' + $cmdTokens[0])
    break
}

if ($optHosts.Count -eq 0 -or $cmdTokens.Count -eq 0) { Show-Usage; exit 2 }

# UNC egress controls. A UNC -c source, @file, or -w makes the PATCH SERVER
# authenticate out to an attacker-named SMB share (NTLM coercion / hash
# capture); a UNC -r makes the TARGET's session account (SYSTEM machine
# account under -s, the -u account otherwise) authenticate out and write
# .bat/.out to a third-party share. Every test goes through Test-PwlUncPath,
# which normalizes slashes first, so the forward-slash UNC forms Windows also
# accepts (//server/share) are refused too. UNC -r is refused on ALL paths,
# with or without -s (an -s-only gate would leave the same egress shape open
# for the non-SYSTEM case). Refuse all of these unless -allowunc is explicit.
# (@file is checked inline above; -pfile is refused UNCONDITIONALLY in the
# credential block - a credential file is never fetched from a share.)
if (-not $optAllowUnc) {
    if ($optWorkDir -and (Test-PwlUncPath $optWorkDir)) {
        Write-StdErr (Scrub-PwlPassTokens "pwrshlexec: refusing UNC -w workdir '$optWorkDir' (patch-server SMB egress / NTLM coercion risk). Re-run with -allowunc or use a local path.")
        Write-PwlEvent 199 ('refused UNC -w workdir: ' + $optWorkDir) 'Error'
        exit 2
    }
    if ($optCopy -and $cmdTokens.Count -gt 0 -and (Test-PwlUncPath ([string]$cmdTokens[0]))) {
        Write-StdErr (Scrub-PwlPassTokens "pwrshlexec: refusing UNC -c source '$($cmdTokens[0])' (patch-server SMB egress / NTLM coercion risk). Re-run with -allowunc or use a local path.")
        Write-PwlEvent 199 ('refused UNC -c source: ' + $cmdTokens[0]) 'Error'
        exit 2
    }
    if (Test-PwlUncPath $optRemoteDir) {
        Write-StdErr (Scrub-PwlPassTokens "pwrshlexec: refusing UNC remote dir '$optRemoteDir' (target-side SMB egress: the session account would authenticate out and .bat/.out would land on a third-party share - NTLM coercion risk). Re-run with -allowunc or use a local path.")
        Write-PwlEvent 199 ('refused UNC remote dir: ' + $optRemoteDir) 'Error'
        exit 2
    }
}

# ---------------------------------------------------------------------------
# Credential + session options
# ---------------------------------------------------------------------------
$cred = $null
# Credential input hierarchy, most secure first:
#   -pfile <path>  >  the password env var  >  -p <pass>  >  interactive prompt.
# -p leaves the password on the command line (visible to 4688/Sysmon/BatchPatch
# job store/history); -pfile and the password env var keep it off the command
# line, so they take precedence over -p.
$plainPass = $null
if ($optPassFile) {
    # A credential file is NEVER fetched from a UNC share - unconditionally,
    # even with -allowunc. The read itself would be an ungated patch-server SMB
    # auth-out, and the file's contents would become the password presented to
    # every target. Checked BEFORE Test-Path so no SMB request is even made.
    if (Test-PwlUncPath $optPassFile) {
        Write-StdErr (Scrub-PwlPassTokens "pwrshlexec: refusing -pfile UNC path '$optPassFile' (credential files are never read from a remote share - even with -allowunc; use a local file).")
        Write-PwlEvent 199 ('refused UNC -pfile: ' + $optPassFile) 'Error'
        exit 2
    }
    if (-not (Test-Path -LiteralPath $optPassFile -PathType Leaf)) {
        Write-StdErr (Scrub-PwlPassTokens "pwrshlexec: -pfile password file not found: $optPassFile")
        Write-PwlEvent 199 ('-pfile password file not found: ' + $optPassFile) 'Error'
        exit 2
    }
    # The password file must not be world-writable - any local user could
    # otherwise swap the password before we read it.
    $wwVerdict = Test-PwlPfileWorldWritable $optPassFile
    if ($wwVerdict -eq 'world-writable') {
        Write-StdErr (Scrub-PwlPassTokens "pwrshlexec: refusing -pfile '$optPassFile' (the password file is world-writable; any local user could replace the password). Fix its ACL (SYSTEM + Administrators + your account only) or use PWRSHLEXEC_PASS instead.")
        Write-PwlEvent 199 ('refused world-writable -pfile: ' + $optPassFile) 'Error'
        exit 2
    }
    if ($wwVerdict -eq 'unavailable') {
        Write-PwlTrace 'config' ('-pfile ACL check unavailable on this platform (no Get-Acl); proceeding')
    }
    # Raw password bytes -> string; one trailing CRLF/LF/CR is ignored.
    $plainPass = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($optPassFile))
    $plainPass = $plainPass.TrimEnd("`n", "`r")
    $script:CredSource = '-pfile'
} elseif ($env:PWRSHLEXEC_PASS) {
    $plainPass = $env:PWRSHLEXEC_PASS
    $script:CredSource = 'PWRSHLEXEC_PASS'
} elseif ($optPass) {
    $plainPass = $optPass
    $script:CredSource = '-p'
}

if ($optUser) {
    if ($plainPass) {
        $sec = ConvertTo-SecureString $plainPass -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential($optUser, $sec)
    } elseif ($optPrompt) {
        # -prompt was passed EXPLICITLY - but a prompt under REDIRECTED stdin
        # (headless: BatchPatch jobs, CI, `pwsh -File` with stdin at EOF)
        # EXITS 0 AT THE PROMPT: a silent no-op that automation reads as job
        # success. Refuse instead. The prompt exists for humans at an
        # interactive console only.
        if ([Console]::IsInputRedirected) {
            Write-StdErr (Scrub-PwlPassTokens 'pwrshlexec: -prompt requires an interactive console but stdin is redirected (headless). A prompt here would exit silently at EOF - supply -pfile, PWRSHLEXEC_PASS or -p instead.')
            Write-PwlEvent 199 '-prompt with redirected stdin: refused (headless; no prompt shown)' 'Error'
            exit 2
        }
        Write-Warning '-u given without a password (-pfile / PWRSHLEXEC_PASS / -p): prompting interactively (-prompt).'
        $cred = Get-Credential -UserName $optUser -Message 'pwrshlexec credential'
        $script:CredSource = 'prompt'
    } else {
        # NEVER call Get-Credential without the explicit -prompt flag.
        # Headless callers (BatchPatch = this tool's real caller) read rc 0
        # at the prompt as job success (silent no-op). Actionable refusal
        # instead - the rc-0 class is gone on every platform (Linux pwsh
        # exits 0 at the prompt; Windows interactive would block/hang).
        Write-StdErr (Scrub-PwlPassTokens 'pwrshlexec: no password source for -u; use -pfile / PWRSHLEXEC_PASS / -p or interactive -prompt. (-prompt is for humans at an interactive console only - never use it in BatchPatch jobs.)')
        Write-PwlEvent 199 '-u without a password source and without -prompt: refused (no interactive prompt in headless context)' 'Error'
        exit 2
    }
} elseif ($plainPass) {
    Write-Warning 'a password (-pfile / PWRSHLEXEC_PASS / -p) was given without -u; ignoring it.'
}
# Record the credential SOURCE (never the secret) and make sure the actual
# value joins the mask list before the plaintext copies are zeroed.
if ($plainPass -and $script:PwlSecrets -notcontains $plainPass) { $script:PwlSecrets += $plainPass }
Write-PwlTrace 'config' ('credential-source=' + $script:CredSource)
Write-PwlEvent 160 ('config credential-source=' + $script:CredSource + ' debug-trace=' + $(if ($script:DebugTraceOn) { 'enabled' } else { 'disabled' }))
# The trace-on event 160 line + the 'Debug trace: <path>' notice fire at the
# gate decision (Initialize-PwlDebugTrace), so they are unconditional and
# precede any trace write - nothing to do here.
# Memory hygiene: zero every plaintext copy once the PSCredential is built.
$plainPass = $null
$script:optPass = $null
$optPass = $null

$opMs   = [Math]::Max(30, $optTimeout) * 1000   # New-PSSessionOption timeouts are Int32 MILLISECONDS (doc-verified for 5.1)
function New-PwlSessionOption {
    # -OpenTimeout/-OperationTimeout/-IdleTimeout are documented on Windows
    # PowerShell 5.1; defensively fall back to defaults where unavailable
    # (e.g. non-Windows test stubs) rather than hard-fail.
    param([switch]$SkipChecks)
    # IdleTimeout: under -d a quiet child must not get the session torn down
    # mid-run, so detach runs get a generous idle window.
    $idleMs = $opMs
    if ($optDetach) { $idleMs = 6 * 60 * 60 * 1000 }   # 6 hours
    try {
        $sp = @{ OperationTimeout = $opMs; IdleTimeout = $idleMs; OpenTimeout = 30000 }
        if ($SkipChecks) { $sp['SkipCACheck'] = $true; $sp['SkipCNCheck'] = $true }
        Write-PwlTrace 'session' ('options OperationTimeout=' + $opMs + 'ms IdleTimeout=' + $idleMs + 'ms OpenTimeout=30000ms skip-cert-checks=' + [bool]$SkipChecks)
        return (New-PSSessionOption @sp)
    } catch {
        Write-Warning 'New-PSSessionOption timeout parameters unavailable; using defaults.'
        Write-PwlEvent 190 ('New-PSSessionOption timeout parameters unavailable; using defaults') 'Warning'
        try {
            if ($SkipChecks) { return (New-PSSessionOption -SkipCACheck -SkipCNCheck) }
            return (New-PSSessionOption)
        } catch { return $null }
    }
}
# HTTPS session option: STRICT certificate validation by default.
# -insecuressl is an explicit, loudly-warned opt-in to the relaxed behaviour
# (SkipCACheck/SkipCNCheck) - lab/testing against test certs only.
if ($optInsecureSsl) {
    Write-Warning 'WARNING: -insecuressl disables TLS certificate validation (CA + CN checks). This removes server authentication and enables MITM on 5986; use only for lab/testing against test certificates.'
    $sessOptHttps = New-PwlSessionOption -SkipChecks
} else {
    $sessOptHttps = New-PwlSessionOption
}
$sessOptHttp = New-PwlSessionOption

function New-PwlSession {
    # Transport logic: try WinRM HTTPS (5986) with -UseSSL first, fall back to
    # HTTP 5985. Kerberos/NTLM is negotiated by WinRM itself
    # (explicit -Credential forces NTLM/Kerberos to that account; otherwise
    # the caller's identity is used). -ErrorAction Stop inside try/catch makes
    # the fallback deterministic; callers catch and continue per-host.
    param([string]$Comp, [System.Management.Automation.PSCredential]$Credential, [string]$Mode)
    $errHttps = $null
    $script:LastTransport = $null   # recorded so the caller can report the negotiated transport honestly
    if ($Mode -eq 'auto' -or $Mode -eq 'https') {
        Write-PwlTrace 'transport' ($Comp + ': attempt HTTPS 5986 (mode=' + $Mode + ')')
        try {
            $sp = @{ ComputerName = $Comp; SessionOption = $sessOptHttps; ErrorAction = 'Stop' }
            if ($Credential) { $sp['Credential'] = $Credential }
            $s = New-PSSession @sp -UseSSL
            $script:LastTransport = 'https'
            Write-PwlTrace 'transport' ($Comp + ': HTTPS 5986 OK')
            return $s
        } catch { $errHttps = $_; Write-PwlTrace 'transport' ($Comp + ': HTTPS 5986 FAILED: ' + $_.Exception.Message); if ($Mode -eq 'https') { throw } }
    }
    Write-PwlTrace 'transport' ($Comp + ': attempt HTTP 5985')
    try {
        $sp = @{ ComputerName = $Comp; SessionOption = $sessOptHttp; ErrorAction = 'Stop' }
        if ($Credential) { $sp['Credential'] = $Credential }
        $s = New-PSSession @sp
        $script:LastTransport = 'http'
        Write-PwlTrace 'transport' ($Comp + ': HTTP 5985 OK')
        return $s
    } catch {
        # Enrich the error with a WSMan reachability probe (best effort).
        $probe = 'unknown'
        try { $probe = (Test-WSMan -ComputerName $Comp -ErrorAction Stop).Product } catch { $probe = 'unreachable' }
        $msg = "Cannot open WinRM session to $Comp (WSMan probe: $probe)."
        if ($errHttps) { $msg += " HTTPS attempt failed: $($errHttps.Exception.Message)" }
        $msg += " HTTP attempt failed: $($_.Exception.Message)"
        Write-PwlTrace 'transport' ($Comp + ': HTTP 5985 FAILED: ' + $_.Exception.Message) 'ERROR'
        throw $msg
    }
}

# ---------------------------------------------------------------------------
# Remote worker scriptblock. Streams child stdout/stderr live by tailing the
# redirect files over the session pipeline, and ends with a marker object
# carrying the child exit code.
# ---------------------------------------------------------------------------
$worker = {
    param($Exe, $ArgList, $Priority, $WorkDir, $AsSystem, $OutDir, $Tag, $TaskName, $BatchText, $TimeoutSec)

    function Read-Tail {
        # Incremental read tolerating the writer's exclusive-open patterns.
        param([string]$Path, [long]$Pos)
        if (-not (Test-Path -LiteralPath $Path)) { return , @('', $Pos) }
        $fs = $null; $txt = ''
        try {
            $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            if ($fs.Length -gt $Pos) {
                [void]$fs.Seek($Pos, [System.IO.SeekOrigin]::Begin)
                $len = [int][Math]::Min($fs.Length - $Pos, 1048576)
                $buf = New-Object byte[] $len
                $got = $fs.Read($buf, 0, $len)
                if ($got -gt 0) { $txt = [System.Text.Encoding]::UTF8.GetString($buf, 0, $got) }
                $Pos = $fs.Position
            }
        } catch { } finally { if ($fs) { $fs.Dispose() } }
        , @($txt, $Pos)
    }

    $carry = New-Object System.Text.StringBuilder
    function Emit-Text {
        # Split complete lines only; hold a trailing partial line in $carry.
        param([string]$Data)
        if (-not $Data) { return }
        $all = $carry.ToString() + $Data
        $cut = $all.LastIndexOf("`n")
        if ($cut -lt 0) { [void]$carry.Clear(); [void]$carry.Append($all); return }
        [void]$carry.Clear()
        [void]$carry.Append($all.Substring($cut + 1))
        $complete = $all.Substring(0, $cut + 1)
        $partsArr = $complete -split "`r`n|`n|`r"
        # -split leaves a trailing empty element when input ends with a
        # newline; drop it so we never emit phantom blank lines.
        if ($partsArr.Count -gt 0 -and $partsArr[$partsArr.Count - 1] -eq '') {
            $partsArr = $partsArr[0..($partsArr.Count - 2)]
        }
        foreach ($ln in $partsArr) { Write-Output $ln }
    }

    $outFile = $null; $errFile = $null; $posOut = 0; $posErr = 0
    $code = $null
    try {
        if ($AsSystem) {
            # ---------------- SYSTEM path: native Task Scheduler ----------------
            # NO Windows service is created. We register a one-shot task running
            # as SYSTEM whose action is cmd.exe executing a generated .bat that
            # redirects the payload's output to a file we tail through this
            # session. Failure still unregisters the task (finally below).
            $outFile = Join-Path $OutDir ('pwl-' + $Tag + '.out')
            $bat     = Join-Path $OutDir ('pwl-' + $Tag + '.bat')
            $errFile = $outFile   # .bat merges 2>&1 into $outFile

            # OEM is the code page cmd.exe actually reads a .bat in;
            # ASCII mangles any non-ASCII byte in the args/exe path to '?'.
            Set-Content -LiteralPath $bat -Value $BatchText -Encoding OEM -Force

            $actSp = @{ Execute = 'cmd.exe'; Argument = ('/c "' + $bat + '"') }
            if ($WorkDir) { $actSp['WorkingDirectory'] = $WorkDir }
            $action = New-ScheduledTaskAction @actSp
            $ts = New-TimeSpan -Seconds $TimeoutSec
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit $ts
            Register-ScheduledTask -TaskName $TaskName -Action $action -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
            Start-ScheduledTask -TaskName $TaskName

            $deadline = (Get-Date).AddSeconds($TimeoutSec + 60)
            Start-Sleep -Milliseconds 800
            while ($true) {
                $st = $null
                try { $st = (Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop).State } catch { break }
                if ($st -ne 'Running') { break }
                $r = Read-Tail -Path $outFile -Pos $posOut; $posOut = [long]$r[1]
                Emit-Text ([string]$r[0])
                if ((Get-Date) -gt $deadline) {
                    Write-Output "pwl: scheduled task '$TaskName' exceeded timeout; unregistering."
                    try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
                    break
                }
                Start-Sleep -Milliseconds 400
            }
            $r = Read-Tail -Path $outFile -Pos $posOut; $posOut = [long]$r[1]
            Emit-Text ([string]$r[0])
            # Flush the trailing partial line: without it, a payload whose output
            # does not end with a newline loses its last line on -s runs.
            if ($carry.Length -gt 0) { Write-Output $carry.ToString(); [void]$carry.Clear() }
            $info = $null
            try { $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop } catch { }
            if ($null -ne $info) {
                $code = [int]$info.LastTaskResult
                if ($code -eq 267009) { $code = 0 }   # 0x41301 TASK_STATE_RUNNING seen at a racy read
            } else { $code = 0 }
        }
        else {
            # ---------------- Non-SYSTEM path ----------------
            # Start-Process under the WinRM-connected user, redirecting both
            # streams to files in the fixed pwrshlexec work dir (created by the
            # caller), tailed live here.
            $outFile = Join-Path $OutDir ('pwl-' + $Tag + '.out')
            $errFile = Join-Path $OutDir ('pwl-' + $Tag + '.err')
            # Start-Process -ArgumentList re-parses its argument string
            # internally: array elements containing spaces MUST be quoted
            # with CommandLineToArgv rules or they are split on the target
            # (verified empirically; same trap on Windows and Linux pwsh).
            $argStr = $null
            if ($ArgList -and @($ArgList).Count -gt 0) {
                $parts = @( $ArgList | ForEach-Object {
                    $s = [string]$_
                    # Quote when the arg holds whitespace (space OR tab) or a
                    # double quote - a char loop over the same character class
                    # the old check used - or is empty (empty args are quoted
                    # too so they survive as one empty argv).
                    $needsQuote = ($s -eq '')
                    if (-not $needsQuote) {
                        foreach ($ch in $s.ToCharArray()) {
                            if ($ch -eq '"' -or [char]::IsWhiteSpace($ch)) { $needsQuote = $true; break }
                        }
                    }
                    if ($needsQuote) {
                        # Canonical CommandLineToArgv escaping, inlined because this
                        # scriptblock runs on the REMOTE side and cannot call a local
                        # function. Inverse of the Win32 parser: a run of n backslashes
                        # before a quote becomes 2n+1 backslashes + " (the parser reads
                        # that as n backslashes + a literal "); a trailing backslash run
                        # is doubled (2n) because our closing quote follows; any other
                        # run stays literal; a bare quote becomes \". Empty args are
                        # quoted too so they survive as one empty argv.
                        $sb = New-Object System.Text.StringBuilder
                        $L = $s.Length; $k = 0
                        while ($k -lt $L) {
                            $ch = $s[$k]
                            if ($ch -eq '\') {
                                $bs = 0
                                while ($k -lt $L -and $s[$k] -eq '\') { $bs++; $k++ }
                                if ($k -lt $L -and $s[$k] -eq '"') {
                                    $rep = '\' * ($bs * 2 + 1)
                                    [void]$sb.Append($rep); [void]$sb.Append('"'); $k++
                                } elseif ($k -eq $L) {
                                    $rep = '\' * ($bs * 2)
                                    [void]$sb.Append($rep)
                                } else {
                                    $rep = '\' * $bs
                                    [void]$sb.Append($rep)
                                }
                            } elseif ($ch -eq '"') {
                                [void]$sb.Append('\"'); $k++
                            } else {
                                [void]$sb.Append([string]$ch); $k++
                            }
                        }
                        '"' + $sb.ToString() + '"'
                    } else { $s }
                } )
                $argStr = $parts -join ' '
            }
            $sp = @{
                FilePath             = $Exe
                NoNewWindow          = $true
                PassThru             = $true
                RedirectStandardOutput = $outFile
                RedirectStandardError  = $errFile
                ErrorAction          = 'Stop'
            }
            if ($argStr) { $sp['ArgumentList'] = $argStr }
            if ($WorkDir)  { $sp['WorkingDirectory'] = $WorkDir }
            if ($Priority) { $sp['PriorityClass'] = $Priority }
            $p = Start-Process @sp

            $deadline = (Get-Date).AddSeconds($TimeoutSec + 60)
            while ($true) {
                $exited = $true
                try { $exited = $p.HasExited } catch { $exited = $true }
                if ($exited) { break }
                $r = Read-Tail -Path $outFile -Pos $posOut; $posOut = [long]$r[1]
                Emit-Text ([string]$r[0])
                $r = Read-Tail -Path $errFile -Pos $posErr; $posErr = [long]$r[1]
                Emit-Text ([string]$r[0])
                if ((Get-Date) -gt $deadline) {
                    Write-Output 'pwl: child process exceeded timeout; killing.'
                    try { $p.Kill() } catch { }
                    break
                }
                Start-Sleep -Milliseconds 400
            }
            Start-Sleep -Milliseconds 200
            $r = Read-Tail -Path $outFile -Pos $posOut; $posOut = [long]$r[1]
            Emit-Text ([string]$r[0])
            $r = Read-Tail -Path $errFile -Pos $posErr; $posErr = [long]$r[1]
            Emit-Text ([string]$r[0])
            if ($carry.Length -gt 0) { Write-Output $carry.ToString(); [void]$carry.Clear() }
            $code = $null
            try { $code = $p.ExitCode } catch { }
            if ($null -eq $code) { $code = 0 }
        }
    }
    catch {
        Write-Output ("pwl: remote execution error: " + $_.Exception.Message)
        if ($null -eq $code) { $code = -1 }
    }
    finally {
        if ($AsSystem) {
            # Always tear the task down, even on failure.
            try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
        }
        foreach ($f in @($outFile, $errFile)) {
            if ($f) { try { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } catch { } }
        }
        if ($AsSystem) {
            try { Remove-Item -LiteralPath (Join-Path $OutDir ('pwl-' + $Tag + '.bat')) -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    Write-Output (New-Object psobject -Property @{ '__PwlExit' = [int]$code })
}

# ---------------------------------------------------------------------------
# Per-host orchestration
# ---------------------------------------------------------------------------
function Resolve-LocalFile {
    param([string]$Path, [string]$Base)
    if ([System.IO.Path]::IsPathRooted($Path)) { $cand = $Path }
    elseif ($Base) { $cand = Join-Path $Base $Path }
    else { $cand = $Path }
    if (Test-Path -LiteralPath $cand -PathType Leaf) { return (Resolve-Path -LiteralPath $cand).Path }
    return $null
}

function ConvertTo-CmdBatArg {
    # cmd.exe-safe quoting for one argument in a generated .bat. In cmd, a
    # double-quoted string inerts the metacharacters & | < > ^ ( ) (it does NOT
    # inert % or !, which batch semantics expand - documented caveat). So: double any
    # embedded quote, and wrap the arg in quotes when it holds whitespace (space OR
    # tab - cmd.exe splits on both) or a cmd metacharacter. Whitespace-only args (a
    # bare space or tab) are quoted too, so they survive as one arg instead of
    # vanishing on the bat line. Newlines/CR are REJECTED: a literal newline would
    # split the bat line into a second command executed as SYSTEM.
    param([string]$s)
    if ($null -eq $s) { return '""' }
    if ($s.IndexOf([char]13) -ge 0 -or $s.IndexOf([char]10) -ge 0) {
        throw 'refusing to build a .bat: an argument contains a newline or CR; a newline would split the command line into a second SYSTEM command.'
    }
    # Quote when the arg holds whitespace (space OR tab) or a cmd
    # metacharacter (& | ^ < > ( ) ") - a char loop over the same character
    # class the old check used. Double any embedded quote with a literal
    # .Replace (not a pattern) and wrap in quotes.
    $needsQuote = $false
    foreach ($ch in $s.ToCharArray()) {
        if ([char]::IsWhiteSpace($ch) -or '&|^<>()"'.IndexOf($ch) -ge 0) { $needsQuote = $true; break }
    }
    if ($needsQuote) {
        return '"' + $s.Replace('"', '""') + '"'
    }
    return $s
}

function Invoke-PwlOnHost {
    # Runs the command on one already-open session. Returns the exit code.
    param([System.Management.Automation.Runspaces.PSSession]$Session, [string]$Comp,
          [string]$ExeTok, [string[]]$ArgTokArr)

    $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $remoteExe = $ExeTok
    $localCopy = $null
    $remoteCopyPath = $null

    # Fixed work dir: it must exist AND be locked down to SYSTEM + Administrators.
    # ACL reality: the C:\ProgramData ROOT grants BUILTIN\Users Read & Execute
    # only - no create - so a low-privileged local user cannot pre-create the
    # default dir, and once the admin -u account creates C:\ProgramData\pwrshlexec
    # the inherited Users:RX still cannot write into it. We nonetheless strip
    # inheritance and grant ONLY SYSTEM (S-1-5-18) + Administrators (S-1-5-32-544)
    # so the dir can never be raced (the race: swap the .bat / -c payload, or
    # forge the .out).
    # The existing-dir check is a trusted-SID ALLOWLIST, not a blocklist of
    # specific known groups: an Allow write ACE to ANY SID outside
    # {SYSTEM, Administrators} - Domain Users (every domain user is a member),
    # INTERACTIVE, Power Users, CREATOR OWNER, the operator's own user SID,
    # custom groups - fails the run CLOSED (event 155 + host abort) instead of
    # running out of a dir that can be raced. The check runs on the create path
    # too, after hardening, so it always reflects the DACL that will be used.
    # The remote block RETURNS a status hashtable instead of throwing, so the
    # caller can log event 155 (acl) before aborting the host; the fail-closed
    # behaviour (throw -> host abort -> error 53) is unchanged.
    $aclStatus = $null
    try {
        $aclStatus = Invoke-Command -Session $Session -ErrorAction Stop -ScriptBlock {
            param($d)
            # Write-capable bits ONLY. Deliberately excludes the Modify composite:
            # Modify bundles read bits, so testing against it would false-positive a
            # read-only Users:RX ACL and fail closed on a perfectly safe dir.
            $F = [System.Security.AccessControl.FileSystemRights]
            $writeBits = 0
            $bitNames = @('CreateFiles','AppendData','WriteAttributes','WriteExtendedAttributes','Delete','DeleteSubdirectoriesAndFiles','ChangePermissions','TakeOwnership')
            foreach ($bn in $bitNames) { $writeBits = $writeBits -bor [int][System.Enum]::Parse($F, $bn) }
            # The ONLY trusted principals. Any Allow write ACE naming any other
            # SID is refused.
            $allowSids = @('S-1-5-18', 'S-1-5-32-544')   # SYSTEM, Administrators
            $existed = Test-Path -LiteralPath $d
            if (-not $existed) {
                # -ErrorAction Stop: a failing create must not fall through
                # silently into the harden step on someone else's dir.
                New-Item -ItemType Directory -Path $d -ErrorAction Stop | Out-Null
                # Exact ACL, applied immediately at creation: strip inheritance, then
                # grant SYSTEM + Administrators full control (with child inheritance).
                $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
                & $icacls $d /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    return @{ status = 'icacls-failed'; dir = $d; detail = ('icacls exit ' + $LASTEXITCODE); sid = '' }
                }
            }
            # Allowlist check against the DACL that will actually be used (on the
            # create path this runs AFTER hardening). Fail closed on any Allow
            # write ACE outside the trusted set.
            $acl = Get-Acl -LiteralPath $d
            foreach ($rule in $acl.Access) {
                if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                if ($allowSids -contains $rule.SecurityIdentifier.Value) { continue }
                if ((([int]$rule.FileSystemRights) -band $writeBits) -ne 0) {
                    return @{ status = 'refused-loose'; dir = $d; detail = 'Allow write ACE to a SID outside the trusted set (SYSTEM + Administrators only)'; sid = $rule.SecurityIdentifier.Value }
                }
            }
            if ($existed) {
                return @{ status = 'exists-ok'; dir = $d; detail = 'existing dir; DACL allowlist-clean (write ACEs only to SYSTEM + Administrators)'; sid = '' }
            }
            return @{ status = 'created-hardened'; dir = $d; detail = 'inheritance stripped; SYSTEM + Administrators full control; DACL allowlist-clean'; sid = '' }
        } -ArgumentList $optRemoteDir
    } catch {
        Write-PwlEvent 155 ('dir=' + $optRemoteDir + ' action=check-failed detail=' + $_.Exception.Message)
        Write-PwlTrace 'acl' ('host=' + $Comp + ' ACL check failed: ' + $_.Exception.Message) 'ERROR'
        throw
    }
    if ($aclStatus) {
        Write-PwlEvent 155 ('dir=' + $aclStatus.dir + ' action=' + $aclStatus.status + ' detail=' + $aclStatus.detail)
        Write-PwlTrace 'acl' ('host=' + $Comp + ' dir=' + $aclStatus.dir + ' action=' + $aclStatus.status)
        if ($aclStatus.status -eq 'refused-loose') {
            throw ("drop dir '$($aclStatus.dir)' has an Allow write ACE for SID $($aclStatus.sid) outside the trusted set (SYSTEM + Administrators only); refusing to run tasks out of it. Fix the ACL (SYSTEM + Administrators only) or point -r at a hardened dir.")
        }
        if ($aclStatus.status -eq 'icacls-failed') {
            throw ("could not lock down the ACL on '$($aclStatus.dir)' ($($aclStatus.detail)); refusing to run from an unhardened dir.")
        }
    }

    # Self-healing sweep: clear stale pwl-* residue from earlier crashed/killed
    # runs so the drop dir and Task Scheduler do not accumulate. Best-effort - a
    # sweep failure must never abort the run. Skips Running tasks and age-gates
    # files (24h) so a concurrent run on the same target is untouched. Logged to
    # stderr so it cannot pollute Invoke-PwlOnHost's exit-code return.
    try {
        $sweepLog = @(Invoke-Command -Session $Session -ErrorAction Stop -ScriptBlock {
            param($d)
            $sweptTasks = @()
            $sweptFiles = @()
            $cutoff = (Get-Date).AddHours(-24)
            try {
                Get-ScheduledTask -TaskName 'pwl-*' -ErrorAction Stop | ForEach-Object {
                    $tn = $_.TaskName
                    $state = $null
                    try { $state = $_.State } catch { }
                    if ($state -ne 'Running') {
                        Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
                        $sweptTasks += $tn
                    }
                }
            } catch { }
            try {
                Get-ChildItem -LiteralPath $d -Filter 'pwl-*' -File -ErrorAction Stop | ForEach-Object {
                    if ($_.LastWriteTime -lt $cutoff) {
                        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                        $sweptFiles += $_.Name
                    }
                }
            } catch { }
            if ($sweptTasks.Count -gt 0) { Write-Output ("swept stale scheduled task(s): " + ($sweptTasks -join ', ')) }
            if ($sweptFiles.Count -gt 0) { Write-Output ("swept stale file(s): " + ($sweptFiles -join ', ')) }
            # Machine-readable marker (parsed by the caller for event 150);
            # stripped from the stderr echo below.
            Write-Output ('pwl-sweep-counts:' + $sweptTasks.Count + ',' + $sweptFiles.Count)
        } -ArgumentList $optRemoteDir)
        $sweepCounts = $null
        foreach ($sl in $sweepLog) {
            if ($sl -is [string] -and $sl.StartsWith('pwl-sweep-counts:')) { $sweepCounts = $sl.Substring('pwl-sweep-counts:'.Length) }
            elseif ($sl) { Write-StdErr "pwl: $sl" }
        }
        if ($sweepCounts) {
            $scParts = $sweepCounts -split ','
            Write-PwlEvent 150 ('host=' + $Comp + ' stale-tasks-removed=' + $scParts[0] + ' stale-files-removed=' + $scParts[1])
            Write-PwlTrace 'cleanup' ('host=' + $Comp + ' sweep removed tasks=' + $scParts[0] + ' files=' + $scParts[1])
        }
    } catch {
        Write-Warning "pwl: stale-residue sweep on $Comp failed (continuing): $($_.Exception.Message)"
        Write-PwlEvent 190 ('stale-residue sweep on ' + $Comp + ' failed (continuing): ' + $_.Exception.Message) 'Warning'
    }

    if ($optCopy) {
        $local = Resolve-LocalFile -Path $ExeTok -Base $optWorkDir
        if (-not $local) { throw "with -c: local file not found: $ExeTok (workdir='$optWorkDir', cwd='$((Get-Location).Path)')" }
        $localCopy = $local
        $leaf = Split-Path $local -Leaf
        $remoteCopyPath = $optRemoteDir.TrimEnd('\') + '\' + 'pwl-' + $tag + '-' + $leaf
        $remoteExe = $remoteCopyPath
        # Copy-Item -ToSession rides the WinRM session (no ADMIN$ drive rebit
        # needed; see header comment). Destination is the fixed pwrshlexec work dir
        # (default C:\ProgramData\pwrshlexec, created above; override with -r).
        Copy-Item -ToSession $Session -Path $local -Destination $remoteCopyPath -Force -ErrorAction Stop
        # Event 110: what was copied, where it landed, its size, and the SHA256
        # of the payload (best-effort; never fatal).
        $copyBytes = -1; $copyHash = 'n/a'
        try { $copyBytes = [int](Get-Item -LiteralPath $local).Length } catch { }
        try { $copyHash = (Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash } catch { }
        Write-PwlEvent 110 ('host=' + $Comp + ' local=' + $local + ' -> remote=' + $remoteCopyPath + ' bytes=' + $copyBytes + ' sha256=' + $copyHash)
        Write-PwlTrace 'copy' ('host=' + $Comp + ' ' + $local + ' -> ' + $remoteCopyPath + ' bytes=' + $copyBytes + ' sha256=' + $copyHash)
        if ($script:Verbose2) { Write-Output "pwl -c: copied '$local' -> \\$Comp\$remoteCopyPath via WinRM (Copy-Item -ToSession)." }
    }

    $exe = $remoteExe
    $argList = @($ArgTokArr)

    if ($script:Verbose2) {
        # stdout-safe use of the sanitizer: the verbose echo is tool-composed
        # and may quote arg text, so it passes through PwlScrub too.
        Write-Output (PwlScrub "pwl -v: host=$Comp exe='$exe' args=[$($argList -join ' ')] priority=$(if ($optPriority) { $optPriority } else { 'default' }) system=$optSystem detach=$optDetach keep=$optKeep timeout=${optTimeout}s")
    }

    # Build SYSTEM .bat text: payload command line with merged redirection;
    # exit /b propagates the child exit code to the task's LastTaskResult.
    # Each argument is quoted for cmd.exe so spaces group and the
    # metacharacters & | < > ^ ( ) stay inert; newline/CR args are rejected.
    $argLine = ''
    if ($argList.Count -gt 0) {
        $quotedArgs = @( $argList | ForEach-Object { ConvertTo-CmdBatArg ([string]$_) } )
        $argLine = $quotedArgs -join ' '
    }
    $outForBat = $optRemoteDir.TrimEnd('\') + '\pwl-' + $tag + '.out'
    $payload = '"' + $exe + '"'
    if ($argLine) { $payload = $payload + ' ' + $argLine }
    $batchText = @(
        '@echo off'
        ($payload + ' > "' + $outForBat + '" 2>&1')
        'exit /b %ERRORLEVEL%'
    )

    $taskName = 'pwl-' + $tag
    $workerParams = @($exe, $argList, $optPriority, $optWorkDir, [bool]$optSystem,
                      $optRemoteDir, $tag, $taskName, $batchText, [int]$optTimeout)

    # Events 130/120 + the scrubbed task action/argument trace. These are
    # logged at the dispatch point: the REMOTE worker performs the actual task
    # registration/unregistration; the local entries record what was dispatched
    # (the event log lives on the patch server, where elevation exists).
    Write-PwlEvent 130 ('host=' + $Comp + ' exe=' + $exe + ' args=' + ($argList -join ' ') + ' priority=' + $(if ($optPriority) { $optPriority } else { 'default' }) + ' workdir=' + $(if ($optWorkDir) { $optWorkDir } else { '(default)' }))
    if ($optSystem) {
        Write-PwlEvent 120 ('host=' + $Comp + ' task=' + $taskName + ' SYSTEM=yes')
    } else {
        Write-PwlEvent 120 ('host=' + $Comp + ' task=(none) SYSTEM=no (no scheduled task; direct Start-Process)')
    }
    $batPath = $optRemoteDir.TrimEnd('\') + '\' + 'pwl-' + $tag + '.bat'
    Write-PwlTrace 'task' ('host=' + $Comp + ' task=' + $taskName + ' SYSTEM=' + [bool]$optSystem + ' action: cmd.exe /c "' + $batPath + '" argument payload=' + $payload)

    $exitCode = $null
    try {
        if ($optDetach) {
            # -d: fire and forget. The child (Start-Process grandchild or
            # scheduled task) outlives the session; we keep the job object
            # until script end so it is not force-killed immediately.
            $job = Invoke-Command -Session $Session -ScriptBlock $worker -ArgumentList $workerParams -AsJob
            $script:DetachJobs += $job
            Write-Output "\\$Comp : command launched (detached via -d); not waiting for exit."
            if ($optSystem) {
                Write-PwlEvent 121 ('host=' + $Comp + ' task=' + $taskName + ' cleanup-reason=deferred (-d detach): the worker finally unregisters the task when the child exits')
            }
            return 0
        }
        Invoke-Command -Session $Session -ScriptBlock $worker -ArgumentList $workerParams |
            ForEach-Object {
                if ($null -ne $_ -and $_.PSObject.Properties.Name -contains '__PwlExit') {
                    $exitCode = [int]$_.__PwlExit
                } else {
                    Write-Output $_
                }
            }
    }
    finally {
        if ($localCopy -and -not $optKeep -and $remoteCopyPath) {
            try { Invoke-Command -Session $Session -ScriptBlock { param($f) Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } -ArgumentList $remoteCopyPath -ErrorAction SilentlyContinue; Write-PwlTrace 'cleanup' ('host=' + $Comp + ' removed remote copy ' + $remoteCopyPath) } catch { }
        }
    }
    if ($null -eq $exitCode) { $exitCode = -1 }
    if ($optSystem) {
        Write-PwlEvent 121 ('host=' + $Comp + ' task=' + $taskName + ' cleanup-reason=worker-finally: task unregistered after run (exit=' + $exitCode + ')')
    }
    Write-PwlTrace 'exit' ('host=' + $Comp + ' exit-code-captured=' + $exitCode)
    return $exitCode
}

$script:DetachJobs = @()

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
# Command parsing: first bare token is the (possibly copied) program, the
# rest are its arguments. With -c the first bare token is the LOCAL file to
# copy (psexec semantics: -c copies the specified program).
$cmdExeTok = $cmdTokens[0]
$cmdArgToks = @()
if ($cmdTokens.Count -gt 1) { $cmdArgToks = @($cmdTokens[1..($cmdTokens.Count - 1)]) }

if ($script:Banner) { Write-Output $script:BannerText }
# '@file' comment-line skip count - echoed under -v. Deferred to HERE because
# the parse loop may not have seen -v yet when the @file was read.
if ($script:Verbose2 -and $script:AtFileCommentSkips -gt 0) {
    Write-Output ("pwl @hosts: skipped " + $script:AtFileCommentSkips + " comment line(s) ('#' - documented extension; psexec hosts files have no comment syntax).")
}
# Event 100: launch record (version, calling identity, machine, host count,
# sanitized flag list - PwlScrub inside Write-PwlEvent masks the actual
# credential values and pass/pwd/secret/token patterns).
Write-PwlEvent 100 ('tool=v' + $script:Version + ' user=' + [Environment]::UserName + '@' + [Environment]::UserDomainName + ' machine=' + [Environment]::MachineName + ' hosts=' + $optHosts.Count + ' argv=' + ($toks -join ' '))

foreach ($comp in $optHosts) {
    # Interactive request: -i <n> cannot be served over WinRM. Message is
    # phrased in the tool's own name (BatchPatch compat: psexec-adjacent).
    if ($optInteract -is [int] -and $optInteract -ge 0) {
        Write-StdErr (PwlScrub (Scrub-PwlPassTokens "pwrshlexec could not launch $cmdExeTok on $comp : interactive sessions are not supported over WinRM; use -s or a scheduled task with /IT."))
        $script:OverallExit = 1
        continue
    }
    if ($script:Verbose2 -and $optInteract -eq $true) {
        Write-Output 'pwl -v: bare -i received; treated as a plain non-interactive run.'
    }

    Write-Output "Connecting to $comp..."
    # The -insecuressl opt-in carries a DEDICATED audit record: exactly one
    # event 190 + one trace line per host, at session-open. The flag relaxes
    # certificate validation (SkipCACheck/SkipCNCheck) on the HTTPS 5986
    # session option this host's connection is opened with; the event names
    # the host so a log reader can tie the weakening to the connection it
    # applies to.
    if ($optInsecureSsl) {
        Write-PwlTrace 'session' ('host=' + $comp + ' cert-validation=DISABLED-by-insecuressl (HTTPS SkipCACheck/SkipCNCheck)')
        Write-PwlEvent 190 ('cert validation disabled by -insecuressl for ' + $comp) 'Warning'
    }
    $sess = $null
    try {
        $sess = New-PwlSession -Comp $comp -Credential $cred -Mode $optSslMode
        # Transport honesty: say which transport actually carried the session.
        # 5985 gives NTLM integrity but NO confidentiality.
        if ($script:LastTransport -eq 'https') {
            Write-Output "\\$comp : connected via WinRM over HTTPS (5986)"
            Write-PwlEvent 101 ('host=' + $comp + ' transport=HTTPS5986')
        } else {
            Write-Output "\\$comp : connected via WinRM over HTTP (5985) - traffic not encrypted"
            Write-PwlEvent 101 ('host=' + $comp + ' transport=HTTP5985 (traffic not encrypted)')
        }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $rc = Invoke-PwlOnHost -Session $sess -Comp $comp -ExeTok $cmdExeTok -ArgTokArr $cmdArgToks
        $sw.Stop()
        Write-PwlEvent 140 ('host=' + $comp + ' exit-code=' + $rc + ' duration-sec=' + [Math]::Round($sw.Elapsed.TotalSeconds, 1))
        # Emit BOTH completion-line shapes per host. Line 1 is the documented
        # psexec shape "<command> exited on <host> with error code <n>."
        # (printed even for exit 0; command = exe BASENAME only, sanitized) so
        # BatchPatch-style parsers keyed on psexec transcripts match; line 2 is
        # our human-readable line, kept for continuity. These are RESULT lines,
        # not banners: -nobanner keeps both (documented in README).
        $exeLeaf = [string]$cmdExeTok
        $ixB = $exeLeaf.LastIndexOf([char]92)
        $ixS = $exeLeaf.LastIndexOf([char]47)
        if ($ixB -gt $ixS) { $exeLeaf = $exeLeaf.Substring($ixB + 1) } elseif ($ixS -ge 0) { $exeLeaf = $exeLeaf.Substring($ixS + 1) }
        Write-Output ((PwlScrub ($exeLeaf + ' exited on ' + $comp + ' with error code ' + $rc + '.')))
        Write-Output "Process exited on $comp with exit code $rc."
        if ($rc -ne 0 -and $script:OverallExit -eq 0) { $script:OverallExit = $rc }
    }
    catch {
        # Tool-level error for this host: names THIS tool. Honesty note: the
        # documented psexec completion shape is "<cmd> exited [on <host>] with
        # error code <n>." (emitted above on success); this error line is this
        # tool's own shape, not a psexec mirror. Continue with the remaining
        # hosts.
        Write-StdErr (Scrub-PwlPassTokens ("pwrshlexec exited with error 53: " + $_.Exception.Message))
        Write-PwlEvent 102 ('host=' + $comp + ' error=' + $_.Exception.Message) 'Warning'
        Write-PwlTrace 'error' ('host=' + $comp + ' ' + $_.Exception.Message + ' STACK: ' + $_.ScriptStackTrace) 'ERROR'
        $script:OverallExit = 53
    }
    finally {
        if ($sess) { Remove-PSSession $sess -ErrorAction SilentlyContinue }
    }
}

# Graceful teardown: let each detached worker FINISH so its remote finally
# (unregister task + delete .bat/.out) actually runs, then remove the job
# object. A hard "Start-Sleep 2; Remove-Job -Force" would tear the remote
# runspace down before the worker's finally runs, leaking the task and files.
# The worker is bounded by its own deadline (TimeoutSec + 60), so -d cannot
# hang the script past that; the Wait-Job bound is a belt-and-braces cap
# against a wedged worker.
if ($script:DetachJobs.Count -gt 0) {
    $waitSec = [Math]::Max(120, ($optTimeout + 120))
    foreach ($jb in $script:DetachJobs) {
        try { Wait-Job -Job $jb -Timeout $waitSec -ErrorAction SilentlyContinue | Out-Null } catch { }
        Write-PwlTrace 'cleanup' ('detached job ' + $jb.Id + ' finished; removing job object')
        try { Remove-Job -Job $jb -ErrorAction SilentlyContinue } catch { }
    }
}

exit $script:OverallExit
