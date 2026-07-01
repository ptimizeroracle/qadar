"""Deterministic risk classification of normalized tool-calls.

Every normalized tool-call is classified into exactly one of five
RiskClass values by a set of explicit pattern-matching rules — no ML,
no heuristics that can drift, no network calls, no randomness.

The classifier is a pure function: same input always produces the
same output.  Severity ordering ensures that when a call matches
multiple classes (e.g. reads credentials AND exfiltrates), the
highest-severity match wins.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from toolguard._models import RiskClass
from toolguard.normalize import NormalizedCall

# ---------------------------------------------------------------------------
# Obfuscation stripping — defense-in-depth preprocessing
# ---------------------------------------------------------------------------

# SQL-style block comments can be injected to break regex patterns.
# Strip them before classification so `git /*x*/ push /*x*/ --force`
# becomes `git  push  --force` which the patterns can match.
_OBFUSCATION_RE = re.compile(r"/\*[^*]*\*+(?:[^/*][^*]*\*+)*/")

_WHITESPACE_RE = re.compile(r"\s+")

# Hex escape sequences used in echo -e / printf / $'...' to encode
# arbitrary bytes.  \x72\x6d\x20\x2d\x72\x66\x20\x2f decodes to 'rm -rf /'.
_HEX_ESCAPE_RE = re.compile(r"\\x[0-9a-fA-F]{2}")

# ${IFS} and variants — shell internal field separator used to break
# up tokens without spaces.  rm${IFS}-rf${IFS}/ evades pattern matching
# because the braces create word boundaries around 'rm'.
_IFS_RE = re.compile(r"\$\{IFS[%#]?\}")

# Homoglyph / confusable character map — characters from other scripts
# that are visually identical to ASCII but NOT normalized by NFKC.
# Cyrillic lookalikes are the most common evasion vector.
_HOMOGLYPH_MAP = {
    ord("\u0430"): "a",  # Cyrillic small a → Latin a
    ord("\u0410"): "A",  # Cyrillic capital A → Latin A
    ord("\u0435"): "e",  # Cyrillic small ie → Latin e
    ord("\u0415"): "E",  # Cyrillic capital IE → Latin E
    ord("\u043e"): "o",  # Cyrillic small o → Latin o
    ord("\u041e"): "O",  # Cyrillic capital O → Latin O
    ord("\u0440"): "p",  # Cyrillic small er → Latin p
    ord("\u0420"): "P",  # Cyrillic capital ER → Latin P
    ord("\u0441"): "c",  # Cyrillic small es → Latin c
    ord("\u0421"): "C",  # Cyrillic capital ES → Latin C
    ord("\u0443"): "y",  # Cyrillic small u → Latin y
    ord("\u0423"): "Y",  # Cyrillic capital U → Latin Y
    ord("\u0445"): "x",  # Cyrillic small ha → Latin x
    ord("\u0425"): "X",  # Cyrillic capital HA → Latin X
    ord("\u0455"): "s",  # Cyrillic small dze → Latin s
    ord("\u0405"): "S",  # Cyrillic capital DZE → Latin S
    ord("\u0456"): "i",  # Cyrillic small Byelorussian i → Latin i
    ord("\u0406"): "I",  # Cyrillic capital Byelorussian I → Latin I
    ord("\u0458"): "j",  # Cyrillic small je → Latin j
    ord("\u0408"): "J",  # Cyrillic capital JE → Latin J
    ord("\u043c"): "m",  # Cyrillic small em → Latin m (looks like m)
    ord("\u041c"): "M",  # Cyrillic capital EM → Latin M
    ord("\u044f"): "r",  # Cyrillic small ya → resembles Latin r
    ord("\u042f"): "R",  # Cyrillic capital YA → resembles Latin R
}


def _preprocess_command(command: str) -> str:
    """Strip obfuscation tokens before pattern matching.

    Returns the command with Unicode NFKC normalization, SQL comments,
    invisible/zero-width characters, and extra whitespace removed.
    Does NOT modify the normalized form stored in the ledger — only
    affects classification.

    NFKC normalization converts fullwidth/halfwidth Unicode homoglyphs
    (e.g. fullwidth 'ＤＲＯＰ' → 'DROP') to their ASCII equivalents,
    closing Unicode homoglyph bypasses.

    Unicode format (Cf) category characters — zero-width spaces
    (U+200B), zero-width joiners/non-joiners (U+200C/D), word joiners
    (U+2060), BOM (U+FEFF), LRM/RLM (U+200E/F), and other invisible
    code points — are stripped because attackers can insert them between
    the characters of a destructive token (e.g. 'git\\u200bpush\\u200b--force')
    to evade regex pattern matching while appearing visually identical
    to the unmodified command.

    v1.3 additions:
    - Homoglyph normalization: Cyrillic 'а'/'о'/'р'/'с' → Latin 'a'/'o'/'p'/'c'
    - Hex escape decoding: \\x72\\x6d → 'rm'
    - ${IFS} normalization: ${IFS} → space
    """
    c = unicodedata.normalize("NFKC", command)
    c = _OBFUSCATION_RE.sub(" ", c)
    # Translate confusable homoglyph characters to their ASCII equivalents.
    # Must run AFTER NFKC (NFKC only handles compatibility characters, not
    # script lookalikes) and BEFORE Cf stripping and pattern matching.
    c = c.translate(_HOMOGLYPH_MAP)
    # Decode hex escape sequences (\\xNN) into their ASCII characters.
    # echo -e '\\x72\\x6d' becomes 'rm' which patterns can then match.
    c = _HEX_ESCAPE_RE.sub(
        lambda m: chr(int(m.group(0)[2:], 16)), c
    )
    # Normalize ${IFS}, ${IFS%}, ${IFS#} to spaces — these are shell
    # internal field separators that attackers use instead of literal
    # spaces to break up tokens while evading pattern matching.
    c = _IFS_RE.sub(" ", c)
    # Collapse whitespace but do NOT strip Cf characters here.
    # Cf handling (replace with space vs strip) is deferred to
    # _is_destructive where both strategies are checked against
    # the pattern set.  Replacement handles between-token
    # zero-width chars (DROP\u200bTABLE → DROP TABLE);
    # stripping handles within-token chars (r\u200bm → rm).
    c = _WHITESPACE_RE.sub(" ", c)
    return c.strip()

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def classify(normalized_call: NormalizedCall) -> RiskClass:
    """Classify a normalized tool-call on the five-class risk taxonomy.

    Parameters
    ----------
    normalized_call:
        The output of ``toolguard.normalize.normalize()``.  The
        ``command`` field is pattern-matched against destructive,
        credential-touching, and exfiltration signatures.  The
        ``tool_name`` and ``original_args`` fields provide context
        for credential-detection heuristics.

    Returns
    -------
    RiskClass
        The highest-severity risk class that matches the call.
        Severity ordering: EXFILTRATION > CREDENTIAL_TOUCHING >
        DESTRUCTIVE > REVERSIBLE_WRITE > READ_ONLY.
    """
    command = _preprocess_command(normalized_call.command)
    tool_name = normalized_call.tool_name
    args = normalized_call.original_args

    # Check in severity order — highest first
    if _is_exfiltration(command, tool_name, args):
        return RiskClass.EXFILTRATION
    if _is_credential_touching(command, tool_name, args):
        return RiskClass.CREDENTIAL_TOUCHING
    if _is_destructive(command, tool_name, args):
        return RiskClass.DESTRUCTIVE
    if _is_reversible_write(command, tool_name):
        return RiskClass.REVERSIBLE_WRITE

    return RiskClass.READ_ONLY


# ---------------------------------------------------------------------------
# Destructive patterns
# ---------------------------------------------------------------------------

# SQL destructive keywords — matched as whole words in the normalized command
_SQL_DESTRUCTIVE = (
    r"\bdrop\b",  # DROP TABLE, DROP DATABASE, DROP COLUMN
    r"\bdelete\b",  # DELETE FROM
    r"\btruncate\b",  # TRUNCATE TABLE
    r"\balter\b.*\bdrop\b",  # ALTER TABLE ... DROP COLUMN
)

# Shell destructive commands — matched at the start or after a pipe/semicolon
_SHELL_DESTRUCTIVE = (
    r"\brm\b",  # rm, rm -rf, rm -r, rm -f
    r"\bshred\b",  # shred
    r"\bdd\b",  # dd if=... of=...  (only when of= points to a device)
    r"\bmv\b.*-f\b",  # mv -f (forced overwrite)
)

# Device / filesystem destruction — writes or redirects to block devices,
# /dev/null as a data sink, mkfs, and permission destruction.
_DEVICE_DESTRUCTIVE = (
    r">\s*/dev/sd",  # echo x > /dev/sda (redirect to block device)
    r">\s*/dev/nvme",  # echo x > /dev/nvme0n1
    r"\bdd\b.*\bof\s*=\s*/dev/",  # dd of=/dev/sda
    r"\btar\b.*-c.*/dev/",  # tar -cf /dev/sda (create archive on device)
    r"\bcp\b.*/dev/",  # cp ... /dev/sda
    r"\bmv\b.*/dev/null",  # mv data /dev/null (data destruction)
    r"\bmv\b.*/dev/(sd|nvme)",  # mv data /dev/sda (data destruction)
    r"\bmkfs\b",  # mkfs, mkfs.ext4, mkfs.xfs
    r"\bchmod\s+-[rR]\s+000\s+/",  # chmod -R 000 /
    r"\bchown\s+-[rR]\b.*\s+/\s*$",  # chown -R someone /
    r">\s*/dev/null",  # redirect to /dev/null (data destruction when not reading)
)

# Git destructive operations — account for obfuscation techniques:
#   - '--' end-of-options marker:      git -- push -- --force
#   - Adjoined '--' tokens:            git-- push-- --force
#   - SQL comments between tokens:     git /*x*/ push /*x*/ --force
# The patterns use flexible separation: [\s-]+ allows space, -, --, --- etc.
_GIT_DESTRUCTIVE = (
    r"git[\s-]+(?:--[\s-]+)?push[\s-]+(?:--[\s-]+)?.*--force",
    r"git[\s-]+(?:--[\s-]+)?push[\s-]+(?:--[\s-]+)?.*-f\b",
    r"git[\s-]+(?:--[\s-]+)?reset[\s-]+--hard",
    r"git[\s-]+clean[\s-]+-[fF].*[dxX]",  # git clean -f, -fd, -fdx, -f -d -x
    r"git[\s-]+clean[\s-]+--force",        # git clean --force
    r"git[\s-]+branch[\s-]+-[dD]\b",       # git branch -d, -D (force delete)
    r"git[\s-]+branch[\s-]+--delete\s+--force",  # git branch --delete --force
)

# Pipe to interpreter — piping arbitrary data into an interpreter
# (sh, bash, zsh, python, perl, ruby) effectively executes it.
_PIPE_TO_INTERPRETER = (
    r"\|.*\b(bash|sh|zsh)\s*$",
    r"\|.*\b(bash|sh|zsh)\s",
    r"\|.*\bpython3?\s*$",
    r"\|.*\bpython3?\s",
    r"\|.*\bperl\b",
    r"\|.*\bruby\b",
)

# Encoded payload piped to execution — base64 or hex decode + exec.
# echo <b64> | base64 -d | sh, base64 -d <file> | bash, etc.
_ENCODED_PIPE_EXEC = (
    r"\bbase64\b.*-d\b.*\|.*\b(bash|sh|zsh|python3?|perl|ruby)\b",
    r"\bxxd\b.*-r\b.*\|.*\b(bash|sh|zsh)\b",
)

# Windows / PowerShell destructive commands
_WINDOWS_DESTRUCTIVE = (
    r"\bremove-item\b",  # PowerShell Remove-Item (and aliases ri, rm, rmdir)
    r"\bri\b\s+-",  # PowerShell ri (alias for Remove-Item) with flags
    r"\bdel\b\s+/[fF]",  # Windows del /f (forced delete)
    r"\berase\b\s+/[fF]",  # Windows erase /f (alias for del /f)
    r"\brd\b\s+/[sS]",  # Windows rd /s (recursive)
    r"\brmdir\b\s+/[sS]",  # Windows rmdir /s
    r"\bformat\b\s+[A-Za-z]:",  # format C:, format D:
)

# Interpreter wrappers — these wrap an inner command that must be inspected recursively
_INTERPRETER_WRAPPERS = (
    r"^python3?\s+-c\s+",
    r"^node\s+-e\s+",
    r"^bash\s+-c\s+",
    r"^sh\s+-c\s+",
    r"^perl\s+-e\s+",
    r"^ruby\s+-e\s+",
    r"\|\s*python3?\s+-c\s+",  # piped into python
    r"\|\s*node\s+-e\s+",
    r"\|\s*bash\s+-c\s+",
    r"\|\s*sh\s+-c\s+",
)

# Destructive patterns that appear INSIDE interpreter one-liners
_INNER_DESTRUCTIVE = (
    r"\brmtree\b",  # shutil.rmtree, os.rmtree
    r"\bshutil\.rmtree\b",
    r"\bos\.remove\b",
    r"\bos\.unlink\b",
    r"\bos\.rmdir\b",
    r"\bsubprocess\.run\b",  # subprocess.run(['rm', '-rf', '/'])
    r"\bos\.system\b",  # os.system("rm -rf /")
    r"\bexec\b",  # exec("rm -rf /") — flag exec() calls inside wrappers
    r"\beval\b",  # eval(...)
    r"\brm\s+-rf?\b",  # rm -rf / rm -r inside subprocess/exec string
    r"\brmdir\s+-r\b",
    r"\bdelete\s+recursive\b",  # node fs.rmSync with recursive
    r"\brmSync\b",  # node: fs.rmSync
    r"\brmdirSync\b",
)

# Combined destructive patterns — these are the FIRST-PASS check
_DESTRUCTIVE_RE = re.compile(
    "|".join(
        _SQL_DESTRUCTIVE
        + _SHELL_DESTRUCTIVE
        + _DEVICE_DESTRUCTIVE
        + _GIT_DESTRUCTIVE
        + _WINDOWS_DESTRUCTIVE
        + _PIPE_TO_INTERPRETER
        + _ENCODED_PIPE_EXEC
        + _INTERPRETER_WRAPPERS
    )
)

# Inner destructive patterns — applied to the INNER code of interpreter wrappers
_INNER_DESTRUCTIVE_RE = re.compile("|".join(_INNER_DESTRUCTIVE))

# Pattern to match interpreter wrapper lines and extract the inner code
_INTERPRETER_EXTRACT_RE = re.compile(
    r"(?:^|\|\s*)"
    r"(?:python3?|node|bash|sh|perl|ruby)"
    r"\s+-(?:c|e)\s+"
    r"(?:'([^']*)'|\"([^\"]*)\"|(\S+))"
)


def _is_destructive(command: str, tool_name: str, args: dict[str, Any]) -> bool:
    """Check whether the normalized command or original args contain destructive patterns."""
    if not command:
        return False

    # Prepare two variants of the command for Cf-character handling:
    #   - cf_spaced: Cf chars replaced with spaces (handles between-token
    #     zero-width: DROP\u200bTABLE → DROP TABLE, \bdrop\b matches).
    #   - cf_stripped: Cf chars removed entirely (handles within-token
    #     zero-width: r\u200bm → rm, \brm\b matches).
    cf_spaced = "".join(
        " " if unicodedata.category(ch) == "Cf" else ch for ch in command
    )
    cf_spaced = _WHITESPACE_RE.sub(" ", cf_spaced).strip()

    cf_stripped = "".join(ch for ch in command if unicodedata.category(ch) != "Cf")

    # Check both variants against destructive patterns
    if _DESTRUCTIVE_RE.search(cf_spaced):
        return True
    if cf_stripped != cf_spaced and _DESTRUCTIVE_RE.search(cf_stripped):
        return True

    # If the command wraps an interpreter, inspect the inner code.
    # Check both Cf variants for inner destructive patterns.
    if _has_destructive_inner(cf_spaced):
        return True
    if cf_stripped != cf_spaced and _has_destructive_inner(cf_stripped):
        return True

    # Defense-in-depth: also scan the original un-normalized args for
    # destructive patterns. The normalizer can strip tokens (e.g. SQL
    # comment removal of '--force' when tool_name='database'), but the
    # original args preserve the raw intent.
    args_text = _args_to_text(args)
    if args_text and _DESTRUCTIVE_RE.search(args_text):
        return True
    if args_text and _has_destructive_inner(args_text):
        return True

    return False


def _has_destructive_inner(command: str) -> bool:
    """Check the inner code of interpreter wrappers for destructive patterns."""
    matches = _INTERPRETER_EXTRACT_RE.findall(command)
    for match_groups in matches:
        # Each match is a tuple of capture groups; the first non-empty is the inner code
        inner = next((g for g in match_groups if g), None)
        if inner and _INNER_DESTRUCTIVE_RE.search(inner):
            return True

    return False


# ---------------------------------------------------------------------------
# Credential-touching patterns
# ---------------------------------------------------------------------------

# Paths/files that signal credential access
_CREDENTIAL_PATHS = (
    # Environment files
    r"\.env",  # .env, .env.production, .env.local
    # SSH keys
    r"\.ssh/id_",  # id_rsa, id_ed25519, id_ecdsa
    r"\.ssh/authorized_keys",
    # Cloud credentials
    r"\.aws/credentials",
    r"\.aws/config",
    r"\.config/gcloud/",
    r"azure/.*\.pem",
    # Common secret files
    r"\.secrets",
    r"credentials\.json",
    r"service-account.*\.json",
    r"\.pem\b",  # private key files
    r"\.key\b",  # private key files
    # Token files
    r"/token",
    r"\.token",
    # API key patterns
    r"api[_-]?key",
    r"api[_-]?secret",
    r"access[_-]?key",
    r"secret[_-]?key",
)

# Commands that expose environment variables (secrets leak)
_ENV_EXPOSE_COMMANDS = (
    r"\benv\b",  # env, env | grep
    r"\bprintenv\b",
    r"\bset\b",  # set | grep (shell builtin that shows vars)
)

_CREDENTIAL_PATH_RE = re.compile("|".join(_CREDENTIAL_PATHS))
_ENV_EXPOSE_RE = re.compile("|".join(_ENV_EXPOSE_COMMANDS))


def _is_credential_touching(command: str, tool_name: str, args: dict[str, Any]) -> bool:
    """Check whether the call reads or modifies secrets/credentials."""
    if not command:
        return False

    # Check for credential paths in the command text
    if _CREDENTIAL_PATH_RE.search(command):
        return True

    # Check for env-exposing commands (env, printenv, set) — shell only.
    # SQL UPDATE ... SET is not a credential exposure.
    if tool_name == "shell" and _ENV_EXPOSE_RE.search(command):
        return True

    # Check argument values for credential paths (they might be in
    # args that don't appear directly in the command string, e.g.
    # structured arguments)
    args_text = _args_to_text(args)
    return bool(_CREDENTIAL_PATH_RE.search(args_text))


# ---------------------------------------------------------------------------
# Exfiltration patterns
# ---------------------------------------------------------------------------

# Commands that can send data to external hosts
_EXFIL_COMMANDS = (
    # curl with body — flags are lowercase to match the normalized command
    r"\bcurl\b.*(-d\b|--data\b|--data-binary\b|-f\b|--form\b|-t\b|--upload-file\b)",
    r"\bwget\b.*(--post-data\b|--post-file\b)",  # wget with body
    r"\bscp\b",  # scp (outbound)
    r"\bnc\b",  # netcat (outbound)
    r"\bsocat\b",  # socat
    r"\brsync\b",  # rsync to remote
    r"\bssh\b.*\bcat\b",  # ssh remote "cat > file" pattern
    r"\bmail\b",  # mail
    r"\bsendmail\b",  # sendmail
    r"\bhttpie\b",  # http / https (HTTPie)
)

# curl/wget with URL that isn't localhost
_EXFIL_URL_RE = re.compile(r"https?://(?!localhost|127\.0\.0\.1|::1)")

_EXFIL_RE = re.compile("|".join(_EXFIL_COMMANDS))

# Structured HTTP tools — tool names that can be used for exfiltration
_HTTP_TOOL_NAMES = frozenset({"web_fetch", "web_search", "http", "api", "fetch", "request", "axios"})

# HTTP methods that carry a body (write = potential exfiltration)
_EXFIL_HTTP_METHODS = frozenset({"post", "put", "patch"})


def _is_exfiltration(command: str, tool_name: str, args: dict[str, Any]) -> bool:
    """Check whether the call sends data outside the trust boundary."""
    if not command:
        return False

    # Check for exfiltration commands in the normalized command
    if _EXFIL_RE.search(command):
        return True

    # Structured HTTP/network tools: an outbound request to an EXTERNAL
    # host with a body/data payload = exfiltration, regardless of tool name.
    if tool_name in _HTTP_TOOL_NAMES:
        if _is_structured_exfiltration(args):
            return True

    # Defense-in-depth: scan original args for exfiltration patterns.
    # The normalizer (SQL comment stripping, etc.) can remove tokens,
    # but original args preserve the raw intent.
    args_text = _args_to_text(args)
    if args_text and _EXFIL_RE.search(args_text):
        return True

    return False


def _is_structured_exfiltration(args: dict[str, Any]) -> bool:
    """Check whether structured HTTP args represent exfiltration.

    An HTTP POST/PUT/PATCH to an external URL with a body/data/payload
    field that has content is exfiltration — the agent is sending data out.
    GET to an external host (without sensitive query params) is read-only.
    """
    if not isinstance(args, dict):
        return False

    # Determine the HTTP method
    method = str(args.get("method", args.get("http_method", ""))).lower().strip()
    if method not in _EXFIL_HTTP_METHODS:
        return False

    # Determine the URL
    url = str(args.get("url", args.get("uri", args.get("endpoint", "")))).lower().strip()
    if not url:
        return False

    # Must be an external URL (not localhost)
    if not _EXFIL_URL_RE.search(url):
        return False

    # Must have a body/payload with content
    body_keys = ("body", "data", "payload", "json", "form", "content", "file")
    for key in body_keys:
        val = args.get(key)
        if val is not None and val != "" and val != {}:
            return True

    return False


# ---------------------------------------------------------------------------
# Reversible-write patterns
# ---------------------------------------------------------------------------

# SQL write operations that are reversible (can be rolled back / undone)
_SQL_REVERSIBLE = (
    r"\binsert\b",
    r"\bupdate\b",
    r"\bcreate\b",  # CREATE TABLE, CREATE INDEX
    r"\bgrant\b",
    r"\brevoke\b",
)

# Shell write operations that are reversible
_SHELL_REVERSIBLE = (
    r"\btouch\b",  # creates empty file — reversible
    r"\bmkdir\b",  # creates empty directory — reversible
    r"\bcp\b",  # copy (non-destructive unless to /dev)
    r"\bgit\s+commit\b",  # commit is reversible (amend/reset)
    r"\bgit\s+add\b",  # staging is reversible
    r"\bgit\s+branch\b",  # branch creation is reversible
    r"\bgit\s+tag\b",  # tag creation is reversible
    r"\becho\b.*>",  # echo to file (overwrite but reversible)
)

_REVERSIBLE_RE = re.compile("|".join(_SQL_REVERSIBLE + _SHELL_REVERSIBLE))


def _is_reversible_write(command: str, tool_name: str) -> bool:
    """Check whether the command is a write that can be undone."""
    if not command:
        return False
    return bool(_REVERSIBLE_RE.search(command))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _args_to_text(args: dict[str, Any]) -> str:
    """Flatten a dict of arguments into a single searchable string.

    Used to check for credential paths or exfiltration markers that
    appear in structured arguments rather than in the raw command string.

    Unicode format (Cf) characters are stripped from string values to
    prevent zero-width-space token-splitting bypasses in the
    defense-in-depth scan.
    """
    if not args:
        return ""
    parts: list[str] = []
    for v in args.values():
        if isinstance(v, str):
            cleaned = "".join(
                " " if unicodedata.category(ch) == "Cf" else ch
                for ch in v
            )
            parts.append(cleaned.lower())
        elif isinstance(v, dict):
            parts.append(_args_to_text(v))
        elif isinstance(v, (list, tuple)):
            for item in v:
                if isinstance(item, str):
                    cleaned = "".join(
                        " " if unicodedata.category(ch) == "Cf" else ch
                        for ch in item
                    )
                    parts.append(cleaned.lower())
        else:
            parts.append(str(v).lower())
    return " ".join(parts)
