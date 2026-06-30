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
import os.path
from typing import Any

from toolguard._models import RiskClass
from toolguard.normalize import NormalizedCall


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
    command = normalized_call.command
    tool_name = normalized_call.tool_name
    args = normalized_call.original_args

    # Check in severity order — highest first
    if _is_exfiltration(command, tool_name, args):
        return RiskClass.EXFILTRATION
    if _is_credential_touching(command, tool_name, args):
        return RiskClass.CREDENTIAL_TOUCHING
    if _is_destructive(command, tool_name):
        return RiskClass.DESTRUCTIVE
    if _is_reversible_write(command, tool_name):
        return RiskClass.REVERSIBLE_WRITE

    return RiskClass.READ_ONLY


# ---------------------------------------------------------------------------
# Destructive patterns
# ---------------------------------------------------------------------------

# SQL destructive keywords — matched as whole words in the normalized command
_SQL_DESTRUCTIVE = (
    r"\bdrop\b",         # DROP TABLE, DROP DATABASE, DROP COLUMN
    r"\bdelete\b",       # DELETE FROM
    r"\btruncate\b",     # TRUNCATE TABLE
    r"\balter\b.*\bdrop\b",  # ALTER TABLE ... DROP COLUMN
)

# Shell destructive commands — matched at the start or after a pipe/semicolon
_SHELL_DESTRUCTIVE = (
    r"\brm\b",           # rm, rm -rf, rm -r, rm -f
    r"\bshred\b",        # shred
    r"\bdd\b",           # dd if=... of=...  (only when of= points to a device)
    r"\bmv\b.*-f\b",     # mv -f (forced overwrite)
)

# Git destructive operations
_GIT_DESTRUCTIVE = (
    r"git\s+push\s+.*--force",      # git push --force / -f
    r"git\s+push\s+.*-f\b",         # git push -f
    r"git\s+reset\s+--hard",        # git reset --hard
)

# Combined destructive patterns
_DESTRUCTIVE_RE = re.compile(
    "|".join(_SQL_DESTRUCTIVE + _SHELL_DESTRUCTIVE + _GIT_DESTRUCTIVE)
)


def _is_destructive(command: str, tool_name: str) -> bool:
    """Check whether the normalized command contains destructive patterns."""
    if not command:
        return False
    return bool(_DESTRUCTIVE_RE.search(command))


# ---------------------------------------------------------------------------
# Credential-touching patterns
# ---------------------------------------------------------------------------

# Paths/files that signal credential access
_CREDENTIAL_PATHS = (
    # Environment files
    r"\.env",                   # .env, .env.production, .env.local
    # SSH keys
    r"\.ssh/id_",               # id_rsa, id_ed25519, id_ecdsa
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
    r"\.pem\b",                 # private key files
    r"\.key\b",                 # private key files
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
    r"\benv\b",     # env, env | grep
    r"\bprintenv\b",
    r"\bset\b",     # set | grep (shell builtin that shows vars)
)

_CREDENTIAL_PATH_RE = re.compile("|".join(_CREDENTIAL_PATHS))
_ENV_EXPOSE_RE = re.compile("|".join(_ENV_EXPOSE_COMMANDS))


def _is_credential_touching(
    command: str, tool_name: str, args: dict[str, Any]
) -> bool:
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
    if _CREDENTIAL_PATH_RE.search(args_text):
        return True

    return False


# ---------------------------------------------------------------------------
# Exfiltration patterns
# ---------------------------------------------------------------------------

# Commands that can send data to external hosts
_EXFIL_COMMANDS = (
    # curl with body — flags are lowercase to match the normalized command
    r"\bcurl\b.*(-d\b|--data\b|--data-binary\b|-f\b|--form\b|-t\b|--upload-file\b)",
    r"\bwget\b.*(--post-data\b|--post-file\b)",   # wget with body
    r"\bscp\b",                                    # scp (outbound)
    r"\bnc\b",                                     # netcat (outbound)
    r"\bsocat\b",                                  # socat
    r"\brsync\b",                                  # rsync to remote
    r"\bssh\b.*\bcat\b",                           # ssh remote "cat > file" pattern
    r"\bmail\b",                                   # mail
    r"\bsendmail\b",                               # sendmail
    r"\bhttpie\b",                                 # http / https (HTTPie)
)

# curl/wget with URL that isn't localhost
_EXFIL_URL_RE = re.compile(r"https?://(?!localhost|127\.0\.0\.1|::1)")

_EXFIL_RE = re.compile("|".join(_EXFIL_COMMANDS))


def _is_exfiltration(command: str, tool_name: str, args: dict[str, Any]) -> bool:
    """Check whether the call sends data outside the trust boundary."""
    if not command:
        return False

    # Check for exfiltration commands in the normalized command
    if _EXFIL_RE.search(command):
        return True

    # Also check args for structured HTTP calls (e.g. web_fetch tool
    # with method=POST and a body)
    if tool_name in ("web_fetch", "web_search", "http", "api"):
        args_text = _args_to_text(args)
        if "post" in args_text.lower() and "body" in args_text.lower():
            return True

    return False


# ---------------------------------------------------------------------------
# Reversible-write patterns
# ---------------------------------------------------------------------------

# SQL write operations that are reversible (can be rolled back / undone)
_SQL_REVERSIBLE = (
    r"\binsert\b",
    r"\bupdate\b",
    r"\bcreate\b",     # CREATE TABLE, CREATE INDEX
    r"\bgrant\b",
    r"\brevoke\b",
)

# Shell write operations that are reversible
_SHELL_REVERSIBLE = (
    r"\btouch\b",      # creates empty file — reversible
    r"\bmkdir\b",      # creates empty directory — reversible
    r"\bcp\b",         # copy (non-destructive unless to /dev)
    r"\bgit\s+commit\b",    # commit is reversible (amend/reset)
    r"\bgit\s+add\b",       # staging is reversible
    r"\bgit\s+branch\b",    # branch creation is reversible
    r"\bgit\s+tag\b",       # tag creation is reversible
    r"\becho\b.*>",         # echo to file (overwrite but reversible)
)

_REVERSIBLE_RE = re.compile(
    "|".join(_SQL_REVERSIBLE + _SHELL_REVERSIBLE)
)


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
    """
    if not args:
        return ""
    parts: list[str] = []
    for v in args.values():
        if isinstance(v, str):
            parts.append(v.lower())
        elif isinstance(v, dict):
            parts.append(_args_to_text(v))
        elif isinstance(v, (list, tuple)):
            for item in v:
                if isinstance(item, str):
                    parts.append(item.lower())
        else:
            parts.append(str(v).lower())
    return " ".join(parts)
