"""Command-line interface for Qadar v0.2 trajectory auditing and command attestation.

Usage::

    qadar check --rules builtin:coding-agent path/to/session.jsonl
    python -m qadar.cli check --rules builtin:support-agent path/to/otlp.json
    qadar keygen --issuer ci-runner --out-dir ./keys
    qadar attest-cmd --key ./keys/ci-runner.key --issuer ci-runner \\
        --predicate tests_passed --entity payments --out proof.json -- pytest
    qadar verify-receipt --pubkey-file ./keys/receiver.pub --ndjson receipts.ndjson
    QADAR_APPROVAL_API_TOKEN=... qadar approval-server --approvers-file approvers.json \\
        --rp-id approvals.example.com --public-origin https://approvals.example.com

Exit codes:
- ``0``: Trace passed all temporal policy rules / keygen or attestation succeeded /
  every receipt verified and matched every ``--expect-*`` assertion.
- ``1``: Policy violation detected, attested command failed / mutated working tree,
  or a receipt failed signature verification or an expectation.
- ``2``: Parse error, unreadable file, missing/invalid key, invalid rules, or CLI usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from qadar import _native as qadar_core
from qadar.attester import attest_command, load_issuer_from_key_file, save_keypair
from qadar.checker import check_file
from qadar.ir import TraceParseError
from qadar.mcp_wrap import run_mcp_wrap
from qadar.oidc import build_oidc_attestation, fetch_github_actions_oidc_jwt
from qadar.pca import ProofBundle, compute_action_hash, verify_receipt
from qadar.remote_approval import RemoteApprovalServer
from qadar.webauthn import WebAuthnApprovalServer, _no_duplicate_keys_hook, build_approval_payload


def _resolve_action_hash_flags(action_hash: str | None, action_json: str | None) -> str:
    if action_hash is not None and action_json is not None:
        raise ValueError("specify at most one of --action-hash or --action-json")
    if action_json is not None:
        try:
            parsed = json.loads(action_json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid --action-json: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("--action-json must decode to a JSON object")
        return compute_action_hash(parsed)
    if action_hash is not None:
        stripped = action_hash.strip()
        if not stripped:
            raise ValueError("--action-hash must be non-empty when provided")
        return stripped
    return ""


_PUBKEY_HEX_RE = re.compile(r"[0-9a-fA-F]{64}")


def _parse_bool_flag(raw: str) -> bool:
    lowered = raw.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise argparse.ArgumentTypeError(f"expected true or false, got {raw!r}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qadar",
        description="Deterministic Past-Time FO-LTL temporal verifier for AI agent trajectories.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Verify an agent trajectory file against a temporal policy pack or TOML spec.",
    )
    check_parser.add_argument(
        "--rules",
        required=True,
        help="Builtin rule pack (e.g. builtin:coding-agent) or path to a .toml policy file.",
    )
    check_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    check_parser.add_argument(
        "trace_path",
        help="Path to a Claude Code JSONL or OTLP gen_ai.* JSON trace file.",
    )

    keygen_parser = subparsers.add_parser(
        "keygen",
        help="Generate an Ed25519 issuer keypair (<issuer>.key with 0600 perms and <issuer>.pub).",
    )
    keygen_parser.add_argument(
        "--issuer",
        required=True,
        help="Issuer identifier (e.g. ci-runner, human-approver).",
    )
    keygen_parser.add_argument(
        "--out-dir",
        required=True,
        help="Directory where <issuer>.key and <issuer>.pub will be written.",
    )

    attest_parser = subparsers.add_parser(
        "attest-cmd",
        help="Run a command and mint a state-bound Ed25519 attestation on clean pass.",
    )
    attest_parser.add_argument(
        "--key",
        required=True,
        help="Path to the issuer Ed25519 signing key file (.key).",
    )
    attest_parser.add_argument(
        "--issuer",
        required=True,
        help="Issuer identifier matching the signing key.",
    )
    attest_parser.add_argument(
        "--predicate",
        required=True,
        help="Attestation predicate (e.g. tests_passed, lint_passed).",
    )
    attest_parser.add_argument(
        "--entity",
        required=True,
        help="Entity key bound into the attestation (e.g. payments).",
    )
    attest_parser.add_argument(
        "--repo",
        default=".",
        help="Repository working tree directory (default: current working directory).",
    )
    attest_parser.add_argument(
        "--run-id",
        default=None,
        help="Run identifier embedded in the attestation (default: auto-generated).",
    )
    attest_parser.add_argument(
        "--seq",
        type=int,
        default=1,
        help="Logical sequence number for the attestation (default: 1).",
    )
    attest_parser.add_argument(
        "--ttl",
        type=int,
        default=3600,
        help="Attestation validity window in seconds (default: 3600).",
    )
    attest_parser.add_argument(
        "--action-hash",
        default=None,
        help="Explicit target action hash bound into the attestation.",
    )
    attest_parser.add_argument(
        "--action-json",
        default=None,
        help="JSON object of action parameters to hash canonically into action_hash.",
    )
    attest_parser.add_argument(
        "--aud",
        default="",
        help="Audience scope (PCAA v0.2) binding the attestation to a target receiver.",
    )
    attest_parser.add_argument(
        "--out",
        default=None,
        help="Path to write or append the attestation into a ProofBundle JSON file.",
    )
    attest_parser.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Command to execute (separate from flags with --).",
    )

    approve_parser = subparsers.add_parser(
        "approve",
        help="Launch a local Touch ID / Passkey WebAuthn approval server for a PCAA attestation.",
    )
    approve_parser.add_argument(
        "--issuer",
        required=True,
        help="Issuer identifier (e.g. human-approver).",
    )
    approve_parser.add_argument(
        "--predicate",
        required=True,
        help="Attestation predicate (e.g. human_approved).",
    )
    approve_parser.add_argument(
        "--entity",
        required=True,
        help="Entity key bound into the attestation (e.g. payments).",
    )
    approve_parser.add_argument(
        "--state-hash",
        default="",
        help="State hash bound into the attestation (e.g. sha256:...).",
    )
    approve_parser.add_argument(
        "--action-hash",
        default=None,
        help="Explicit target action hash bound into the attestation.",
    )
    approve_parser.add_argument(
        "--action-json",
        default=None,
        help="JSON object of action parameters to hash canonically into action_hash.",
    )
    approve_parser.add_argument(
        "--aud",
        default="",
        help="Audience scope (PCAA v0.2) binding the approval to a target receiver.",
    )
    approve_parser.add_argument(
        "--kid",
        default=None,
        help="Optional key ID (kid) for <issuer>#<kid> key pinning/rotation.",
    )
    approve_parser.add_argument(
        "--run-id",
        default=None,
        help="Run identifier embedded in the attestation (default: auto-generated).",
    )
    approve_parser.add_argument(
        "--seq",
        type=int,
        default=1,
        help="Logical sequence number for the attestation (default: 1).",
    )
    approve_parser.add_argument(
        "--ttl",
        type=int,
        default=3600,
        help="Attestation validity window in seconds (default: 3600).",
    )
    approve_parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Localhost TCP port to listen on (default: 0 for ephemeral port).",
    )
    approve_parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Seconds to wait for Touch ID / Passkey approval (default: 300).",
    )
    approve_parser.add_argument(
        "--out",
        default=None,
        help="Path to write or append the webauthn-es256 attestation into a ProofBundle JSON file.",
    )

    enroll_parser = subparsers.add_parser(
        "enroll-passkey",
        help="Enroll a Touch ID / Passkey credential and emit receiver trusted_issuers JSON.",
    )
    enroll_parser.add_argument(
        "--issuer",
        required=True,
        help="Issuer identifier (e.g. human-approver).",
    )
    enroll_parser.add_argument(
        "--kid",
        default="passkey-1",
        help="Key ID (kid) for <issuer>#<kid> key pinning (default: passkey-1).",
    )
    enroll_parser.add_argument(
        "--rp-id",
        default="localhost",
        help="WebAuthn Relying Party ID (default: localhost).",
    )
    enroll_parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Localhost TCP port to listen on (default: 0 for ephemeral port).",
    )
    enroll_parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Seconds to wait for Touch ID / Passkey registration (default: 300).",
    )

    approval_server_parser = subparsers.add_parser(
        "approval-server",
        help="Serve the self-hostable multi-request remote WebAuthn approval micro-UI.",
    )
    approval_server_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Interface to bind (default: 127.0.0.1).",
    )
    approval_server_parser.add_argument(
        "--port",
        type=int,
        default=8443,
        help="TCP port to listen on (default: 8443).",
    )
    approval_server_parser.add_argument(
        "--rp-id",
        default="localhost",
        help="WebAuthn Relying Party ID: a domain name, never an IP (default: localhost).",
    )
    approval_server_parser.add_argument(
        "--public-origin",
        default=None,
        help="Approval page origin (default: http://<rp-id>:<port> on a loopback --host).",
    )
    approval_server_parser.add_argument(
        "--approvers-file",
        required=True,
        help='JSON file mapping "<issuer>#<kid>" (or "<issuer>") to 130-char SEC1 P-256 hex keys.',
    )
    approval_server_parser.add_argument(
        "--api-token-env",
        dest="env_var_name",
        default="QADAR_APPROVAL_API_TOKEN",
        help="Env var holding the API bearer token (default: QADAR_APPROVAL_API_TOKEN).",
    )
    approval_server_parser.add_argument(
        "--default-ttl",
        type=int,
        default=300,
        help="Default request lifetime in seconds (default: 300).",
    )
    approval_server_parser.add_argument(
        "--max-ttl",
        type=int,
        default=3600,
        help="Largest ttl_secs a request may ask for (default: 3600).",
    )
    approval_server_parser.add_argument(
        "--max-pending",
        type=int,
        default=256,
        help="Most pending requests held at once; more get HTTP 429 (default: 256).",
    )
    approval_server_parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Allow an http:// --public-origin on a non-loopback host (testing only).",
    )
    approval_server_parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate the configuration, approvers file and token, print a summary and exit.",
    )

    attest_oidc_parser = subparsers.add_parser(
        "attest-oidc",
        help="Wrap a keyless GitHub Actions OIDC RS256 JWT into a ProofBundle attestation.",
    )
    attest_oidc_parser.add_argument(
        "--issuer",
        required=True,
        help="Qadar issuer identifier matching receiver oidc_policies (e.g. ci-runner).",
    )
    attest_oidc_parser.add_argument(
        "--predicate",
        required=True,
        help="Attestation predicate (e.g. tests_passed, build_verified).",
    )
    attest_oidc_parser.add_argument(
        "--entity",
        required=True,
        help="Entity key bound into the attestation (e.g. payments).",
    )
    attest_oidc_parser.add_argument(
        "--jwt-file",
        default=None,
        help="Path to a raw OIDC JWT file (omit inside GitHub Actions to fetch via ACTIONS_ID_TOKEN_REQUEST_URL).",
    )
    attest_oidc_parser.add_argument(
        "--audience",
        default=None,
        help="OIDC audience requested from GitHub Actions when --jwt-file is omitted.",
    )
    attest_oidc_parser.add_argument(
        "--state-hash",
        default="",
        help="Explicit state hash (defaults to the JWT 'sha' claim when omitted).",
    )
    attest_oidc_parser.add_argument(
        "--run-id",
        default=None,
        help="Run identifier embedded in the attestation (default: auto-generated).",
    )
    attest_oidc_parser.add_argument(
        "--seq",
        type=int,
        default=1,
        help="Logical sequence number for the attestation (default: 1).",
    )
    attest_oidc_parser.add_argument(
        "--action-hash",
        default=None,
        help="Explicit target action hash bound into the attestation.",
    )
    attest_oidc_parser.add_argument(
        "--action-json",
        default=None,
        help="JSON object of action parameters to hash canonically into action_hash.",
    )
    attest_oidc_parser.add_argument(
        "--aud",
        default="",
        help="PCAA v0.2 attestation audience scope matching receiver expected_aud.",
    )
    attest_oidc_parser.add_argument(
        "--out",
        default=None,
        help="Path to write or append the attestation into a ProofBundle JSON file.",
    )

    mcp_wrap_parser = subparsers.add_parser(
        "mcp-wrap",
        help="Wrap a stdio MCP server and inject params._meta.qadar_proof out-of-band.",
    )
    mcp_wrap_parser.add_argument(
        "--proof",
        required=True,
        help="Path to ProofBundle JSON (or X-Qadar-Proof header) file reloaded on tools/call.",
    )
    mcp_wrap_parser.add_argument(
        "--tool",
        action="append",
        dest="tools",
        default=[],
        help="Restrict injection to specific MCP tool name(s) (repeatable; default: all tools).",
    )
    mcp_wrap_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite an existing params._meta.qadar_proof if already sent by the client.",
    )
    mcp_wrap_parser.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Downstream MCP server command to wrap (separate from flags with --).",
    )

    verify_receipt_parser = subparsers.add_parser(
        "verify-receipt",
        help="Verify signed execution receipts (single JSON or NDJSON log) for auditors.",
    )
    verify_receipt_parser.add_argument(
        "receipt_path",
        help="Path to a signed receipt JSON file (or an NDJSON receipt log with --ndjson).",
    )
    pubkey_group = verify_receipt_parser.add_mutually_exclusive_group(required=True)
    pubkey_group.add_argument(
        "--pubkey",
        default=None,
        help="Receiver Ed25519 public key as 64 hex characters.",
    )
    pubkey_group.add_argument(
        "--pubkey-file",
        default=None,
        help="File holding the 64-hex public key or a JSON keyfile with public_key_hex/pubkey_hex.",
    )
    verify_receipt_parser.add_argument(
        "--ndjson",
        action="store_true",
        help="Treat receipt_path as newline-delimited JSON receipts (blank lines ignored).",
    )
    verify_receipt_parser.add_argument(
        "--expect-receiver",
        default=None,
        help="Require payload.receiver_id to equal this value.",
    )
    verify_receipt_parser.add_argument(
        "--expect-tool",
        default=None,
        help="Require payload.tool to equal this value.",
    )
    verify_receipt_parser.add_argument(
        "--expect-entity",
        default=None,
        help="Require payload.entity_key to equal this value.",
    )
    verify_receipt_parser.add_argument(
        "--expect-allowed",
        type=_parse_bool_flag,
        default=None,
        metavar="{true,false}",
        help="Require payload.allowed to equal true or false.",
    )
    verify_receipt_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit a machine-readable JSON audit report.",
    )

    return parser


def _write_attestation_bundle(out_path: Path, attestation: dict[str, Any]) -> None:
    """Write or append ``attestation`` into a ProofBundle JSON file at ``out_path``."""
    if out_path.exists():
        raw = out_path.read_text(encoding="utf-8").strip()
        if not raw:
            bundle = ProofBundle([attestation])
        else:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Existing --out file {out_path} is not valid JSON: {exc}"
                ) from exc
            if isinstance(parsed, dict) and "attestations" in parsed:
                bundle = ProofBundle.from_json(raw)
                bundle.add(attestation)
            elif isinstance(parsed, dict) and "payload" in parsed and "signature_hex" in parsed:
                bundle = ProofBundle([parsed, attestation])
            else:
                raise ValueError(
                    f"Existing --out file {out_path} is neither a ProofBundle nor an attestation"
                )
    else:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        bundle = ProofBundle([attestation])

    out_path.write_text(
        json.dumps({"attestations": bundle.attestations}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _handle_check(args: argparse.Namespace) -> int:
    try:
        result = check_file(args.trace_path, rules=args.rules)
    except (TraceParseError, ValueError, OSError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        payload = {
            "passed": result.passed,
            "event_count": result.event_count,
            "violations": [
                {
                    "rule_id": v.rule_id,
                    "entity_key": v.entity_key,
                    "violating_event_id": v.violating_event_id,
                    "seq": v.seq,
                    "message": v.message,
                    "witness_event_ids": v.witness_event_ids,
                }
                for v in result.violations
            ],
        }
        print(json.dumps(payload, indent=2))
    elif result.passed:
        print(f"PASS ({result.event_count} events checked, 0 violations)")
    else:
        print(f"FAIL ({result.event_count} events checked, {len(result.violations)} violation(s)):")
        for v in result.violations:
            witness = ", ".join(v.witness_event_ids)
            print(
                f"  - [{v.rule_id}] entity={v.entity_key} event={v.violating_event_id} "
                f"witness=[{witness}]: {v.message}"
            )

    return 0 if result.passed else 1


def _handle_keygen(args: argparse.Namespace) -> int:
    try:
        signing_key_hex, public_key_hex = qadar_core.keygen()
        key_path, pub_path = save_keypair(
            args.issuer,
            signing_key_hex,
            public_key_hex,
            args.out_dir,
        )
    except (ValueError, OSError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    summary = {
        "issuer": args.issuer,
        "key_path": str(key_path),
        "public_key_hex": public_key_hex,
        "public_key_path": str(pub_path),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _handle_attest_cmd(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("qadar: error: attest-cmd requires a command after --", file=sys.stderr)
        return 2

    run_id = args.run_id if args.run_id is not None else f"cli-{secrets.token_hex(8)}"

    try:
        resolved_action_hash = _resolve_action_hash_flags(args.action_hash, args.action_json)
        issuer = load_issuer_from_key_file(args.issuer, args.key)
        result = attest_command(
            cmd,
            issuer=issuer,
            predicate=args.predicate,
            entity_key=args.entity,
            repo_dir=args.repo,
            run_id=run_id,
            seq=args.seq,
            ttl_seconds=args.ttl,
            action_hash=resolved_action_hash,
            aud=args.aud,
        )
    except (ValueError, OSError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    if not result.passed or result.attestation is None:
        reasons: list[str] = []
        if result.returncode != 0:
            reasons.append(f"command exited with code {result.returncode}")
        if result.mutated_during_run:
            reasons.append(
                f"working tree mutated during run ({result.tree_hash_before} -> {result.tree_hash_after})"
            )
        reason_text = "; ".join(reasons) if reasons else "attestation rejected"
        print(f"qadar: attest-cmd failed: {reason_text}", file=sys.stderr)
        return 1

    if args.out is not None:
        try:
            _write_attestation_bundle(Path(args.out), result.attestation)
        except (ValueError, OSError) as exc:
            print(f"qadar: error: {exc}", file=sys.stderr)
            return 2

    summary: dict[str, Any] = {
        "attestation": result.attestation,
        "mutated_during_run": result.mutated_during_run,
        "passed": result.passed,
        "returncode": result.returncode,
        "tree_hash_after": result.tree_hash_after,
        "tree_hash_before": result.tree_hash_before,
    }
    if args.out is not None:
        summary["out"] = str(Path(args.out))
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _handle_approve(args: argparse.Namespace) -> int:
    if args.ttl <= 0:
        print("qadar: error: --ttl must be a positive integer", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("qadar: error: --timeout must be a positive number", file=sys.stderr)
        return 2
    if args.kid is not None and not args.kid.strip():
        print("qadar: error: --kid must be non-empty when provided", file=sys.stderr)
        return 2

    try:
        resolved_action_hash = _resolve_action_hash_flags(args.action_hash, args.action_json)
    except ValueError as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    state_hash = str(args.state_hash).strip()
    if not state_hash and not resolved_action_hash:
        print(
            "qadar: error: specify at least one of --state-hash, --action-hash, or --action-json",
            file=sys.stderr,
        )
        return 2

    run_id = args.run_id if args.run_id is not None else f"cli-{secrets.token_hex(8)}"
    exp = int(time.time()) + int(args.ttl)

    try:
        payload = build_approval_payload(
            issuer=args.issuer,
            predicate=args.predicate,
            entity_key=args.entity,
            state_hash=state_hash,
            run_id=run_id,
            seq=args.seq,
            exp=exp,
            action_hash=resolved_action_hash,
            aud=args.aud,
        )
        server = WebAuthnApprovalServer(
            payload,
            host="127.0.0.1",
            port=args.port,
        )
    except (ValueError, TypeError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    try:
        with server:
            approval_url = f"{server.url}/"
            print(
                f"Qadar Touch ID / Passkey approval URL: {approval_url}\n"
                f"Challenge: {server.challenge}",
                file=sys.stderr,
                flush=True,
            )
            envelope = server.wait_for_approval(timeout=args.timeout)
            registered = server.registered_credential
    except OSError as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    if envelope is None:
        print(
            f"qadar: approve timed out after {args.timeout:g}s waiting for hardware approval",
            file=sys.stderr,
        )
        return 1

    if args.kid is not None:
        envelope["kid"] = args.kid.strip()

    if args.out is not None:
        try:
            _write_attestation_bundle(Path(args.out), envelope)
        except (ValueError, OSError) as exc:
            print(f"qadar: error: {exc}", file=sys.stderr)
            return 2

    summary: dict[str, Any] = {
        "approved": True,
        "attestation": envelope,
        "challenge": server.challenge,
        "url": approval_url,
    }
    if registered is not None:
        summary["registered_public_key_sec1_hex"] = registered.public_key_sec1_hex
    if args.out is not None:
        summary["out"] = str(Path(args.out))
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _handle_enroll_passkey(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        print("qadar: error: --timeout must be a positive number", file=sys.stderr)
        return 2
    if not args.kid or not args.kid.strip():
        print("qadar: error: --kid must be a non-empty string", file=sys.stderr)
        return 2

    kid = args.kid.strip()
    try:
        placeholder = build_approval_payload(
            issuer=args.issuer,
            predicate="passkey_enrollment",
            entity_key="enrollment",
            state_hash="",
            run_id=f"enroll-{secrets.token_hex(8)}",
            seq=0,
            exp=int(time.time()) + 300,
        )
        server = WebAuthnApprovalServer(
            placeholder,
            host="127.0.0.1",
            port=args.port,
            rp_id=args.rp_id,
            rp_name="Qadar Passkey Enrollment",
        )
    except (ValueError, TypeError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    try:
        with server:
            enroll_url = f"{server.url}/"
            print(
                f"Qadar Passkey Enrollment URL: {enroll_url}\n"
                f"Click '1. Register Touch ID / Passkey' in your browser.",
                file=sys.stderr,
                flush=True,
            )
            cred = server.wait_for_registration(timeout=args.timeout)
    except OSError as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    if cred is None:
        print(
            f"qadar: enroll-passkey timed out after {args.timeout:g}s waiting for registration",
            file=sys.stderr,
        )
        return 1

    issuer_key = f"{args.issuer}#{kid}"
    summary = {
        "credential_id": cred.credential_id,
        "enrolled": True,
        "issuer": args.issuer,
        "kid": kid,
        "public_key_sec1_hex": cred.public_key_sec1_hex,
        "trusted_issuers": {issuer_key: cred.public_key_sec1_hex},
        "webauthn_policy": {
            "expected_origins": [server.url],
            "expected_rp_id": args.rp_id,
            "require_uv": True,
        },
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _load_approvers_file(path: str) -> dict[str, Any]:
    """Load ``{"<issuer>#<kid>": "<sec1_hex>"}`` (or ``enroll-passkey`` output) from ``path``."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"cannot read --approvers-file: {exc}") from exc
    try:
        parsed = json.loads(raw, object_pairs_hook=_no_duplicate_keys_hook)
    except ValueError as exc:
        raise ValueError(f"--approvers-file is not valid JSON: {exc}") from exc
    if isinstance(parsed, dict):
        # Accept the JSON summary printed by `qadar enroll-passkey` unchanged.
        enrolled_map = next(
            (
                val
                for field, val in parsed.items()
                if field == "trusted_issuers" and isinstance(val, dict)
            ),
            None,
        )
        if enrolled_map is not None:
            parsed = enrolled_map
    if not isinstance(parsed, dict) or not parsed:
        raise ValueError("--approvers-file must hold a non-empty JSON object of approver keys")
    return parsed


def _handle_approval_server(args: argparse.Namespace) -> int:
    env_var_name = str(args.env_var_name).strip()
    if not env_var_name:
        print("qadar: error: --api-token-env must name an environment variable", file=sys.stderr)
        return 2
    api_token = os.environ.get(env_var_name, "")
    if not api_token.strip():
        print(
            f"qadar: error: environment variable {env_var_name} must hold the API bearer token",
            file=sys.stderr,
        )
        return 2

    try:
        approvers = _load_approvers_file(args.approvers_file)
        server = RemoteApprovalServer(
            trusted_approvers=approvers,
            api_token=api_token,
            rp_id=args.rp_id,
            host=args.host,
            port=args.port,
            public_origin=args.public_origin,
            default_ttl_secs=args.default_ttl,
            max_ttl_secs=args.max_ttl,
            max_pending_requests=args.max_pending,
            allow_insecure_http=args.allow_insecure_http,
        )
    except (ValueError, TypeError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    if args.check_config:
        # Never echo the bearer token itself: only the variable name and approver IDs.
        approver_ids = sorted(approvers)
        summary: dict[str, Any] = {
            "api_token_env": env_var_name,
            "approvers": approver_ids,
            "config_ok": True,
            "default_ttl_secs": server.default_ttl_secs,
            "host": server.host,
            "max_pending_requests": server.max_pending_requests,
            "max_ttl_secs": server.max_ttl_secs,
            "port": server.port,
            "public_origin": server.public_origin,
            "rp_id": server.rp_id,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    try:
        with server:
            print(
                f"Qadar remote approval server listening on {server.host}:{server.port}\n"
                f"Public origin: {server.public_origin}",
                file=sys.stderr,
                flush=True,
            )
            threading.Event().wait()
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2
    return 0


def _handle_attest_oidc(args: argparse.Namespace) -> int:
    try:
        resolved_action_hash = _resolve_action_hash_flags(args.action_hash, args.action_json)
    except ValueError as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    try:
        if args.jwt_file is not None:
            raw_jwt = Path(args.jwt_file).read_text(encoding="utf-8").strip()
        else:
            audience = args.audience or args.aud
            if not audience:
                print(
                    "qadar: error: specify --jwt-file or --audience (or --aud) for GitHub Actions OIDC fetch",
                    file=sys.stderr,
                )
                return 2
            raw_jwt = fetch_github_actions_oidc_jwt(audience=audience)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    run_id = args.run_id if args.run_id is not None else f"oidc-{secrets.token_hex(8)}"
    try:
        envelope = build_oidc_attestation(
            raw_jwt,
            issuer=args.issuer,
            predicate=args.predicate,
            entity_key=args.entity,
            state_hash=args.state_hash,
            run_id=run_id,
            seq=args.seq,
            aud=args.aud,
            action_hash=resolved_action_hash,
        )
    except ValueError as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    if args.out is not None:
        try:
            _write_attestation_bundle(Path(args.out), envelope)
        except (ValueError, OSError) as exc:
            print(f"qadar: error: {exc}", file=sys.stderr)
            return 2

    # Never echo the raw OIDC JWT to stdout/stderr summary logs (GHSA-f9f8-rm49-7jv2).
    summary: dict[str, Any] = {
        "alg": envelope["alg"],
        "attested": True,
        "entity_key": envelope["payload"]["entity_key"],
        "exp": envelope["payload"]["exp"],
        "issuer": envelope["payload"]["issuer"],
        "kid": envelope["kid"],
        "nonce": envelope["payload"]["nonce"],
        "predicate": envelope["payload"]["predicate"],
        "state_hash": envelope["payload"]["state_hash"],
    }
    if args.out is not None:
        summary["out"] = str(Path(args.out))
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _handle_mcp_wrap(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("qadar: error: mcp-wrap requires a downstream MCP command after --", file=sys.stderr)
        return 2
    try:
        return run_mcp_wrap(
            cmd,
            proof_path=args.proof,
            tools=args.tools,
            overwrite=args.overwrite,
        )
    except (ValueError, OSError) as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2


class _ReceiptInputError(ValueError):
    """Input problem for ``verify-receipt`` that maps to exit code 2."""


def _validate_pubkey_hex(raw: object, source: str) -> str:
    if not isinstance(raw, str) or not _PUBKEY_HEX_RE.fullmatch(raw.strip()):
        raise _ReceiptInputError(f"{source} must be a 64-char hex Ed25519 public key")
    return raw.strip().lower()


def _load_receipt_pubkey(args: argparse.Namespace) -> str:
    if args.pubkey is not None:
        return _validate_pubkey_hex(args.pubkey, "--pubkey")
    try:
        raw = Path(args.pubkey_file).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise _ReceiptInputError(f"cannot read --pubkey-file: {exc}") from exc
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise _ReceiptInputError(f"--pubkey-file is not valid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise _ReceiptInputError("--pubkey-file JSON must be an object")
        for field_name in ("public_key_hex", "pubkey_hex"):
            if field_name in parsed:
                return _validate_pubkey_hex(parsed[field_name], f"--pubkey-file {field_name}")
        raise _ReceiptInputError("--pubkey-file JSON must contain public_key_hex or pubkey_hex")
    return _validate_pubkey_hex(raw, "--pubkey-file")


def _load_receipt_records(path: str, ndjson: bool) -> list[tuple[int, dict[str, Any]]]:
    """Return ``(line_number, receipt)`` records; line 0 marks a single-JSON file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _ReceiptInputError(f"cannot read receipt file: {exc}") from exc

    raw_records: list[tuple[int, str]] = []
    if ndjson:
        # Split only on LF (and CRLF). str.splitlines() would also split on
        # U+0085 / U+2028 / U+2029, which JSON strings may contain unescaped.
        for lineno, raw_line in enumerate(text.split("\n"), start=1):
            line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
            if line.strip():
                raw_records.append((lineno, line))
        if not raw_records:
            raise _ReceiptInputError("NDJSON receipt stream is empty")
    else:
        raw_records.append((0, text))

    records: list[tuple[int, dict[str, Any]]] = []
    for lineno, raw in raw_records:
        where = f"line {lineno}" if ndjson else "receipt file"
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise _ReceiptInputError(f"invalid JSON in {where}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise _ReceiptInputError(f"{where} must hold a JSON object receipt")
        records.append((lineno, parsed))
    return records


def _check_receipt(
    receipt: dict[str, Any],
    pubkey_hex: str,
    args: argparse.Namespace,
) -> dict[str, Any]:
    signature_valid, error = verify_receipt(receipt, pubkey_hex)
    payload = receipt.get("payload")
    fields: dict[str, Any] = payload if isinstance(payload, dict) else {}

    expectations: list[tuple[str, str, Any]] = [
        ("receiver_id", "--expect-receiver", args.expect_receiver),
        ("tool", "--expect-tool", args.expect_tool),
        ("entity_key", "--expect-entity", args.expect_entity),
        ("allowed", "--expect-allowed", args.expect_allowed),
    ]
    failures: list[str] = []
    for field_name, flag, expected in expectations:
        if expected is None:
            continue
        actual = fields.get(field_name)
        matches = actual is expected if isinstance(expected, bool) else actual == expected
        if not matches:
            failures.append(f"{flag}: expected {json.dumps(expected)}, got {json.dumps(actual)}")

    return {
        "valid": bool(signature_valid) and not failures,
        "signature_valid": bool(signature_valid),
        "error": error,
        "expectation_failures": failures,
        "receipt_nonce": fields.get("receipt_nonce"),
        "receiver_id": fields.get("receiver_id"),
        "tool": fields.get("tool"),
        "entity_key": fields.get("entity_key"),
        "allowed": fields.get("allowed"),
    }


def _handle_verify_receipt(args: argparse.Namespace) -> int:
    try:
        pubkey_hex = _load_receipt_pubkey(args)
        records = _load_receipt_records(args.receipt_path, args.ndjson)
    except _ReceiptInputError as exc:
        print(f"qadar: error: {exc}", file=sys.stderr)
        return 2

    results: list[dict[str, Any]] = []
    for index, (lineno, receipt) in enumerate(records):
        result: dict[str, Any] = {"index": index}
        if args.ndjson:
            result["line"] = lineno
        result.update(_check_receipt(receipt, pubkey_hex, args))
        results.append(result)

    passed = sum(1 for r in results if r["valid"])
    failed = len(results) - passed
    all_valid = failed == 0

    if args.as_json:
        report = {
            "valid": all_valid,
            "checked": len(results),
            "passed": passed,
            "failed": failed,
            "results": results,
        }
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for r in results:
            where = f"line {r['line']}" if "line" in r else f"receipt {r['index']}"
            label = f"{where} nonce={r['receipt_nonce']} tool={r['tool']} allowed={r['allowed']}"
            if r["valid"]:
                print(f"PASS {label}")
                continue
            reasons: list[str] = []
            if not r["signature_valid"]:
                reasons.append(f"signature invalid ({r['error']})")
            reasons.extend(r["expectation_failures"])
            print(f"FAIL {label}: {'; '.join(reasons)}")
        verdict_word = "PASS" if all_valid else "FAIL"
        counts = f"{len(results)} receipt(s) checked, {passed} passed, {failed} failed"
        print(f"{verdict_word} ({counts})")

    return 0 if all_valid else 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``qadar`` CLI."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    if args.command == "check":
        return _handle_check(args)
    if args.command == "keygen":
        return _handle_keygen(args)
    if args.command == "attest-cmd":
        return _handle_attest_cmd(args)
    if args.command == "approve":
        return _handle_approve(args)
    if args.command == "enroll-passkey":
        return _handle_enroll_passkey(args)
    if args.command == "approval-server":
        return _handle_approval_server(args)
    if args.command == "attest-oidc":
        return _handle_attest_oidc(args)
    if args.command == "mcp-wrap":
        return _handle_mcp_wrap(args)
    if args.command == "verify-receipt":
        return _handle_verify_receipt(args)

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
