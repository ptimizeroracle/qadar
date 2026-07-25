# T1 Remediation — OPA `--v1-compatible` fix

Audience: T1 builder. Source: R1 review (task `t_4be96c12`). Reproduced with `opa` 0.70.0.

## Fix #1 — `toolguard/rego_policy.py` `_opa_eval` — KEEP AS-IS (correct)

Line 243: `--v1-compatible` sits inside the `opa eval` argv, after the `eval` subcommand.

```python
result = subprocess.run(
    [
        "opa",
        "eval",
        "--v1-compatible",  # correct position
        "--format",
        "json",
        "--stdin-input",
        "-d",
        str(policy_path),
        ...,
    ]
)
```

Why: `policies/default.rego` raises `eval_conflict_error` ("complete rules must not produce multiple outputs") under v0 because multiple `decision := {...} if {...}` rules look like ambiguous simultaneous assignments. v1 restores exclusive matching. Verified: `test_policy.py` + `test_differential.py` = 83/83 PASS.

## Fix #2 — `qadar/declass.py` `_opa_eval` — KEEP AS-IS (security-critical)

Line 169: `--v1-compatible` added to the `opa eval` argv.

```python
result = subprocess.run(
    [
        self._opa_path,
        "eval",
        "--v1-compatible",  # correct
        "--format",
        "json",
        "--stdin-input",
        "-d",
        str(self._policy_path),
        "data.qadar.declass.authorized",
    ],
    ...,
)
```

PII + external-egress (`compartments:["pii"]`, `is_egress:true`, `destination:"https://evil.example.com"`):

| argv | `authorized` | verdict |
|------|--------------|---------|
| without flag | **true** | SILENT FAIL-OPEN |
| with flag | **false** | correct default-deny |

Why: under v0 the `authorized := true if {...}` rules shadow `default authorized := false`, so every input is authorized. This is the most important fix in the patch.

## Fix #3 — `qadar/declass.py` `_verify_policy` — REGRESSION (must fix)

Builder's broken line (flag BEFORE the `check` subcommand):

```python
[self._opa_path, "--v1-compatible", "check", str(self._policy_path)]  # BROKEN
```

OPA rejects global flags before the subcommand:
```
$ opa --v1-compatible check policies/declass.rego
Error: unknown command "policies/declass.rego" for "opa"   (exit 1)
```

`_verify_policy` runs in `__init__`, so `DeclassPolicy()` always raises `RuntimeError`. In R1 this cascaded into 177 failed / 906 passed (not the 1067/16 the builder reported).

One-liner fix — revert to master (drop the flag; `opa check` validates parsing, not eval semantics, and passes without it):

```python
# qadar/declass.py line 210 — CORRECT
result = subprocess.run(
    [self._opa_path, "check", str(self._policy_path)],
    capture_output=True,
    text=True,
    timeout=10,
)
```

(Alternative: `[opa, "check", "--v1-compatible", path]` — flag after subcommand. Reverting is preferable: the flag does nothing useful for `check` and only adds fragility.)

## Acceptance criteria (verified, OPA 0.70.0)

- `pytest tests/test_policy.py tests/test_differential.py tests/test_qadar_sinks.py tests/test_qadar_harden1c_phase3.py -q` → **190 passed**.
- `DeclassPolicy()` constructs without `RuntimeError` → **OK**.
- Full suite (ignoring 2 pre-existing collection errors from missing `mcp` module): **1078 passed, 5 failed** (all 5 are pre-existing `test_qadar_native_wiring.py` Rust-kernel probe failures, unrelated to OPA), 1 skipped.
- Manual `opa eval` on PII + external-egress returns `false` (deny) → **confirmed**.
