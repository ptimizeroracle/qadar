# ToolGuard — Target Architecture (v1 spec)

> Design authority for the v0.3 → v1.0 work. Applies A Philosophy of Software Design:
> deep modules, information hiding, pull complexity downward, define errors out of existence,
> fail-closed by default. The core already exists (Guard.evaluate + risk + normalize + policy +
> ledger). This spec adds the missing product surface WITHOUT leaking complexity into callers.

## 1. The one deep module

`toolguard.Guard` is the single public entrypoint. Everything else is an adapter (above it) or a
plugin (hidden behind it). Callers only ever touch `Guard`.

```
class Guard:
    """Decide whether a tool-call may run, and record the decision.

    The ONLY orchestration surface. Hides normalization, risk classification, policy evaluation,
    the human-approval loop, and ledger writes. Construction wires the plugins; callers never see
    them.

    Guarantees (invariants — tested):
      - evaluate() NEVER returns ALLOW for a call it could not confidently parse (fail-closed).
      - evaluate() NEVER raises for ANY input; malformed input yields a fail-closed Decision.
      - Every returned Decision is appended to the ledger before it is returned.
    """
    def __init__(self, policy: PolicyEngine = BuiltinPolicy(),
                 approver: ApprovalBroker = AutoDeny(),
                 ledger: Ledger = Ledger("./decisions.ldg")) -> None: ...

    async def evaluate(self, tool_call: dict | ToolCall) -> Decision:
        """normalize → classify → policy.decide → (if REQUIRE_APPROVAL) approver.request → ledger.append.
        Returns the final, ledgered Decision. Common case (allow/deny) touches no approval path."""
```

Design notes:
- The approval loop is OFF the common path: only a REQUIRE_APPROVAL decision calls the broker. Keeps
  the common case shortest (Ousterhout).
- `tool_call` accepts a raw dict (any supported schema) OR a pre-built `ToolCall`; normalization is
  pulled downward, not pushed onto callers.

## 2. Hidden plugins (information hiding — the volatile decisions live here)

### PolicyEngine (protocol)
```
class PolicyEngine(Protocol):
    def decide(self, call: NormalizedCall, risk: RiskClass) -> Decision:
        """Pure, deterministic. No I/O, no ledger. Given a normalized call + its risk class,
        return the ALLOW / REQUIRE_APPROVAL / DENY decision with a typed reason and rule id."""
```
Implementations:
- `BuiltinPolicy` — the current default rules (already implemented and tested). Stays the zero-dep default.
- `RegoPolicy(policy_path)` — evaluates OPA/Rego via the `regorus` library (pure-Rust, embeddable, no
  external opa binary). The bundled default.rego MUST reproduce BuiltinPolicy's decisions exactly.
  This is the "policy-as-code" story (OWASP / Staff-JD language). The Guard cannot tell which engine it
  holds — that volatile choice is hidden.

### ApprovalBroker (protocol)
```
class ApprovalBroker(Protocol):
    async def request(self, decision: Decision, call: NormalizedCall) -> ApprovalOutcome:
        """Block until a human resolves a REQUIRE_APPROVAL decision. Returns APPROVED or DENIED.
        MUST fail closed: on timeout, transport error, or ambiguous response → DENIED."""
```
Implementations:
- `AutoDeny` — default. No human wired ⇒ REQUIRE_APPROVAL becomes DENY. Safe default (define-error-out).
- `WebhookApproval(url, timeout_s)` — POSTs the decision to an approver endpoint, awaits approve/deny.
- `CliApproval(timeout_s)` — prompts on a local control channel (for dev/self-hosting).

### Ledger (exists — keep)
`append(decision, call) -> Record` + `verify_chain() -> bool`. Deep module; sha256-chained; tamper-evident.

## 3. Adapters (thin — no policy logic lives here)

### toolguard.mcp.ProxyServer — THE headline product
```
class ProxyServer:
    """A Model Context Protocol proxy that sits between an MCP client and an upstream MCP server.
    For every tools/call it asks the Guard; ALLOW → forward to upstream and stream the result back;
    DENY → return an MCP error to the client, upstream NEVER sees the call; REQUIRE_APPROVAL → hold
    until the broker resolves. All other MCP traffic (initialize, tools/list, resources/*) is passed
    through untouched. Stateless per request."""
    def __init__(self, upstream: UpstreamSpec, guard: Guard) -> None: ...
    async def serve(self, bind: str) -> None: ...
```
- Transport: stdio AND streamable-HTTP (the two MCP transports). Start with stdio (most common for
  local servers: filesystem, shell, db) + HTTP.
- It knows the MCP wire format; it hides that from the Guard. No risk logic here — it only marshals.

### toolguard.integrations.* — thin middleware
- `openai_agents.guard_tools(guard)` — wraps tool execution in the OpenAI Agents SDK.
- Documented MCP-client config snippet (point the client at the proxy instead of the raw server).
  One real, runnable integration is required; others are docs.

## 4. CLI / DX
```
toolguard serve --upstream <cmd|url> [--policy builtin|rego:<path>] [--approve auto|webhook:<url>|cli] [--ledger <path>]
toolguard check '<json tool_call>'      # one-shot: print the Decision (piping / CI use)
toolguard verify-ledger <path>          # verify_chain, exit non-zero on tamper
```
- `serve` is the deploy story: one command puts ToolGuard in front of any MCP server.
- Ship a Dockerfile: `docker run toolguard serve --upstream ...`.

## 5. Error philosophy (Ousterhout)
- Define errors out of existence: unknown schema is not an exception — it is a valid DENY.
- Mask low: normalization/parse failures are absorbed and turned into a fail-closed Decision.
- Crash-with-diagnostics only for truly unrecoverable internal states (e.g. corrupt ledger on write),
  never for hostile input.

## 6. What must NOT change
- `Guard.evaluate` fail-closed + no-raise invariants (v0.2). All 202 existing tests stay green.
- The public API stays: `evaluate` remains callable for the lib use-case (it becomes `Guard().evaluate`).

## 7. Non-goals for v1
- No registry/federation/multi-tenant (that is ContextForge/Docker territory — we are the primitive).
- No GUI. The control surface is CLI + webhook.
