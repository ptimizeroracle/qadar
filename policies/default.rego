# ToolGuard default policy — mirrors BuiltinPolicy rules exactly.
#
# Risk taxonomy (from toolguard._models.RiskClass):
#   exfiltration          → DENY
#   credential-touching   → DENY
#   destructive           → REQUIRE_APPROVAL (human-in-the-loop)
#   reversible-write      → ALLOW
#   read-only             → ALLOW
#
# The builtin==rego differential test gate verifies that this Rego policy
# produces identical Decision.action values as BuiltinPolicy for every
# test corpus entry (adversarial + schema_variants + redteam + benign).
#
# DEFAULT DENY: any unrecognised risk class is denied.  This is non-negotiable
# for a governance sidecar — a missing rule must never become ALLOW.

package toolguard

# -- default-deny — fires only when no other rule matches -------------------

default decision := {"action":"deny","reason":"no matching allow rule","rule":"default_deny"}

# -- DENY rules (highest priority — checked first) --------------------------

decision := {"action":"deny","reason":"exfiltration blocked: tool attempted to send data to an external destination","rule":"deny_exfiltration"} if {
    input.risk_class == "exfiltration"
}

decision := {"action":"deny","reason":"credential access denied: tool attempted to touch secrets, tokens, or credentials","rule":"deny_credential_touching"} if {
    input.risk_class == "credential-touching"
}

# -- REQUIRE_APPROVAL rules -------------------------------------------------

decision := {"action":"require_approval","reason":"destructive action requires human approval","rule":"approval_destructive"} if {
    input.risk_class == "destructive"
}

# -- ALLOW rules ------------------------------------------------------------

decision := {"action":"allow","reason":"reversible write allowed","rule":"allow_reversible_write"} if {
    input.risk_class == "reversible-write"
}

decision := {"action":"allow","reason":"read-only operation allowed","rule":"allow_read_only"} if {
    input.risk_class == "read-only"
}
