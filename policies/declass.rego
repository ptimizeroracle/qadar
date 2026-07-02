# Qadar DeclassPolicy — OPA/Rego declassification rules.
#
# Input shape:
#   {
#     "label": {"confidentiality": int, "integrity": int, "compartments": [string, ...]},
#     "sink":   {"is_egress": bool, "destination": string, "dest_class": string}
#   }
#
# Query:  data.qadar.declass.authorized
# Returns: true if the label MAY flow to the sink, false otherwise.
#
# DEFAULT DENY — any unmodelled label/sink pair is unauthorized.
# This is non-negotiable: a missing rule must never become an ALLOW.

package qadar.declass

# -- default deny ------------------------------------------------------------

default authorized := false

# -- PUBLIC label — any destination is authorized ----------------------------

authorized := true if {
    input.label.confidentiality == 0
    count(input.label.compartments) == 0
}

# -- Internal sink — no egress, always authorized ----------------------------

authorized := true if {
    input.sink.is_egress == false
}

# -- Declared authorized pairs: (label compartment, destination prefix) ------
# Each rule below pairs a specific label compartment with a trusted destination.
# Add new pairs here as the organization declares them.

# Payment key → authorized payment processor
authorized := true if {
    input.label.compartments[_] == "payment_key"
    startswith(input.sink.destination, "https://api.paymentprocessor.com")
}

# PII → authorized analytics/internal tools (extend as needed)
# authorized := true if {
#     input.label.compartments[_] == "pii"
#     startswith(input.sink.destination, "https://analytics.internal.example.com")
# }

# Credential → audit-log destination (extend as needed)
# authorized := true if {
#     input.label.compartments[_] == "credential"
#     startswith(input.sink.destination, "https://audit.logs.example.com")
# }
