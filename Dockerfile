# ToolGuard — deterministic tool-call governance sidecar
#
# Build:
#   docker build -t toolguard .
#
# Run:
#   docker run --rm toolguard toolguard check '{"tool":"shell","arguments":{"cmd":"ls"}}'
#   docker run --rm -v $(pwd)/policies:/policies toolguard toolguard check \
#     --policy rego:/policies/default.rego '{"tool":"shell","arguments":{"cmd":"ls"}}'
#
# Serve (MCP proxy):
#   docker run --rm toolguard toolguard serve --upstream "python3 /app/upstream.py"
#
# Verify:
#   docker run --rm -v $(pwd)/decisions.ldg:/ledger/decisions.ldg toolguard \
#     toolguard verify-ledger /ledger/decisions.ldg

# -- build stage -----------------------------------------------------------
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml ./
COPY toolguard/ toolguard/
COPY integrations/ integrations/
COPY policies/ policies/

# Install as a proper (non-editable) package so files end up in site-packages
RUN pip install --no-cache-dir . && \
    pip install --no-cache-dir '.[mcp]' || true

# -- runtime stage ----------------------------------------------------------
FROM python:3.12-slim

# Create non-root user
RUN addgroup --system toolguard && \
    adduser --system --no-create-home --ingroup toolguard toolguard

WORKDIR /app

# Make workdir writable for the toolguard user
RUN chown toolguard:toolguard /app

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin/toolguard /usr/local/bin/toolguard

# Create ledger directory with correct ownership
RUN mkdir -p /ledger && chown toolguard:toolguard /ledger
RUN mkdir -p /policies && chown toolguard:toolguard /policies

USER toolguard

# Entrypoint is the toolguard CLI
ENTRYPOINT ["toolguard"]
CMD ["--help"]
