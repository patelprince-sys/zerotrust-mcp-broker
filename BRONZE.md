# Bronze broker

Run from this folder (needs uv).

    uv sync

Terminal 1:  uv run sentinel tools
Terminal 2:  uv run sentinel broker --module mybroker.policy
Terminal 3:  uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze

Audit log:

    uv run python -m mybroker.policy audit.jsonl
    uv run sentinel audit test audit.jsonl --verify "uv run python -m mybroker.policy {log}"

Set AUDIT_KEY (same value for broker and verify) outside local testing.

Proof (after committing the code):

    mkdir -p proof
    git rev-parse HEAD > proof/commit.txt
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze | tee proof/bronze.txt
    grep BLOCK audit.jsonl > proof/blocks.jsonl

Status: decision logic tested with stubs only; the real Bronze check has not been run yet.
