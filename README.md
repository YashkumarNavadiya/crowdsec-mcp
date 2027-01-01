# crowdsec-mcp

[![crowdsec-mcp MCP server](https://mcprush.com/badge/crowdsec-mcp/card.svg)](https://mcprush.com/to/crowdsec-mcp?ref=badge)

Zero-dependency MCP server for CrowdSec IPS decisions, alerts, bouncers, and hub.

## Quickstart

```bash
pip install crowdsec-mcp
crowdsec-mcp           # stdio (default)
crowdsec-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (6)

- `crowdsec_status` — Check cscli binary availability
- `crowdsec_decisions` — List, add, or delete CrowdSec ban decisions (supports dry_run)
- `crowdsec_alerts` — List or inspect CrowdSec security alerts (supports dry_run)
- `crowdsec_bouncers` — List registered CrowdSec bouncers (supports dry_run)
- `crowdsec_machines` — List registered CrowdSec machines (supports dry_run)
- `crowdsec_metrics` — Inspect CrowdSec parser/bucket metrics (supports dry_run)

## Environment Variables

- `CROWDSEC_MCP_ALLOWED_ROOTS`: Optional path-separated allowed root directories
- `CROWDSEC_MCP_BIN`: Optional path override for cscli

<!-- mcp-name: io.github.YashkumarNavadiya/crowdsec-mcp -->
