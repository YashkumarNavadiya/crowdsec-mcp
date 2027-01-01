# crowdsec-mcp

[![PyPI](https://img.shields.io/pypi/v/crowdsec-mcp.svg)](https://pypi.org/project/crowdsec-mcp/) [![CI](https://github.com/YashkumarNavadiya/crowdsec-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/crowdsec-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Zero-dependency MCP server for CrowdSec IPS decisions, alerts, bouncers, and hub.

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "crowdsec": {
      "command": "uvx",
      "args": [
        "crowdsec-mcp"
      ],
      "env": {
        "CROWDSEC_MCP_ALLOWED_ROOTS": "your-crowdsec-mcp-allowed-roots",
        "CROWDSEC_MCP_BIN": "your-crowdsec-mcp-bin"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install crowdsec-mcp
crowdsec-mcp           # stdio (default)
crowdsec-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (6)

| Tool | Description | Parameters |
|---|---|---|
| `crowdsec_status` | Check cscli binary availability | — |
| `crowdsec_decisions` | List, add, or delete CrowdSec ban decisions (supports dry_run) | `action`*, `ip`, `duration`, `dry_run` |
| `crowdsec_alerts` | List or inspect CrowdSec security alerts (supports dry_run) | `limit`, `dry_run` |
| `crowdsec_bouncers` | List registered CrowdSec bouncers (supports dry_run) | `dry_run` |
| `crowdsec_machines` | List registered CrowdSec machines (supports dry_run) | `dry_run` |
| `crowdsec_metrics` | Inspect CrowdSec parser/bucket metrics (supports dry_run) | `dry_run` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `CROWDSEC_MCP_ALLOWED_ROOTS` | No | No | Optional path-separated allowed root directories |
| `CROWDSEC_MCP_BIN` | No | No | Optional path override for cscli |

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/crowdsec-mcp -->
