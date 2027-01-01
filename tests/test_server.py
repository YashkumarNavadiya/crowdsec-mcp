import json
from crowdsec_mcp.server import TOOLS, handle_rpc_request

def test_ping_and_tools():
    assert handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "ping"})["result"] == {}
    assert len(handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]) == len(TOOLS)

def test_crowdsec_dry_run():
    r = handle_rpc_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "crowdsec_decisions", "arguments": {"action": "add", "ip": "1.2.3.4", "dry_run": True}}})
    assert json.loads(r["result"]["content"][0]["text"])["dry_run"] is True
