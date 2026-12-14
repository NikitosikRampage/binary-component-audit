import sys
import unittest
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parent

class McpContract(unittest.IsolatedAsyncioTestCase):
    async def test_catalog_calls(self):
        transport = StdioTransport(command=sys.executable, args=[str(ROOT / "mcp_tools.py")])
        async with Client(transport) as client:
            names = {tool.name for tool in await client.list_tools()}
            self.assertEqual(names, {"find_component", "candidate_versions", "patch_metadata"})
            signature = await client.call_tool("find_component", {"indicators": ["Electron/43.8.1"]})
            self.assertEqual(signature.data["component"], "Electron")
            versions = await client.call_tool("candidate_versions", {"component": "Electron"})
            self.assertGreaterEqual(len(versions.data["references"]), 3)
            for cve in versions.data["cves"]:
                advisory = await client.call_tool("patch_metadata", {"cve": cve})
                self.assertEqual(advisory.data["patch"]["id"], cve)
            unknown = await client.call_tool("candidate_versions", {"component": "unknown"})
            self.assertEqual(unknown.data, {"ok": False, "error": "unknown_component"})
            unknown = await client.call_tool("patch_metadata", {"cve": "unknown"})
            self.assertEqual(unknown.data, {"ok": False, "error": "unknown_cve"})
