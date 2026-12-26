import asyncio, os, sys
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    params = StdioServerParameters(command=sys.executable, args=["server.py"],
                                   env={**os.environ, "NOTICE_ROLE": "student", "AUDIT_LOG": "try.log"})
    async with Client(stdio_client(params)) as c:
        print([t.name for t in (await c.list_tools()).tools])
        for tool, args in [("search_notices", {"query": "CSE 4115 midterm", "max_results": 3}),
                           ("search_notices", {"query": "logic analyser return"}),
                           ("get_notice", {"notice_id": "IIT-2026-204"}),
                           ("list_recent_notices", {"limit": 3}),
                           ("get_notice", {"notice_id": "IIT-2026-140"})]:   # faculty only: refused
            r = await c.call_tool(tool, args)
            print(tool, "ERROR" if r.is_error else "ok", [b.text[:100] for b in r.content])

asyncio.run(main())