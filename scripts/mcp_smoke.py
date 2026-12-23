"""Local real MCP transport smoke; requires MCP extra and free port 8000."""
import os,sys,json,tempfile,subprocess,asyncio,time,urllib.request
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
root=Path(__file__).resolve().parents[1]
async def main():
    with tempfile.TemporaryDirectory() as d:
        token="m"*40
        env={**os.environ,"SHIELD_DB":d+"/db","SHIELD_AUDIT_KEY":"k"*48,"SHIELD_TOKENS":json.dumps({token:{"tenant":"demo","actor":"mcp","role":"agent","scopes":["status:read","ticket:write"]}}),"SHIELD_OPA_URL":"","SHIELD_AGENT_TOKEN":token}
        p=subprocess.Popen([sys.executable,"-m","uvicorn","shield.app:app","--host","127.0.0.1","--port","8000"],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                if p.poll() is not None:raise RuntimeError("gateway startup failed or port in use")
                try:urllib.request.urlopen("http://127.0.0.1:8000/health",timeout=.2);break
                except Exception:await asyncio.sleep(.1)
            else:raise RuntimeError("gateway readiness timeout")
            async with asyncio.timeout(20):
                async with stdio_client(StdioServerParameters(command=sys.executable,args=["-m","shield.mcp_server"],cwd=str(root),env={"SHIELD_AGENT_TOKEN":token})) as (r,w):
                    async with ClientSession(r,w) as session:
                        await session.initialize()
                        tools=await session.list_tools()
                        assert {t.name for t in tools.tools}=={"inspect_status","retrieve_document","create_demo_ticket"}
                        a=await session.call_tool("inspect_status",{"text":"hello"})
                        b=await session.call_tool("retrieve_document",{"text":"hello"})
                        c=await session.call_tool("create_demo_ticket",{"text":"demo"})
                        assert not a.isError and not b.isError and not c.isError
                        assert '"allow"' in str(a.content) and '"block"' in str(b.content) and '"review"' in str(c.content)
                        print("PASS: real MCP stdio list + call; allow, denied scope, human review through live localhost Uvicorn.")
        finally:p.terminate();p.wait(timeout=10)
if __name__=="__main__":asyncio.run(main())
