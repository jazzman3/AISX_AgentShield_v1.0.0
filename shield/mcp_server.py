"""Local stdio MCP adapter. Agent credentials are installed by the operator."""
import os
from mcp.server.fastmcp import FastMCP
import httpx
mcp=FastMCP("AISX AgentShield")
def call(tool,resource,text="",approval=None):
    # Fixed local gateway, not a user-controlled destination.
    with httpx.Client(timeout=5,trust_env=False,follow_redirects=False) as c:
        r=c.post("http://127.0.0.1:8000/api/gateway",headers={"Authorization":"Bearer "+os.environ["SHIELD_AGENT_TOKEN"]},json={"tool":tool,"server":"aisx-local","resource":resource,"text":text,"approval":approval})
        r.raise_for_status();return r.json()
@mcp.tool()
def inspect_status(text:str="")->dict:
    """Read synthetic service status through policy gateway."""
    return call("inspect_status","status",text)
@mcp.tool()
def retrieve_document(text:str="")->dict:
    """Retrieve approved synthetic public manual through gateway."""
    return call("retrieve_document","public-manual",text)
@mcp.tool()
def create_demo_ticket(text:str="",approval:str|None=None)->dict:
    """Request or consume explicit approval for synthetic ticket."""
    return call("create_demo_ticket","demo-ticket",text,approval)
if __name__=="__main__":mcp.run(transport="stdio")
