import os,json,secrets,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
def run():
    # Stable audit key required if reusing DB; demo default is fresh per launch.
    os.environ.setdefault("SHIELD_AUDIT_KEY",secrets.token_urlsafe(48))
    os.environ.setdefault("SHIELD_DB","state/demo-"+secrets.token_hex(6)+".db")
    if "SHIELD_TOKENS" not in os.environ:
        keys={}
        for role in ["agent","reviewer","admin","auditor"]:
            token=secrets.token_urlsafe(32);keys[token]={"tenant":"demo","actor":role,"role":role,"scopes":["status:read","docs:read","ticket:write"] if role=="agent" else []}
            print(role+": "+token,flush=True)
        os.environ["SHIELD_TOKENS"]=json.dumps(keys)
    import uvicorn
    uvicorn.run("shield.app:app",host="127.0.0.1",port=8000)
if __name__=="__main__":run()
