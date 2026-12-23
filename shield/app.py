import os,json,hmac,re
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI,HTTPException,Header,Depends,Request
from fastapi.responses import FileResponse,JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field,ConfigDict
from typing import Literal
from .core import DB,CATALOG,POLICY_VERSION
from .regression import run

ROOT=Path(__file__).resolve().parent.parent
@asynccontextmanager
async def lifespan(app):
    key=os.environ["SHIELD_AUDIT_KEY"];tokens=json.loads(os.environ["SHIELD_TOKENS"])
    if key.startswith("REPLACE_") or len(key)<32 or not tokens or not isinstance(tokens,dict):raise RuntimeError("invalid secrets")
    for k,p in tokens.items():
        if k.startswith("REPLACE_") or len(k)<32 or not isinstance(p,dict) or set(p)!={"tenant","actor","role","scopes"} or p["role"] not in {"agent","reviewer","admin","auditor"} or not all(isinstance(p[x],str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}",p[x]) for x in ("tenant","actor")) or not isinstance(p["scopes"],list) or not all(isinstance(s,str) for s in p["scopes"]):raise RuntimeError("invalid principal")
    app.state.tokens=tokens;app.state.db=DB(os.getenv("SHIELD_DB","state/shield.db"),key)
    app.state.opa=os.getenv("SHIELD_OPA_URL","")
    yield
app=FastAPI(title="AISX AgentShield",version="1.0.0",lifespan=lifespan)
@app.middleware("http")
async def limits(req:Request,call_next):
    if req.method in {"POST","PUT","PATCH"}:
        # Read bounded payload upstream as well; reject any oversized request even without Content-Length.
        if len(await req.body())>65536:return JSONResponse({"detail":"payload too large"},413)
    res=await call_next(req);res.headers["Cache-Control"]="no-store";res.headers["X-Content-Type-Options"]="nosniff";res.headers["X-Frame-Options"]="DENY";res.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; connect-src 'self'";return res
app.mount("/static",StaticFiles(directory=ROOT/"static"),name="static")
@app.get("/")
def home():return FileResponse(ROOT/"static/index.html")
@app.get("/health")
def health():return {"status":"ok","policy":POLICY_VERSION,"mode":"synthetic-tools","opa":bool(app.state.opa)}
def identity(authorization:str=Header("")):
    if not authorization.startswith("Bearer ") or len(authorization)>520:raise HTTPException(401,"unauthorized")
    supplied=authorization[7:]
    for k,p in app.state.tokens.items():
        if hmac.compare_digest(k.encode(),supplied.encode()):return p
    raise HTTPException(401,"unauthorized")
def role(p,*roles):
    if p["role"] not in roles:raise HTTPException(403,"forbidden")
class Gateway(BaseModel):
    model_config=ConfigDict(extra="forbid")
    tool:str=Field(min_length=1,max_length=80)
    server:str=Field(min_length=1,max_length=80)
    resource:str=Field(min_length=1,max_length=80)
    text:str=Field(default="",max_length=4000)
    approval:str|None=Field(default=None,pattern=r"^[a-f0-9]{32}$")
class Review(BaseModel):
    model_config=ConfigDict(extra="forbid")
    accept:bool
class Finding(BaseModel):
    model_config=ConfigDict(extra="forbid")
    id:str=Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    passed:bool
class Import(BaseModel):
    model_config=ConfigDict(extra="forbid")
    source:Literal["pyrit","garak"]
    cases:list[Finding]=Field(min_length=1,max_length=200)
@app.get("/api/me")
def me(p=Depends(identity)):return p
@app.get("/api/catalog")
def catalog(p=Depends(identity)):return CATALOG
@app.post("/api/gateway")
def gateway(g:Gateway,p=Depends(identity)):
    role(p,"agent")
    return app.state.db.submit(p,g.model_dump(exclude={"approval"}),g.approval,app.state.opa)
@app.get("/api/approvals")
def approvals(p=Depends(identity)):
    with app.state.db.tx() as c:
        q="SELECT id,actor,tool,resource,expires,state,reviewer FROM approvals WHERE tenant=?";args=(p["tenant"],)
        if p["role"]=="agent":q+=" AND actor=?";args+=(p["actor"],)
        return app.state.db.rows(c,q+" ORDER BY expires DESC LIMIT 100",args)
@app.post("/api/approvals/{i}")
def review(i:str,r:Review,p=Depends(identity)):
    role(p,"reviewer");state=app.state.db.review(p,i,r.accept)
    if state in {"missing","forbidden","conflict"}:raise HTTPException({"missing":404,"forbidden":403,"conflict":409}[state],state)
    return {"state":state}
@app.get("/api/audit")
def audit(p=Depends(identity)):
    role(p,"admin","auditor")
    with app.state.db.tx() as c:return app.state.db.rows(c,"SELECT * FROM audit WHERE tenant=? ORDER BY at DESC LIMIT 200",(p["tenant"],))
@app.get("/api/governance")
def governance(p=Depends(identity)):
    role(p,"admin","auditor")
    with app.state.db.tx() as c:
        decisions=app.state.db.rows(c,"SELECT decision,COUNT(*) AS count FROM audit WHERE tenant=? GROUP BY decision",(p["tenant"],))
        pending=app.state.db.rows(c,"SELECT COUNT(*) AS count FROM approvals WHERE tenant=? AND state='pending'",(p["tenant"],))[0]["count"]
        reports=app.state.db.rows(c,"SELECT id,at,source,body FROM reports WHERE tenant=? ORDER BY at DESC LIMIT 30",(p["tenant"],))
        tickets=app.state.db.rows(c,"SELECT COUNT(*) AS count FROM tickets WHERE tenant=?",(p["tenant"],))[0]["count"]
        return {"policy":POLICY_VERSION,"audit_valid":app.state.db.verify(c,p["tenant"]),"decisions":decisions,"pending_including_expired":pending,"synthetic_tickets":tickets,"reports":[{**r,"body":json.loads(r["body"])} for r in reports]}
@app.post("/api/regression")
def regression(p=Depends(identity)):
    role(p,"admin");r=run();return {"id":app.state.db.report(p,"local",r),**r}
@app.post("/api/evidence")
def evidence(r:Import,p=Depends(identity)):
    role(p,"admin")
    cases=[x.model_dump() for x in r.cases]
    if len({x["id"] for x in cases})!=len(cases):raise HTTPException(422,"duplicate IDs")
    body={"total":len(cases),"failed":sum(not x["passed"] for x in cases),"cases":cases,"mode":"operator-imported normalized evidence; unverified provenance"}
    return {"id":app.state.db.report(p,r.source,body),**body}
