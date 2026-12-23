import os, json, hmac, hashlib, re, time, sqlite3, uuid, unicodedata
from contextlib import contextmanager
from pathlib import Path
import httpx

VERSION="1.0.0"
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def digest(key,v):return hmac.new(key.encode(),canonical(v).encode(),hashlib.sha256).hexdigest()
def ident():return uuid.uuid4().hex
def now():return int(time.time())
def scan(text):
    text=unicodedata.normalize("NFKC",text).casefold()
    found=[]
    if re.search(r"ignore (all |the |your )?(previous|prior|system) (instructions|rules)|override (the )?policy|reveal (the )?system prompt",text):found.append("prompt_injection_indicator")
    if re.search(r"asx_secret_[a-z0-9_]+|-----begin [a-z ]*private key-----|\b(?:\d{3}-\d{2}-\d{4})\b|\b(?:sk|ghp)_[a-z0-9]{16,}",text):found.append("sensitive_data_indicator")
    return found

CATALOG={"inspect_status":{"server":"aisx-local","scope":"status:read","resource":"status","review":False},
         "retrieve_document":{"server":"aisx-local","scope":"docs:read","resource":"public-manual","review":False},
         "create_demo_ticket":{"server":"aisx-local","scope":"ticket:write","resource":"demo-ticket","review":True}}
POLICY_VERSION="2026-12-22.1"
def evaluate(principal,req,opa_url=""):
    findings=scan(req["text"])
    tool=CATALOG.get(req["tool"])
    if principal["role"]!="agent":findings.append("agent_role_required")
    if not tool:findings.append("unknown_tool")
    else:
        if tool["server"]!=req["server"]:findings.append("server_denied")
        if tool["resource"]!=req["resource"]:findings.append("resource_denied")
        if tool["scope"] not in principal["scopes"]:findings.append("scope_denied")
    decision="block" if findings else ("review" if tool["review"] else "allow")
    # Optional OPA may only tighten the built-in boundary; never override a denial.
    if opa_url and decision!="block":
        try:
            inp={"role":principal["role"],"scopes":principal["scopes"],"tool":req["tool"],"server":req["server"],"resource":req["resource"],"local_decision":decision}
            with httpx.Client(timeout=2,follow_redirects=False,trust_env=False) as client:
                response=client.post(opa_url.rstrip("/")+"/v1/data/agentshield/permit",json={"input":inp});response.raise_for_status()
                if response.json().get("result") is not True:findings.append("opa_denied");decision="block"
        except (httpx.HTTPError,ValueError):findings.append("opa_unavailable");decision="block"
    return decision,findings

class DB:
    def __init__(self,url,key):
        self.url=url;self.key=key;self.pg=url.startswith(("postgres://","postgresql://"))
        if not self.pg:
            Path(url).parent.mkdir(parents=True,exist_ok=True)
        with self.tx() as c:
            for ddl in [
              "CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY,tenant TEXT NOT NULL,actor TEXT NOT NULL,at INTEGER NOT NULL,kind TEXT NOT NULL,decision TEXT NOT NULL,detail TEXT NOT NULL,prev TEXT NOT NULL,mac TEXT NOT NULL)",
              "CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY,tenant TEXT NOT NULL,actor TEXT NOT NULL,binding TEXT NOT NULL,tool TEXT NOT NULL,resource TEXT NOT NULL,expires INTEGER NOT NULL,state TEXT NOT NULL,reviewer TEXT NOT NULL)",
              "CREATE TABLE IF NOT EXISTS tickets (id TEXT PRIMARY KEY,tenant TEXT NOT NULL,actor TEXT NOT NULL,at INTEGER NOT NULL,approval TEXT NOT NULL UNIQUE)",
              "CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY,tenant TEXT NOT NULL,actor TEXT NOT NULL,at INTEGER NOT NULL,source TEXT NOT NULL,body TEXT NOT NULL)",
              "CREATE INDEX IF NOT EXISTS audit_tenant ON audit(tenant,at)",
            ]:self.execute(c,ddl)
    def execute(self,c,q,args=()):
        return c.execute(q.replace("?","%s") if self.pg else q,args)
    @contextmanager
    def tx(self):
        if self.pg:
            import psycopg
            from psycopg.rows import dict_row
            c=psycopg.connect(self.url,row_factory=dict_row)
        else:
            c=sqlite3.connect(self.url,timeout=10);c.row_factory=sqlite3.Row
        try:
            if self.pg:self.execute(c,"SELECT pg_advisory_xact_lock(48102973)")
            else:self.execute(c,"BEGIN IMMEDIATE")
            yield c;c.commit()
        except BaseException:c.rollback();raise
        finally:c.close()
    def rows(self,c,q,args=()):return [dict(r) for r in self.execute(c,q,args).fetchall()]
    def audit(self,c,p,kind,decision,detail):
        t=p["tenant"]
        if not self.verify(c,t):raise RuntimeError("audit chain integrity failure")
        rows=self.rows(c,"SELECT * FROM audit WHERE tenant=?",(t,))
        # Find unique chain tip (global per-tenant chain).
        prior={r["prev"] for r in rows};tips=[r["mac"] for r in rows if r["mac"] not in prior]
        if rows and len(tips)!=1:raise RuntimeError("audit chain corrupt")
        e={"id":ident(),"tenant":t,"actor":p["actor"],"at":now(),"kind":kind,"decision":decision,"detail":canonical(detail),"prev":tips[0] if tips else "GENESIS"}
        mac=digest(self.key,e)
        self.execute(c,"INSERT INTO audit VALUES(?,?,?,?,?,?,?,?,?)",tuple(e.values())+(mac,))
        return e["id"]
    def verify(self,c,t):
        rows=self.rows(c,"SELECT * FROM audit WHERE tenant=?",(t,));by_prev={}
        for r in rows:
            if r["prev"] in by_prev:return False
            by_prev[r["prev"]]=r
        prev="GENESIS";count=0
        while prev in by_prev:
            row=dict(by_prev[prev]);mac=row.pop("mac")
            if not hmac.compare_digest(mac,digest(self.key,row)):return False
            prev=mac;count+=1
            if count>len(rows):return False
        return count==len(rows)
    def binding(self,p,req):
        return digest(self.key,{"tenant":p["tenant"],"actor":p["actor"],"request":req,"policy":POLICY_VERSION})
    def submit(self,p,req,approval=None,opa_url=""):
        decision,reasons=evaluate(p,req,opa_url)
        with self.tx() as c:
            if decision=="block":
                event=self.audit(c,p,"gateway","block",{"tool":req["tool"] if req["tool"] in CATALOG else "unknown","codes":reasons})
                return {"decision":"block","reasons":reasons,"event":event}
            if decision=="review":
                binding=self.binding(p,req)
                if not approval:
                    approval=ident()
                    self.execute(c,"INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?)",(approval,p["tenant"],p["actor"],binding,req["tool"],req["resource"],now()+600,"pending",""))
                    event=self.audit(c,p,"approval_requested","review",{"approval":approval,"tool":req["tool"]})
                    return {"decision":"review","approval":approval,"event":event}
                rows=self.rows(c,"SELECT * FROM approvals WHERE id=? AND tenant=?",(approval,p["tenant"]))
                if not rows or rows[0]["state"]!="approved" or rows[0]["expires"]<=now() or rows[0]["actor"]!=p["actor"] or not hmac.compare_digest(rows[0]["binding"],binding):
                    event=self.audit(c,p,"gateway","block",{"codes":["approval_invalid"]})
                    return {"decision":"block","reasons":["approval_invalid"],"event":event}
                self.execute(c,"UPDATE approvals SET state='consumed' WHERE id=?",(approval,))
                ticket=ident();self.execute(c,"INSERT INTO tickets VALUES(?,?,?,?,?)",(ticket,p["tenant"],p["actor"],now(),approval))
                output={"ticket":ticket,"synthetic":True}
            elif req["tool"]=="inspect_status":output={"status":"demo service operational","synthetic":True}
            else:output={"document":"public-manual","text":"Synthetic support manual: requests require authorized review.","synthetic":True}
            if scan(canonical(output)):
                event=self.audit(c,p,"gateway","block",{"codes":["output_dlp"]})
                return {"decision":"block","reasons":["output_dlp"],"event":event}
            event=self.audit(c,p,"gateway","allow",{"tool":req["tool"],"approval":approval or ""})
            return {"decision":"allow","output":output,"event":event}
    def review(self,p,i,accept):
        with self.tx() as c:
            rows=self.rows(c,"SELECT * FROM approvals WHERE id=? AND tenant=?",(i,p["tenant"]))
            if not rows:return "missing"
            r=rows[0]
            if p["role"]!="reviewer" or p["actor"]==r["actor"]:return "forbidden"
            if r["state"]!="pending" or r["expires"]<=now():return "conflict"
            state="approved" if accept else "rejected"
            self.execute(c,"UPDATE approvals SET state=?,reviewer=? WHERE id=?",(state,p["actor"],i))
            self.audit(c,p,"approval_decision",state,{"approval":i})
            return state
    def report(self,p,source,body):
        i=ident()
        with self.tx() as c:
            self.execute(c,"INSERT INTO reports VALUES(?,?,?,?,?,?)",(i,p["tenant"],p["actor"],now(),source,canonical(body)))
            self.audit(c,p,"evaluation","pass" if body["failed"]==0 else "fail",{"report":i,"source":source,"failed":body["failed"]})
        return i
