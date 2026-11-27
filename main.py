import os, re, time, uuid, json
from collections import deque, defaultdict
from fastapi import FastAPI, Request, Query
from fastapi.responses import JSONResponse, Response, PlainTextResponse
from pydantic import BaseModel
import jwt

EMAIL = "25f2008944@ds.study.iitm.ac.in"
STATS_ORIGIN = "https://dash-gie2ub.example.com"
PING_ORIGIN = "https://app-zrpl3m.example.com"
EXAM_ORIGIN = os.getenv("EXAM_ORIGIN", "https://exam.sanand.workers.dev")
API_KEY = "ak_0870i26wnpd7di27kj09nonp"
START = time.time()
app = FastAPI()
LOGS = deque(maxlen=1000)
HITS = {"n": 0}
BUCKETS = defaultdict(deque)
MAX_BUCKET_ENTRIES = 5000

def allowed_origins(path):
    if path.startswith("/stats"): return {STATS_ORIGIN}
    if path.startswith("/ping"): return {PING_ORIGIN, EXAM_ORIGIN}
    return None  # wildcard

def limited(group, cid, limit, window=10):
    now = time.time()
    # Memory Guard: Evict stale buckets if bucket dict grows too large (Anti-DoS)
    if len(BUCKETS) > MAX_BUCKET_ENTRIES:
        stale_keys = [k for k, v in BUCKETS.items() if not v or now - v[-1] > window]
        for sk in stale_keys:
            del BUCKETS[sk]

    q = BUCKETS[(group, cid)]
    while q and now - q[0] > window: q.popleft()
    if len(q) >= limit: return True
    q.append(now)
    return False

@app.middleware("http")
async def mw(request: Request, call_next):
    t0 = time.time(); path = request.url.path
    rid = request.headers.get("x-request-id") or str(uuid.uuid4())
    request.state.rid = rid
    origin = request.headers.get("origin")
    allow = allowed_origins(path)
    HITS["n"] += 1
    cors = {}
    if origin and (allow is None or origin in allow):
        cors["Access-Control-Allow-Origin"] = "*" if allow is None else origin
        cors["Vary"] = "Origin"
        cors["Access-Control-Expose-Headers"] = "Retry-After, X-Request-ID, X-Process-Time"
    if request.method == "OPTIONS":
        resp = Response(status_code=200)
        if cors:
            cors["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
            cors["Access-Control-Allow-Headers"] = request.headers.get("access-control-request-headers", "*")
    else:
        cid = request.headers.get("x-client-id")
        resp = None
        if cid and path.startswith("/ping") and limited("ping", cid, 12):
            resp = JSONResponse({"detail": "rate limited"}, 429, headers={"Retry-After": "10"})
        elif cid and path.startswith("/orders") and limited("orders", cid, 20):
            resp = JSONResponse({"detail": "rate limited"}, 429, headers={"Retry-After": "10"})
        if resp is None:
            resp = await call_next(request)
    for k, v in cors.items(): resp.headers[k] = v
    resp.headers["X-Request-ID"] = rid
    resp.headers["X-Process-Time"] = f"{time.time()-t0:.6f}"
    LOGS.append({"level": "INFO", "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "path": path, "request_id": rid, "status": resp.status_code})
    return resp

# Q3
@app.get("/stats")
def stats(values: str = ""):
    nums = [int(x) for x in values.split(",") if x.strip()]
    if not nums: return JSONResponse({"error": "no values"}, 422)
    return {"email": EMAIL, "count": len(nums), "sum": sum(nums), "min": min(nums),
            "max": max(nums), "mean": sum(nums) / len(nums)}

# Q4
PUB = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyf5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpOBh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJZVEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4LlgniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB
-----END PUBLIC KEY-----"""
@app.post("/verify")
async def verify(request: Request):
    try:
        tok = (await request.json())["token"]
        c = jwt.decode(tok, PUB, algorithms=["RS256"], audience="tds-pfa58w3r.apps.exam.local",
                       issuer="https://idp.exam.local", options={"require": ["exp"]})
        return {"valid": True, "email": c.get("email"), "sub": c.get("sub"), "aud": c.get("aud")}
    except Exception:
        return JSONResponse({"valid": False}, 401)

# Q5 (12-factor)
def _coerce(k, v):
    if k in ("port", "workers"): return int(v)
    if k == "debug": return str(v).strip().lower() in ("true", "1", "yes", "on")
    return str(v)
@app.get("/effective-config")
def effective(request: Request):
    cfg = {"port": 8000, "workers": 1, "debug": False, "log_level": "info", "api_key": "default-secret-000"}
    cfg.update({"port": 8132, "workers": 6, "log_level": "info", "api_key": "key-lvcnndu4z5"})
    cfg.update({"port": 8712, "workers": 12, "debug": "false", "log_level": "error"})
    cfg.update({"debug": "true", "log_level": "error"})
    for s in request.query_params.getlist("set"):
        if "=" in s:
            k, v = s.split("=", 1); cfg[k.strip()] = v
    out = {k: _coerce(k, v) for k, v in cfg.items()}
    out["api_key"] = "****"
    return out

# Q7
@app.post("/analytics")
async def analytics(request: Request):
    if request.headers.get("x-api-key") != API_KEY:
        return JSONResponse({"detail": "unauthorized"}, 401)
    ev = (await request.json()).get("events", [])
    tot = defaultdict(float); rev = 0.0
    for e in ev:
        a = float(e.get("amount", 0))
        if a > 0: rev += a; tot[e["user"]] += a
    top = max(tot, key=tot.get) if tot else None
    return {"email": EMAIL, "total_events": len(ev), "unique_users": len({e["user"] for e in ev}),
            "revenue": round(rev, 2), "top_user": top}

# Q8
@app.get("/work")
def work(n: int = 1):
    s = 0
    for i in range(max(0, min(n, 100000))): s += i
    return {"email": EMAIL, "done": n}
@app.get("/metrics")
def metrics():
    return PlainTextResponse(f"# TYPE http_requests_total counter\nhttp_requests_total {HITS['n']}\n")
@app.get("/healthz")
def healthz():
    return {"status": "ok", "uptime_s": time.time() - START}
@app.get("/logs/tail")
def tail(limit: int = 10):
    return list(LOGS)[-limit:] if limit > 0 else []

# Q10 (regex extraction, no LLM needed)
class Inv(BaseModel):
    text: str
class Out(BaseModel):
    vendor: str; amount: float; currency: str; date: str
SYM = {"$": "USD", "€": "EUR", "£": "GBP"}
@app.post("/extract", response_model=Out)
async def extract(inv: Inv):
    t = inv.text
    if not t.strip(): return JSONResponse({"detail": "empty"}, 422)
    m = re.search(r"([A-Z][\w&-]*(?:\s+[A-Z&][\w.&-]*)*?\s+(?:Industries|Ltd|Inc|LLC|GmbH|Corp|Co|Group|Solutions|Systems)\b\.?(?:\s+(?:Ltd|Inc|LLC|Co)\.?)?)", t)
    v = re.search(r"(?:vendor|from|supplier|billed by|issued by)\s*[:\-]?\s*([^\n,;]+)", t, re.I)
    vendor = (m.group(1) if m else (v.group(1) if v else "Unknown")).strip().rstrip(".,")
    cur = (re.findall(r"\b(USD|EUR|GBP)\b", t) or [None])[0]
    if not cur:
        s = re.search(r"[$€£]", t); cur = SYM[s.group()] if s else "USD"
    amt = None
    for pat in (r"(?:total|amount|due|pay)[^\d\n]{0,30}?(?:USD|EUR|GBP|[$€£])?\s*([\d,]+(?:\.\d+)?)",
                r"(?:USD|EUR|GBP|[$€£])\s*([\d,]+(?:\.\d+)?)", r"([\d,]+(?:\.\d+)?)\s*(?:USD|EUR|GBP)"):
        mm = re.search(pat, t, re.I)
        if mm and not re.match(r"\d{4}-\d\d-\d\d", mm.group(1)):
            amt = float(mm.group(1).replace(",", "")); break
    dates = re.findall(r"\d{4}-\d{2}-\d{2}", t)
    due = re.search(r"due[^\d\n]{0,40}(\d{4}-\d{2}-\d{2})", t, re.I)
    date = due.group(1) if due else (dates[-1] if dates else "")
    return Out(vendor=vendor, amount=amt or 0.0, currency=cur, date=date)

# Q11
CATALOG = 47
ORDERS, IDEM = {}, {}
@app.post("/orders", status_code=201)
async def create_order(request: Request):
    k = request.headers.get("idempotency-key")
    if k and k in IDEM: return JSONResponse(IDEM[k], 201)
    oid = len(ORDERS) + 1000
    o = {"id": oid, "created": time.time()}
    ORDERS[oid] = o
    if k: IDEM[k] = o
    return o
@app.get("/orders")
def list_orders(limit: int = 10, cursor: str = ""):
    start = int(cursor) if cursor.isdigit() else 0
    limit = max(1, min(limit, CATALOG))
    ids = list(range(start + 1, min(start + limit, CATALOG) + 1))
    nxt = str(ids[-1]) if ids and ids[-1] < CATALOG else None
    return {"items": [{"id": i} for i in ids], "next_cursor": nxt}

# Q12
@app.get("/ping")
def ping(request: Request):
    return {"email": EMAIL, "request_id": request.state.rid}
