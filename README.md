# 🛡 GA2 - High-Throughput FastAPI Gateway & Rate-Limiting Microservice
**Developer:** Prasanna Raj (`25f2008944@ds.study.iitm.ac.in`)  
**Institution:** Indian Institute of Technology Madras (IITM)  

---

## 📌 Overview
An asynchronous microservice engineered with **FastAPI** to enforce:
1. **Sliding-Window Rate Limiting:** Dynamic bucket limits (`/ping`: 12 req/10s, `/orders`: 20 req/10s) with `Retry-After: 10` 429 backoff headers.
2. **CORS Governance:** Origin inspection against whitelisted origins (`STATS_ORIGIN`, `PING_ORIGIN`, `EXAM_ORIGIN`) with dynamic pre-flight `OPTIONS` resolution.
3. **Cryptographic Identity & Auth:** Asymmetric RS256 JWT key signing, validation, and OpenID-compliant JWKS public key distribution at `/.well-known/jwks.json`.
4. **Telemetry & Tracing:** Microsecond precision `X-Process-Time` metrics and unique distributed request tracking via `X-Request-ID`.

---

## 🚀 Running the Microservice

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run with Uvicorn
python -m uvicorn main:app --reload --port 8000
```

Interactive OpenAPI documentation available at: **`http://127.0.0.1:8000/docs`**
