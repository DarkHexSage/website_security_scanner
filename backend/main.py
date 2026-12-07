from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI

from database import engine, Base, SessionLocal
from models import Scan
from routers import scans, auth

# Create tables
Base.metadata.create_all(bind=engine)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Scans that were running when the app stopped will never finish: close them out
    db = SessionLocal()
    try:
        stale = db.query(Scan).filter(Scan.status == "running").all()
        for s in stale:
            s.status = "failed"
            s.completed_at = datetime.utcnow()
        db.commit()
        if stale:
            print(f"Marked {len(stale)} interrupted scan(s) as failed")
    finally:
        db.close()
    print("🚀 App starting...")
    yield
    print("✅ App shutting down...")


# No CORS middleware: the dashboard and the API are served from the same origin
# (the frontend's nginx proxies /security-scanner/api/ to this app), so browsers
# never make cross-origin calls. Docs are disabled on the public deployment.
app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

app.include_router(auth.router, prefix="/api/auth", tags=["auth"])
app.include_router(scans.router, prefix="/api/scans", tags=["scans"])


@app.get("/")
def read_root():
    return {"message": "Web Application Security Audit Platform", "status": "running"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    import uvicorn
    # proxy_headers: trust X-Forwarded-For from nginx (the only thing that can reach this port)
    uvicorn.run(app, host="0.0.0.0", port=8000, proxy_headers=True, forwarded_allow_ips="*")
