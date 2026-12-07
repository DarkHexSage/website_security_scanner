from datetime import datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from config import settings
from database import SessionLocal, get_db
from models import Finding, Scan
from routers.auth import get_current_user
from security_scanner import eWPTXScanner
from target_guard import TargetNotAllowed, check_url

router = APIRouter()


class ScanRequest(BaseModel):
    url: str


class ScanResponse(BaseModel):
    scan_id: str
    status: str


@router.post("/create")
def create_scan(
    scan_req: ScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    authorization: str = Header(None),
):
    """Start a new security scan"""
    user = get_current_user(authorization, db)

    url = scan_req.url.strip()
    if len(url) > 2048:
        raise HTTPException(status_code=400, detail="URL too long")

    # Allowlist + SSRF checks (only approved, public targets)
    try:
        check_url(url)
    except TargetNotAllowed as e:
        raise HTTPException(status_code=403, detail=str(e))

    # Abuse limits
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent = db.query(Scan).filter(Scan.user_id == user.id, Scan.started_at >= one_hour_ago).count()
    if recent >= settings.MAX_SCANS_PER_USER_PER_HOUR:
        raise HTTPException(status_code=429,
                            detail=f"Limit of {settings.MAX_SCANS_PER_USER_PER_HOUR} scans per hour reached")
    if db.query(Scan).filter(Scan.user_id == user.id, Scan.status == "running").count():
        raise HTTPException(status_code=429, detail="You already have a scan running")
    if db.query(Scan).filter(Scan.status == "running").count() >= settings.MAX_CONCURRENT_SCANS:
        raise HTTPException(status_code=503, detail="Scanner is busy, try again in a minute")

    scan = Scan(user_id=user.id, url=url, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Sync function -> FastAPI runs it in a worker thread after the response is sent,
    # so a long scan never blocks other requests.
    background_tasks.add_task(run_scan_background, scan.id, url)

    return {"scan_id": scan.id, "status": "running"}


def run_scan_background(scan_id: str, url: str):
    """Runs the scanner with its own DB session (the request's session is closed by now)."""
    db = SessionLocal()
    try:
        scanner = eWPTXScanner(url)
        findings = scanner.run_all_tests()

        for finding in findings:
            db.add(Finding(
                scan_id=scan_id,
                type=finding["type"],
                severity=finding["severity"],
                endpoint=finding.get("endpoint"),
                payload=finding.get("payload"),
                cvss_score=finding.get("cvss"),
                remediation=finding.get("remediation"),
            ))

        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        scan.status = "completed"
        scan.findings_count = len(findings)
        scan.critical_count = len([f for f in findings if f["severity"] == "CRITICAL"])
        scan.completed_at = datetime.utcnow()
        db.commit()
    except Exception as e:
        db.rollback()
        print(f"Scan {scan_id} failed: {type(e).__name__}: {e}")
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "failed"
            scan.completed_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


@router.get("/status/{scan_id}")
def get_scan_status(
    scan_id: str,
    db: Session = Depends(get_db),
    authorization: str = Header(None),
):
    """Get scan status and findings"""
    user = get_current_user(authorization, db)

    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan or scan.user_id != user.id:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()

    return {
        "scan_id": scan_id,
        "url": scan.url,
        "status": scan.status,
        "findings_count": len(findings),
        "critical_count": scan.critical_count,
        "findings": [
            {
                "type": f.type,
                "severity": f.severity,
                "cvss_score": f.cvss_score,
                "endpoint": f.endpoint,
                "payload": f.payload,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }
