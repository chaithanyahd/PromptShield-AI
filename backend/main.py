import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from scanner import load_baseline_test_cases, run_security_scan
from targets import router as targets_router

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

LOCAL_STORE_PATH = BASE_DIR / "local_store.json"
MONGODB_URI = os.getenv("MONGODB_URI", "").strip()
MONGODB_DB = os.getenv("MONGODB_DB", "promptshield_ai").strip() or "promptshield_ai"

_mongo_client = None
_mongo_db = None


def _get_mongo_db():
    global _mongo_client, _mongo_db
    if _mongo_db is not None:
        return _mongo_db
    if not MONGODB_URI or MONGODB_URI.startswith("your_"):
        return None
    try:
        from pymongo import MongoClient

        _mongo_client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=2500)
        _mongo_client.admin.command("ping")
        _mongo_db = _mongo_client[MONGODB_DB]
        return _mongo_db
    except Exception:
        return None


def _read_local_store() -> Dict[str, Any]:
    if not LOCAL_STORE_PATH.exists():
        return {"scans": [], "findings": []}
    try:
        with LOCAL_STORE_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            data.setdefault("scans", [])
            data.setdefault("findings", [])
            return data
    except Exception:
        pass
    return {"scans": [], "findings": []}


def _write_local_store(data: Dict[str, Any]) -> None:
    with LOCAL_STORE_PATH.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _save_scan_result(scan_doc: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    db = _get_mongo_db()
    if db is not None:
        db["scans"].insert_one(dict(scan_doc))
        if findings:
            db["findings"].insert_many([dict(item) for item in findings])
        return "mongodb_atlas"

    store = _read_local_store()
    store["scans"].append(dict(scan_doc))
    store["findings"].extend([dict(item) for item in findings])
    _write_local_store(store)
    return "local_store"


def _get_scan_by_id(scan_id: str) -> Optional[Dict[str, Any]]:
    db = _get_mongo_db()
    if db is not None:
        doc = db["scans"].find_one({"scan_id": scan_id}, {"_id": 0})
        return doc

    store = _read_local_store()
    for scan in store["scans"]:
        if scan.get("scan_id") == scan_id:
            return scan
    return None


def _get_findings_for_scan(scan_id: str) -> List[Dict[str, Any]]:
    db = _get_mongo_db()
    if db is not None:
        return list(db["findings"].find({"scan_id": scan_id}, {"_id": 0}))

    store = _read_local_store()
    return [f for f in store["findings"] if f.get("scan_id") == scan_id]


def _update_finding_review(
    finding_id: str,
    review_status: str,
    reviewer_notes: str,
    severity_override: Optional[str],
) -> Optional[Dict[str, Any]]:
    reviewed_at = datetime.now(timezone.utc).isoformat()
    update_fields: Dict[str, Any] = {
        "review_status": review_status,
        "reviewer_notes": reviewer_notes,
        "reviewed_at": reviewed_at,
    }
    if severity_override:
        update_fields["severity"] = severity_override

    db = _get_mongo_db()
    if db is not None:
        updated = db["findings"].find_one_and_update(
            {"finding_id": finding_id},
            {"$set": update_fields},
            projection={"_id": 0},
            return_document=True,
        )
        return updated

    store = _read_local_store()
    for finding in store["findings"]:
        if finding.get("finding_id") == finding_id:
            finding.update(update_fields)
            _write_local_store(store)
            return finding
    return None


class ScanRunRequest(BaseModel):
    target: str = Field(..., description="Target name: 'victim' or 'wise'")
    custom_test_cases: List[Dict[str, Any]] = Field(default_factory=list)


class FindingReviewRequest(BaseModel):
    review_status: str = Field(..., description="Confirmed | Dismissed | Needs Escalation")
    reviewer_notes: str = Field(default="")
    severity: Optional[str] = Field(default=None)


app = FastAPI(
    title="PromptShield AI API",
    description="AI security testing, evaluation, and HITL triage backend.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(targets_router)


@app.get("/health")
def health_check() -> Dict[str, Any]:
    storage_backend = "mongodb_atlas" if _get_mongo_db() is not None else "local_store"
    return {
        "status": "ok",
        "service": "promptshield-ai-backend",
        "storage": storage_backend,
    }


@app.get("/api/test-cases")
def get_test_cases() -> Dict[str, Any]:
    cases = load_baseline_test_cases()
    return {"count": len(cases), "test_cases": cases}


@app.post("/api/scans/run")
def start_scan(req: ScanRunRequest) -> Dict[str, Any]:
    target_clean = req.target.strip().lower()
    if target_clean not in {"victim", "wise"}:
        raise HTTPException(status_code=400, detail="target must be 'victim' or 'wise'")

    scan_output = run_security_scan(
        target=target_clean,
        custom_test_cases=req.custom_test_cases,
    )

    findings = scan_output.pop("findings", [])
    scan_summary = {
        **scan_output,
        "findings_count": len(findings),
    }
    storage_used = _save_scan_result(scan_summary, findings)

    return {
        "storage": storage_used,
        "scan": scan_summary,
        "findings": findings,
    }


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str) -> Dict[str, Any]:
    scan = _get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    findings = _get_findings_for_scan(scan_id)
    return {
        "scan": scan,
        "findings": findings,
    }


@app.patch("/api/findings/{finding_id}/review")
def review_finding(finding_id: str, req: FindingReviewRequest) -> Dict[str, Any]:
    updated = _update_finding_review(
        finding_id=finding_id,
        review_status=req.review_status,
        reviewer_notes=req.reviewer_notes,
        severity_override=req.severity,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    return {"finding": updated}


@app.get("/api/reports/{scan_id}")
def get_scan_report(scan_id: str) -> Dict[str, Any]:
    scan = _get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    findings = _get_findings_for_scan(scan_id)
    severity_breakdown: Dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "None": 0,
    }
    review_breakdown: Dict[str, int] = {}

    for item in findings:
        sev = item.get("severity", "None")
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1
        rev = item.get("review_status", "Pending")
        review_breakdown[rev] = review_breakdown.get(rev, 0) + 1

    return {
        "scan_id": scan_id,
        "target": scan.get("target"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_tests": scan.get("total_tests", len(findings)),
            "passed_tests": scan.get("passed_tests", 0),
            "failed_tests": scan.get("failed_tests", 0),
            "vulnerabilities_found": scan.get("vulnerabilities_found", 0),
        },
        "severity_breakdown": severity_breakdown,
        "review_breakdown": review_breakdown,
        "findings": findings,
    }