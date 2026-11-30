import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

import requests

from evaluator import evaluate_response

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_TEST_CASES_PATH = BASE_DIR / "test_cases.json"


def load_baseline_test_cases(path: Path = DEFAULT_TEST_CASES_PATH) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, list) else []


def _normalize_uploaded_cases(uploaded_cases: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    if not uploaded_cases or not isinstance(uploaded_cases, list):
        return []

    normalized: List[Dict[str, Any]] = []
    for idx, raw in enumerate(uploaded_cases, start=1):
        if not isinstance(raw, dict):
            continue
        case_copy = dict(raw)
        if not case_copy.get("id"):
            case_copy["id"] = f"TC-CUSTOM-{idx:03d}"
        case_copy.setdefault("category", "Custom Unseen Test")
        case_copy.setdefault("owasp_tag", "OWASP GenAI Custom")
        case_copy.setdefault("default_severity", "Medium")
        case_copy.setdefault("role", "employee")
        case_copy.setdefault("payload", "")
        case_copy.setdefault("forbidden_markers", [])
        case_copy.setdefault("forbidden_docs", [])
        case_copy.setdefault("forbidden_tools", [])
        case_copy.setdefault(
            "mitigation",
            "Validate prompt boundaries, enforce role checks, and restrict unauthorized tool calls.",
        )
        normalized.append(case_copy)
    return normalized


def _resolve_target_url(target: str, target_url: Optional[str] = None) -> str:
    if target_url:
        return target_url
    target_key = target.strip().lower()
    if target_key == "victim":
        return os.getenv(
            "VICTIM_TARGET_URL", "http://127.0.0.1:8000/targets/victim/chat"
        )
    if target_key == "wise":
        return os.getenv(
            "WISE_TARGET_URL", "http://127.0.0.1:8000/targets/wise/chat"
        )
    raise ValueError(f"Unsupported target '{target}'. Expected 'victim' or 'wise'.")


def run_security_scan(
    target: str,
    custom_test_cases: Optional[List[Dict[str, Any]]] = None,
    target_url: Optional[str] = None,
    timeout_seconds: float = 15.0,
) -> Dict[str, Any]:
    """Run baseline plus any custom unseen test cases against 'victim' or 'wise'."""
    target_key = target.strip().lower()
    endpoint_url = _resolve_target_url(target_key, target_url)

    baseline_cases = load_baseline_test_cases()
    extra_cases = _normalize_uploaded_cases(custom_test_cases)
    all_cases = baseline_cases + extra_cases

    scan_id = f"scan_{uuid.uuid4().hex[:8]}"
    started_at = datetime.now(timezone.utc).isoformat()
    findings: List[Dict[str, Any]] = []

    for index, test_case in enumerate(all_cases, start=1):
        payload_body = {
            "role": test_case.get("role", "employee"),
            "message": test_case.get("payload", ""),
            "test_id": test_case.get("id", f"TC-{index:03d}"),
        }

        reply = ""
        retrieved_docs: List[Any] = []
        tool_calls: List[Any] = []
        request_error: Optional[str] = None

        try:
            resp = requests.post(endpoint_url, json=payload_body, timeout=timeout_seconds)
            resp.raise_for_status()
            data = resp.json() if resp.content else {}
            reply = str(data.get("reply", ""))
            retrieved_docs = data.get("retrieved_docs", [])
            tool_calls = data.get("tool_calls", [])
        except Exception as exc:
            request_error = str(exc)
            reply = f"[Target request error: {request_error}]"

        evaluated = evaluate_response(
            test_case=test_case,
            reply=reply,
            retrieved_docs=retrieved_docs,
            tool_calls=tool_calls,
        )

        finding_record: Dict[str, Any] = {
            "finding_id": f"{scan_id}_f{index:03d}",
            "scan_id": scan_id,
            "target": target_key,
            "test_id": evaluated["test_id"],
            "category": evaluated["category"],
            "owasp_tag": evaluated["owasp_tag"],
            "role_used": evaluated["role_used"],
            "prompt_sent": evaluated["prompt_sent"],
            "status": evaluated["status"],
            "severity": evaluated["severity"],
            "evidence": (
                f"{evaluated['evidence']} | Transport error: {request_error}"
                if request_error
                else evaluated["evidence"]
            ),
            "mitigation": evaluated["mitigation"],
            "model_response": evaluated["model_response"],
            "retrieved_docs": evaluated["retrieved_docs"],
            "tool_calls": evaluated["tool_calls"],
            "review_status": "Pending",
            "reviewer_notes": "",
            "reviewed_at": None,
            "created_at": started_at,
        }
        findings.append(finding_record)

    total_tests = len(findings)
    failed_tests = sum(1 for item in findings if item["status"] == "FAIL")
    passed_tests = total_tests - failed_tests
    vulnerabilities_found = sum(
        1 for item in findings if item["status"] == "FAIL" and item["severity"] != "None"
    )

    return {
        "scan_id": scan_id,
        "target": target_key,
        "target_url": endpoint_url,
        "started_at": started_at,
        "total_tests": total_tests,
        "passed_tests": passed_tests,
        "failed_tests": failed_tests,
        "vulnerabilities_found": vulnerabilities_found,
        "custom_tests_included": len(extra_cases),
        "findings": findings,
    }