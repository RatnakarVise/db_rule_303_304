from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Dict, Optional, Any
import re
import json

app = FastAPI(
    title="ABAP Rule 303 & 304 Replacement — Remove SET EXTENDED CHECK and BREAK-POINT",
    version="1.0"
)

# --- Rule descriptions ---
RULE_303 = "Remove obsolete SET EXTENDED CHECK statement"
RULE_304 = "BREAK-POINT statements not allowed in ABAP for Cloud / Key Users"

# --- Models ---
class Finding(BaseModel):
    pgm_name: Optional[str] = None
    inc_name: Optional[str] = None
    type: Optional[str] = None
    name: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    issue_type: Optional[str] = None
    severity: Optional[str] = None
    line: Optional[int] = None
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None


class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = ""
    start_line: Optional[int] = 0
    end_line: Optional[int] = 0
    code: Optional[str] = ""
    rule_303_304_findings: Optional[List[Finding]] = None


# --- Regex patterns ---
SET_EXT_CHECK_RE = re.compile(
    r"\bSET\s+EXTENDED\s+CHECK\b", re.IGNORECASE
)
BREAKPOINT_RE = re.compile(
    r"\bBREAK-POINT\b", re.IGNORECASE
)


# --- Utility functions ---
def line_of_offset(text: str, off: int) -> int:
    return text.count("\n", 0, off) + 1


def snippet_at(text: str, start: int, end: int) -> str:
    s = max(0, start - 60)
    e = min(len(text), end + 60)
    return text[s:e].replace("\n", "\\n")


# --- Suggestion builder ---
def make_suggestion_for_rule(rule_no: int, stmt_text: str) -> str:
    if rule_no == 303:
        return (
            f"Remove obsolete '{stmt_text.strip()}' statement. "
            f"SET EXTENDED CHECK is no longer supported in modern ABAP syntax."
        )
    elif rule_no == 304:
        return (
            f"Remove or comment out '{stmt_text.strip()}' — "
            f"BREAK-POINT is not allowed in ABAP for Cloud or Key User restricted language versions."
        )
    return ""


# --- Core scan logic ---
def scan_unit(unit: Unit) -> Dict[str, Any]:
    src = unit.code or ""
    findings: List[Dict[str, Any]] = []

    # --- Rule 303: SET EXTENDED CHECK ---
    for m in SET_EXT_CHECK_RE.finditer(src):
        stmt_text = m.group(0)
        finding = {
            "pgm_name": unit.pgm_name,
            "inc_name": unit.inc_name,
            "type": unit.type,
            "name": unit.name,
            "start_line": unit.start_line,
            "end_line": unit.end_line,
            "issue_type": "Rule303_SetExtendedCheck",
            "severity": "warning",
            "line": line_of_offset(src, m.start()),
            "message": "Obsolete SET EXTENDED CHECK statement found.",
            "suggestion": make_suggestion_for_rule(303, stmt_text),
            "snippet": snippet_at(src, m.start(), m.end()),
            "meta": {
                "rule": 303,
                "original_statement": stmt_text.strip(),
                "replacement_action": "Remove the statement entirely.",
                "note": RULE_303
            },
        }
        findings.append(finding)

    # --- Rule 304: BREAK-POINT ---
    for m in BREAKPOINT_RE.finditer(src):
        stmt_text = m.group(0)
        finding = {
            "pgm_name": unit.pgm_name,
            "inc_name": unit.inc_name,
            "type": unit.type,
            "name": unit.name,
            "start_line": unit.start_line,
            "end_line": unit.end_line,
            "issue_type": "Rule304_BreakPointUsage",
            "severity": "error",
            "line": line_of_offset(src, m.start()),
            "message": "BREAK-POINT usage detected. Not allowed in ABAP for Cloud / Key Users.",
            "suggestion": make_suggestion_for_rule(304, stmt_text),
            "snippet": snippet_at(src, m.start(), m.end()),
            "meta": {
                "rule": 304,
                "original_statement": stmt_text.strip(),
                "replacement_action": "Remove or comment out the BREAK-POINT statement.",
                "note": RULE_304
            },
        }
        findings.append(finding)

    obj = unit.model_dump()
    obj["rule_303_304_findings"] = findings
    return obj


# --- Endpoint ---
@app.post("/remediate-array")
async def scan_set_extended_check_and_breakpoint(units: List[Unit]):
    results = []
    for u in units:
        res = scan_unit(u)
        if res["rule_303_304_findings"]:
            results.append(res)
    return results


@app.get("/health")
async def health():
    return {"ok": True, "rules": [303, 304]}
