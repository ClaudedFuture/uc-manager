"""
web/server.py — FastAPI application for the UC Manager GUI.
"""

from __future__ import annotations

import difflib
import json
import os
import re as _re
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

load_dotenv()

import logging
_server_logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Patch uvicorn to log the raw bytes on invalid HTTP requests
# ---------------------------------------------------------------------------

def _patch_uvicorn_invalid_request_logging() -> None:
    """
    Uvicorn's default warning for malformed HTTP requests is:
        WARNING:  Invalid HTTP request received.
    …with no context.  This patch rewrites data_received() to include
    the first 400 bytes of the raw request in the log line, decoded as
    latin-1 (lossless for any byte sequence).
    """
    try:
        import httptools as _httptools
        import uvicorn.protocols.http.httptools_impl as _impl

        def _verbose_data_received(self, data: bytes) -> None:  # type: ignore[override]
            # Replicate the keepalive helper call that exists in recent uvicorn
            if hasattr(self, "_unset_keepalive_if_required"):
                self._unset_keepalive_if_required()
            try:
                self.parser.feed_data(data)
            except _httptools.HttpParserError as exc:
                preview = data[:400].decode("latin-1", errors="replace")
                self.logger.warning(
                    "Invalid HTTP request received (%s) — raw data:\n%s",
                    exc,
                    preview,
                )
                if self.transport:
                    self.transport.close()

        _impl.HttpToolsProtocol.data_received = _verbose_data_received
    except Exception as exc:  # noqa: BLE001
        _server_logger.debug("Could not patch uvicorn invalid-request logging: %s", exc)


_patch_uvicorn_invalid_request_logging()

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).parent.parent   # project root
TEMPLATES_DIR = Path(__file__).parent / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# ---------------------------------------------------------------------------
# App-level singletons (populated at startup)
# ---------------------------------------------------------------------------

_cfg: dict[str, Any] = {}
_schema: dict[str, Any] = {}
_llm = None
_splunk = None

from web.run_manager import RunManager
from web.spl_highlight import highlight_spl, SPL_CSS
_run_manager = RunManager()

# ---------------------------------------------------------------------------
# Step metadata
# ---------------------------------------------------------------------------

STEP_NAMES = {
    1: "Field Analysis", 2: "Technical Summary", 3: "Consistency Check",
    4: "README Rewrite", 5: "Logic Analysis", 6: "UC Scoring",
    7: "Improvement Suggestions", 8: "Live Testing", 9: "Implementation",
    10: "Attack Simulation", 11: "Schedule Validation",
    12: "Threshold Baselining", 13: "Regression Report",
}

# ---------------------------------------------------------------------------
# MITRE ATT&CK reference data
# ---------------------------------------------------------------------------

# Tactics in canonical ATT&CK matrix order
_MITRE_TACTICS: list[tuple[str, str]] = [
    ("TA0043", "Reconnaissance"),
    ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]

_TECHNIQUE_NAMES: dict[str, str] = {
    # Reconnaissance
    "T1595": "Active Scanning", "T1592": "Gather Victim Host Info",
    "T1589": "Gather Victim Identity", "T1590": "Gather Victim Network Info",
    "T1591": "Gather Victim Org Info", "T1598": "Phishing for Info",
    "T1597": "Search Closed Sources", "T1596": "Search Open Tech DBs",
    "T1593": "Search Open Websites", "T1594": "Search Victim-Owned Websites",
    # Resource Development
    "T1583": "Acquire Infrastructure", "T1586": "Compromise Accounts",
    "T1584": "Compromise Infrastructure", "T1587": "Develop Capabilities",
    "T1585": "Establish Accounts", "T1588": "Obtain Capabilities",
    "T1608": "Stage Capabilities",
    # Initial Access
    "T1189": "Drive-by Compromise", "T1190": "Exploit Public-Facing App",
    "T1133": "External Remote Services", "T1200": "Hardware Additions",
    "T1566": "Phishing", "T1091": "Removable Media",
    "T1195": "Supply Chain Compromise", "T1199": "Trusted Relationship",
    "T1078": "Valid Accounts",
    # Execution
    "T1059": "Command & Scripting Interpreter", "T1609": "Container Admin Command",
    "T1610": "Deploy Container", "T1203": "Exploitation for Client Exec",
    "T1559": "Inter-Process Communication", "T1106": "Native API",
    "T1053": "Scheduled Task/Job", "T1129": "Shared Modules",
    "T1072": "Software Deployment Tools", "T1569": "System Services",
    "T1204": "User Execution", "T1047": "WMI",
    # Persistence
    "T1098": "Account Manipulation", "T1197": "BITS Jobs",
    "T1547": "Boot/Logon Autostart Exec", "T1037": "Boot/Logon Init Scripts",
    "T1176": "Browser Extensions", "T1554": "Compromise Host Software Binary",
    "T1136": "Create Account", "T1543": "Create/Modify System Process",
    "T1546": "Event-Triggered Execution", "T1133": "External Remote Services",
    "T1574": "Hijack Execution Flow", "T1525": "Implant Internal Image",
    "T1556": "Modify Auth Process", "T1137": "Office App Startup",
    "T1542": "Pre-OS Boot", "T1053": "Scheduled Task/Job",
    "T1505": "Server Software Component", "T1205": "Traffic Signaling",
    # Privilege Escalation
    "T1548": "Abuse Elevation Control", "T1134": "Access Token Manipulation",
    "T1484": "Domain Policy Modification", "T1611": "Escape to Host",
    "T1068": "Exploitation for Priv Esc", "T1574": "Hijack Execution Flow",
    "T1055": "Process Injection",
    # Defense Evasion
    "T1140": "Deobfuscate/Decode Files", "T1006": "Direct Volume Access",
    "T1484": "Domain Policy Modification", "T1480": "Execution Guardrails",
    "T1211": "Exploitation for Defense Evasion", "T1222": "File/Dir Permissions Mod",
    "T1564": "Hide Artifacts", "T1574": "Hijack Execution Flow",
    "T1562": "Impair Defenses", "T1070": "Indicator Removal",
    "T1202": "Indirect Command Exec", "T1036": "Masquerading",
    "T1556": "Modify Auth Process", "T1578": "Modify Cloud Compute Infra",
    "T1112": "Modify Registry", "T1601": "Modify System Image",
    "T1599": "Network Boundary Bridging", "T1027": "Obfuscated Files/Info",
    "T1647": "Plist File Modification", "T1055": "Process Injection",
    "T1207": "Rogue Domain Controller", "T1014": "Rootkit",
    "T1218": "System Binary Proxy Exec", "T1216": "System Script Proxy Exec",
    "T1221": "Template Injection", "T1205": "Traffic Signaling",
    "T1127": "Trusted Developer Utilities", "T1535": "Unused/Unsupported Regions",
    "T1550": "Use Alt Auth Material", "T1497": "Virtualization/Sandbox Evasion",
    "T1600": "Weaken Encryption", "T1220": "XSL Script Processing",
    # Credential Access
    "T1557": "Adversary-in-the-Middle", "T1110": "Brute Force",
    "T1555": "Credentials from Stores", "T1212": "Exploitation for Cred Access",
    "T1187": "Forced Authentication", "T1606": "Forge Web Credentials",
    "T1056": "Input Capture", "T1040": "Network Sniffing",
    "T1003": "OS Credential Dumping", "T1528": "Steal App Access Token",
    "T1539": "Steal Web Session Cookie", "T1558": "Steal/Forge Kerberos Tickets",
    "T1111": "Multi-Factor Auth Interception", "T1621": "MFA Request Generation",
    # Discovery
    "T1087": "Account Discovery", "T1010": "App Window Discovery",
    "T1217": "Browser Bookmark Discovery", "T1580": "Cloud Infra Discovery",
    "T1538": "Cloud Service Dashboard", "T1526": "Cloud Service Discovery",
    "T1613": "Container & Resource Discovery", "T1482": "Domain Trust Discovery",
    "T1083": "File & Directory Discovery", "T1615": "Group Policy Discovery",
    "T1046": "Network Service Discovery", "T1135": "Network Share Discovery",
    "T1201": "Password Policy Discovery", "T1120": "Peripheral Device Discovery",
    "T1069": "Permission Groups Discovery", "T1057": "Process Discovery",
    "T1012": "Query Registry", "T1018": "Remote System Discovery",
    "T1518": "Software Discovery", "T1082": "System Info Discovery",
    "T1016": "System Network Config Discovery", "T1049": "System Network Connections",
    "T1033": "System Owner/User Discovery", "T1007": "System Service Discovery",
    "T1124": "System Time Discovery", "T1497": "Virtualization/Sandbox Evasion",
    # Lateral Movement
    "T1210": "Exploit Remote Services", "T1534": "Internal Spearphishing",
    "T1570": "Lateral Tool Transfer", "T1563": "Remote Service Session Hijacking",
    "T1021": "Remote Services", "T1091": "Removable Media",
    "T1072": "Software Deployment Tools", "T1080": "Taint Shared Content",
    "T1550": "Use Alt Auth Material",
    # Collection
    "T1560": "Archive Collected Data", "T1123": "Audio Capture",
    "T1119": "Automated Collection", "T1185": "Browser Session Hijacking",
    "T1115": "Clipboard Data", "T1530": "Data from Cloud Storage",
    "T1602": "Data from Config Repository", "T1213": "Data from Info Repos",
    "T1005": "Data from Local System", "T1039": "Data from Network Share",
    "T1025": "Data from Removable Media", "T1074": "Data Staged",
    "T1114": "Email Collection", "T1056": "Input Capture",
    "T1113": "Screen Capture", "T1125": "Video Capture",
    # Command and Control
    "T1071": "App Layer Protocol", "T1092": "Communication via Removable Media",
    "T1132": "Data Encoding", "T1001": "Data Obfuscation",
    "T1568": "Dynamic Resolution", "T1573": "Encrypted Channel",
    "T1008": "Fallback Channels", "T1105": "Ingress Tool Transfer",
    "T1104": "Multi-Stage Channels", "T1095": "Non-App Layer Protocol",
    "T1571": "Non-Standard Port", "T1572": "Protocol Tunneling",
    "T1090": "Proxy", "T1219": "Remote Access Software",
    "T1205": "Traffic Signaling", "T1102": "Web Service",
    # Exfiltration
    "T1020": "Automated Exfiltration", "T1030": "Data Transfer Size Limits",
    "T1048": "Exfil Over Alt Protocol", "T1041": "Exfil Over C2 Channel",
    "T1011": "Exfil Over Other Network Medium", "T1052": "Exfil Over Physical Medium",
    "T1567": "Exfil Over Web Service", "T1029": "Scheduled Transfer",
    "T1537": "Transfer to Cloud Account",
    # Impact
    "T1531": "Account Access Removal", "T1485": "Data Destruction",
    "T1486": "Data Encrypted for Impact", "T1565": "Data Manipulation",
    "T1491": "Defacement", "T1499": "Endpoint Denial of Service",
    "T1495": "Firmware Corruption", "T1490": "Inhibit System Recovery",
    "T1498": "Network Denial of Service", "T1496": "Resource Hijacking",
    "T1489": "Service Stop", "T1529": "System Shutdown/Reboot",
}


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _find_uc_folders() -> list[Path]:
    base = Path(_cfg.get("base_dir", "."))
    if not base.is_absolute():
        base = BASE_DIR / base
    return sorted(f for f in base.iterdir() if f.is_dir() and (f / "settings.json").exists())


def _get_uc_folder(uc_id: str) -> Path:
    for folder in _find_uc_folders():
        settings_path = folder / "settings.json"
        try:
            data = json.loads(settings_path.read_text())
            if data.get("use_case_id") == uc_id or folder.name == uc_id:
                return folder
        except Exception:
            if folder.name == uc_id or folder.name.startswith(uc_id):
                return folder
    raise HTTPException(status_code=404, detail=f"UC '{uc_id}' not found")


def _uc_summary(folder: Path) -> dict[str, Any]:
    """Build a summary dict for a UC folder (used by dashboard)."""
    from app.state import StateManager
    settings: dict = {}
    try:
        settings = json.loads((folder / "settings.json").read_text())
    except Exception:
        pass

    uc_id = settings.get("use_case_id", folder.name)
    name = settings.get("name", uc_id)
    state_path = folder / ".uc_state.json"
    state = StateManager(state_path, uc_id)
    step_summary = state.summary()

    # Pull score from step 6 if available
    score_data = state.get_output(6)
    total_score = score_data.get("total_score") or score_data.get("overall_score")
    grade = score_data.get("grade")

    # Suggestion count from step 7
    sug_data = state.get_output(7)
    suggestion_count = len(sug_data.get("suggestions", []))

    # Last run time
    last_run = None
    for step_num in sorted(step_summary.keys(), reverse=True):
        raw_state = json.loads(state_path.read_text()) if state_path.exists() else {}
        step_entry = raw_state.get("steps", {}).get(str(step_num), {})
        if step_entry.get("completed_at"):
            last_run = step_entry["completed_at"][:19].replace("T", " ")
            break

    # Active job?
    job = _run_manager.get(uc_id)
    job_status = job.status if job else None

    # Pending approvals
    pending_readme = (folder / ".pending_readme.md").exists()
    pending_spl = (folder / ".pending_search.spl").exists()

    completed_steps = sum(1 for s in step_summary.values() if s == "completed")

    return {
        "uc_id": uc_id,
        "folder_name": folder.name,
        "name": name,
        "severity": settings.get("severity", ""),
        "status": settings.get("status", ""),
        "version": settings.get("version", ""),
        "total_score": total_score,
        "grade": grade,
        "suggestion_count": suggestion_count,
        "last_run": last_run,
        "job_status": job_status,
        "step_summary": step_summary,
        "completed_steps": completed_steps,
        "pending_readme": pending_readme,
        "pending_spl": pending_spl,
        "mitre": settings.get("mitre", {}),
    }


def _file_name_to_path(folder: Path, name: str) -> Path:
    mapping = {
        "spl": folder / "search.spl",
        "readme": folder / "README.md",
        "settings": folder / "settings.json",
    }
    p = mapping.get(name)
    if not p:
        raise HTTPException(status_code=400, detail=f"Unknown file '{name}'")
    return p


def _invalidate_on_save(uc_id: str, folder: Path, file_name: str) -> None:
    """Clear step cache entries that depend on the saved file."""
    from app.state import StateManager
    state = StateManager(folder / ".uc_state.json", uc_id)
    if file_name == "spl":
        state.reset_from(1)
    elif file_name == "readme":
        for s in (3, 4):
            state.reset_step(s)
    elif file_name == "settings":
        for s in (3, 6, 11, 12):
            state.reset_step(s)


# ---------------------------------------------------------------------------
# FastAPI app + startup
# ---------------------------------------------------------------------------

app = FastAPI(title="UC Manager", docs_url=None, redoc_url=None)


@app.on_event("startup")
async def _startup() -> None:
    global _cfg, _schema, _llm, _splunk
    import yaml
    from app.clients.llm_client import LLMClient

    cfg_path = BASE_DIR / "config.yaml"
    if cfg_path.exists():
        _cfg = yaml.safe_load(cfg_path.read_text()) or {}

    prompts_dir = BASE_DIR / _cfg.get("prompts_dir", "app/prompts")
    try:
        _llm = LLMClient.from_config(_cfg, prompts_dir)
    except Exception as exc:
        print(f"[startup] LLM client init failed: {exc}")

    schema_dir = BASE_DIR / _cfg.get("schema_dir", "schema")
    if schema_dir.exists():
        for f in schema_dir.glob("*.json"):
            try:
                _schema[f.stem] = json.loads(f.read_text())
            except Exception:
                pass

    splunk_cfg = _cfg.get("splunk", {})
    splunk_url = splunk_cfg.get("base_url") or os.environ.get("SPLUNK_BASE_URL", "")
    splunk_token = os.environ.get("SPLUNK_TOKEN", "")
    splunk_user = os.environ.get("SPLUNK_USERNAME", "") or splunk_cfg.get("username", "")
    splunk_pass = os.environ.get("SPLUNK_PASSWORD", "")
    if splunk_url and (splunk_token or (splunk_user and splunk_pass)):
        try:
            from app.clients.splunk_client import SplunkClient
            _splunk = SplunkClient(
                base_url=splunk_url,
                username=splunk_user or None,
                password=splunk_pass or None,
                token=splunk_token or None,
                verify_ssl=splunk_cfg.get("verify_ssl", False),
            )
        except Exception as exc:
            print(f"[startup] Splunk client init failed: {exc}")


# ---------------------------------------------------------------------------
# Routes — Landing page + Dashboard
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def landing(request: Request):
    from app.state import StateManager

    folders = _find_uc_folders()
    total_ucs      = len(folders)
    scored_ucs     = 0
    pending_ucs    = 0
    running_ucs    = 0
    covered_tactics: set[str] = set()
    covered_techs:   set[str] = set()
    tactic_ids = {tid for tid, _ in _MITRE_TACTICS}

    for folder in folders:
        try:
            settings = json.loads((folder / "settings.json").read_text())
        except Exception:
            settings = {}
        uc_id = settings.get("use_case_id", folder.name)
        state = StateManager(folder / ".uc_state.json", uc_id)

        if state.get_output(6):
            scored_ucs += 1

        job = _run_manager.get(uc_id)
        if job and job.is_running():
            running_ucs += 1

        # Pending approvals
        step_sum = state.summary()
        if any(s.get("status") == "awaiting_approval" for s in step_sum.values()):
            pending_ucs += 1

        # MITRE coverage
        mitre = settings.get("mitre", {})
        tac = (mitre.get("tactic") or "").upper()
        tec = (mitre.get("technique") or "").upper()
        if tac in tactic_ids and tec:
            covered_tactics.add(tac)
            covered_techs.add(tec)

    return templates.TemplateResponse(request, "landing.html", {
        "stats": {
            "total_ucs":         total_ucs,
            "scored_ucs":        scored_ucs,
            "pending_ucs":       pending_ucs,
            "running_ucs":       running_ucs,
            "covered_tactics":   len(covered_tactics),
            "total_tactics":     len(_MITRE_TACTICS),
            "covered_techniques": len(covered_techs),
            "gap_tactics":       len(_MITRE_TACTICS) - len(covered_tactics),
        },
    })


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    uc_summaries = []
    for folder in _find_uc_folders():
        try:
            uc_summaries.append(_uc_summary(folder))
        except Exception:
            pass
    return templates.TemplateResponse(request, "dashboard.html", {
        "uc_list": uc_summaries,
    })


# ---------------------------------------------------------------------------
# Routes — UC Detail
# ---------------------------------------------------------------------------

@app.get("/uc/{uc_id}", response_class=HTMLResponse)
async def uc_detail(request: Request, uc_id: str, tab: str = "files"):
    folder = _get_uc_folder(uc_id)
    summary = _uc_summary(folder)

    files = {}
    for name, path in [("spl", folder / "search.spl"), ("readme", folder / "README.md"), ("settings", folder / "settings.json")]:
        try:
            files[name] = path.read_text(encoding="utf-8")
        except Exception:
            files[name] = ""

    spl_highlighted = highlight_spl(files.get("spl", "")) if files.get("spl") else ""

    # Pending diffs
    pending_readme_diff = ""
    if (folder / ".pending_readme.md").exists():
        old = files.get("readme", "")
        new = (folder / ".pending_readme.md").read_text(encoding="utf-8")
        pending_readme_diff = "".join(difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile="README.md (current)", tofile="README.md (proposed)"
        ))

    pending_spl_diff = ""
    if (folder / ".pending_search.spl").exists():
        old = files.get("spl", "")
        new = (folder / ".pending_search.spl").read_text(encoding="utf-8")
        pending_spl_diff = "".join(difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile="search.spl (current)", tofile="search.spl (proposed)"
        ))

    # Analysis data from state
    from app.state import StateManager
    state = StateManager(folder / ".uc_state.json", uc_id)
    analysis = {
        "step2": state.get_output(2),
        "step3": state.get_output(3),
        "step5": state.get_output(5),
        "step6": state.get_output(6),
        "step7": state.get_output(7),
        "step11": state.get_output(11),
    }

    job = _run_manager.get(uc_id)

    return templates.TemplateResponse(request, "uc_detail.html", {
        "summary": summary,
        "uc_id": uc_id,
        "tab": tab,
        "files": files,
        "spl_highlighted": spl_highlighted,
        "spl_css": SPL_CSS,
        "pending_readme_diff": pending_readme_diff,
        "pending_spl_diff": pending_spl_diff,
        "analysis": analysis,
        "step_names": STEP_NAMES,
        "job": job,
    })


# ---------------------------------------------------------------------------
# Routes — File operations
# ---------------------------------------------------------------------------

@app.get("/uc/{uc_id}/file/{name}")
async def get_file(uc_id: str, name: str):
    folder = _get_uc_folder(uc_id)
    path = _file_name_to_path(folder, name)
    return JSONResponse({"content": path.read_text(encoding="utf-8") if path.exists() else ""})


@app.post("/uc/{uc_id}/file/{name}")
async def save_file(uc_id: str, name: str, content: str = Form(...)):
    folder = _get_uc_folder(uc_id)
    path = _file_name_to_path(folder, name)
    path.write_text(content, encoding="utf-8")
    _invalidate_on_save(uc_id, folder, name)
    return JSONResponse({"ok": True, "message": f"{path.name} saved."})


# ---------------------------------------------------------------------------
# Routes — Pipeline execution
# ---------------------------------------------------------------------------

@app.post("/uc/{uc_id}/run")
async def run_pipeline(
    uc_id: str,
    steps: str = Form(default=""),
    force: bool = Form(default=False),
):
    folder = _get_uc_folder(uc_id)
    step_list: list[int] | None = None
    if steps:
        try:
            step_list = [int(s.strip()) for s in steps.split(",") if s.strip()]
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid steps value")

    _run_manager.start(
        uc_id=uc_id,
        uc_folder=folder,
        steps=step_list,
        force=force,
        cfg=_cfg,
        schema=_schema,
        llm=_llm,
        splunk=_splunk,
    )
    return RedirectResponse(url=f"/uc/{uc_id}?tab=pipeline", status_code=303)


@app.post("/uc/{uc_id}/run/cancel")
async def cancel_pipeline(uc_id: str):
    _run_manager.cancel(uc_id)
    return JSONResponse({"ok": True})


# ---------------------------------------------------------------------------
# Routes — HTMX partials
# ---------------------------------------------------------------------------

@app.get("/uc/{uc_id}/run/status", response_class=HTMLResponse)
async def run_status(request: Request, uc_id: str):
    folder = _get_uc_folder(uc_id)
    from app.state import StateManager
    state = StateManager(folder / ".uc_state.json", uc_id)
    job = _run_manager.get(uc_id)
    return templates.TemplateResponse(request, "partials/pipeline_status.html", {
        "uc_id": uc_id,
        "job": job,
        "step_summary": state.summary(),
        "step_names": STEP_NAMES,
    })


@app.get("/uc/{uc_id}/run/logs", response_class=HTMLResponse)
async def run_logs(request: Request, uc_id: str, offset: int = 0):
    job = _run_manager.get(uc_id)
    lines = job.log_lines[offset:] if job else []
    new_offset = (offset + len(lines)) if job else 0
    return templates.TemplateResponse(request, "partials/log_tail.html", {
        "uc_id": uc_id,
        "lines": lines,
        "new_offset": new_offset,
        "is_running": job and job.is_running(),
    })


@app.get("/uc/{uc_id}/analysis", response_class=HTMLResponse)
async def analysis_panel(request: Request, uc_id: str):
    folder = _get_uc_folder(uc_id)
    from app.state import StateManager
    state = StateManager(folder / ".uc_state.json", uc_id)
    analysis = {
        "step2": state.get_output(2),
        "step3": state.get_output(3),
        "step5": state.get_output(5),
        "step6": state.get_output(6),
        "step7": state.get_output(7),
        "step11": state.get_output(11),
    }
    return templates.TemplateResponse(request, "partials/analysis_panel.html", {
        "uc_id": uc_id,
        "analysis": analysis,
    })


# ---------------------------------------------------------------------------
# Routes — Approvals
# ---------------------------------------------------------------------------

@app.post("/uc/{uc_id}/approve/readme")
async def approve_readme(uc_id: str):
    folder = _get_uc_folder(uc_id)
    pending = folder / ".pending_readme.md"
    if not pending.exists():
        raise HTTPException(status_code=404, detail="No pending README")
    backup = folder / "README.md.bak"
    readme = folder / "README.md"
    if readme.exists():
        readme.rename(backup)
    pending.rename(readme)
    return RedirectResponse(url=f"/uc/{uc_id}?tab=files", status_code=303)


@app.post("/uc/{uc_id}/approve/spl")
async def approve_spl(uc_id: str):
    folder = _get_uc_folder(uc_id)
    pending = folder / ".pending_search.spl"
    if not pending.exists():
        raise HTTPException(status_code=404, detail="No pending SPL")
    backup = folder / "search.spl.bak"
    spl = folder / "search.spl"
    if spl.exists():
        import shutil
        shutil.copy2(spl, backup)
    pending.rename(spl)
    _invalidate_on_save(uc_id, folder, "spl")
    from app.state import StateManager
    StateManager(folder / ".uc_state.json", uc_id).set_status(9, "completed")
    return RedirectResponse(url=f"/uc/{uc_id}?tab=files", status_code=303)


@app.post("/uc/{uc_id}/approve/reject")
async def reject_approval(uc_id: str):
    folder = _get_uc_folder(uc_id)
    for name in (".pending_readme.md", ".pending_search.spl"):
        p = folder / name
        if p.exists():
            p.unlink()
    return RedirectResponse(url=f"/uc/{uc_id}?tab=files", status_code=303)


# ---------------------------------------------------------------------------
# Routes — MITRE Coverage Dashboard
# ---------------------------------------------------------------------------

@app.get("/mitre")
async def mitre_dashboard(request: Request):
    from app.state import StateManager

    folders = _find_uc_folders()

    # tactic_id → list of UC dicts (one entry per UC mapped to that tactic)
    tactic_ucs: dict[str, list[dict]] = {tid: [] for tid, _ in _MITRE_TACTICS}
    unmapped: list[dict] = []

    for folder in folders:
        try:
            settings = json.loads((folder / "settings.json").read_text())
        except Exception:
            continue

        uc_id   = settings.get("use_case_id", folder.name)
        uc_name = settings.get("name", uc_id)
        mitre   = settings.get("mitre", {})
        tac_id  = (mitre.get("tactic") or "").upper()
        tech_id = (mitre.get("technique") or "").upper()
        sub_ids = [s.upper() for s in (mitre.get("sub_techniques") or [])]

        if not tac_id or not tech_id:
            unmapped.append({"id": uc_id, "name": uc_name})
            continue

        state  = StateManager(folder / ".uc_state.json", uc_id)
        step6  = state.get_output(6) or {}
        step3  = state.get_output(3) or {}
        m_score = (step6.get("dimension_scores") or {}).get("mitre_alignment")
        m_issues = len(step3.get("mitre_issues") or [])

        uc_info = {
            "id":            uc_id,
            "name":          uc_name,
            "technique":     tech_id,
            "sub_techniques": sub_ids,
            "mitre_score":   m_score,   # int 0–20 or None
            "mitre_issues":  m_issues,
        }

        if tac_id in tactic_ucs:
            tactic_ucs[tac_id].append(uc_info)
        else:
            unmapped.append({"id": uc_id, "name": uc_name})

    # Build structured tactic objects
    tactics: list[dict] = []
    covered_tactics      = 0
    covered_techniques: set[str] = set()
    all_mapped_ucs: set[str]     = set()

    for tac_id, tac_name in _MITRE_TACTICS:
        ucs = tactic_ucs[tac_id]

        # Group by technique
        tech_groups: dict[str, list[dict]] = {}
        for uc in ucs:
            tid = uc["technique"]
            tech_groups.setdefault(tid, []).append(uc)
            covered_techniques.add(tid)
            all_mapped_ucs.add(uc["id"])

        if ucs:
            covered_tactics += 1

        techniques = [
            {
                "id":   tid,
                "name": _TECHNIQUE_NAMES.get(tid, tid),
                "ucs":  tuclist,
            }
            for tid, tuclist in sorted(tech_groups.items())
        ]
        tactics.append({
            "id":         tac_id,
            "name":       tac_name,
            "uc_count":   len(ucs),
            "techniques": techniques,
        })

    stats = {
        "total_ucs":          len(folders),
        "mapped_ucs":         len(all_mapped_ucs),
        "covered_tactics":    covered_tactics,
        "total_tactics":      len(_MITRE_TACTICS),
        "covered_techniques": len(covered_techniques),
        "gap_tactics":        len(_MITRE_TACTICS) - covered_tactics,
        "unmapped_ucs":       len(unmapped),
    }

    return templates.TemplateResponse(request, "mitre.html", {
        "tactics":  tactics,
        "unmapped": unmapped,
        "stats":    stats,
    })


# ---------------------------------------------------------------------------
# Routes — Chat
# ---------------------------------------------------------------------------

_EDIT_RE   = _re.compile(r'<edit\s+file="([^"]+)">([\s\S]*?)</edit>', _re.IGNORECASE)
# Fenced code blocks: ```spl / ```json / ```markdown|md  (fallback detection)
_FENCE_RE  = _re.compile(r'```(spl|json|markdown|md)\s*\n([\s\S]*?)```', _re.IGNORECASE)


def _parse_edits(raw: str) -> tuple[list[dict], str]:
    """
    Extract file-edit suggestions from the LLM response.

    Strategy:
      1. Try explicit <edit file="...">...</edit> XML tags (preferred).
      2. Fall back to fenced code blocks (```spl / ```json / ```markdown).
         Only promote a code block to an edit suggestion when the message
         clearly signals intent to change a file (keywords: rewrite, edit,
         update, replace, changed, new version, here is the, here's the).
    """
    edits: list[dict] = []
    reply = raw

    # ── Pass 1: XML edit tags ────────────────────────────────────────────────
    for m in _EDIT_RE.finditer(raw):
        file_key = m.group(1).strip().lower()
        if file_key in ("spl", "readme", "settings"):
            edits.append({"file": file_key, "content": m.group(2).strip()})
    if edits:
        reply = _EDIT_RE.sub("", raw).strip()
        return edits, reply

    # ── Pass 2: fenced code block fallback ──────────────────────────────────
    _EDIT_INTENT = _re.compile(
        r'\b(rewrite|rewritten|rewrote|edit|edited|update|updated|replace|replaced'
        r'|changed|new version|here is the|here\'s the|improved|modified)\b',
        _re.IGNORECASE,
    )
    lang_to_file = {"spl": "spl", "json": "settings", "markdown": "readme", "md": "readme"}

    for m in _FENCE_RE.finditer(raw):
        lang     = m.group(1).lower()
        content  = m.group(2).strip()
        file_key = lang_to_file.get(lang)
        if not file_key:
            continue
        # Only promote when edit-intent keywords appear near the block
        start    = max(0, m.start() - 300)
        context  = raw[start : m.end() + 100]
        if _EDIT_INTENT.search(context):
            edits.append({"file": file_key, "content": content})

    # Don't strip code blocks from reply — they're still readable in markdown
    return edits, raw.strip()


@app.post("/uc/{uc_id}/chat")
async def chat(uc_id: str, message: str = Form(...), history: str = Form(default="[]")):
    if not _llm:
        return JSONResponse({"error": "LLM not configured — check config.yaml and API key"}, status_code=503)

    folder = _get_uc_folder(uc_id)

    # Load files
    files: dict[str, str] = {}
    for name, path in [
        ("spl",      folder / "search.spl"),
        ("readme",   folder / "README.md"),
        ("settings", folder / "settings.json"),
    ]:
        try:
            files[name] = path.read_text(encoding="utf-8")
        except Exception:
            files[name] = ""

    # Load available analysis
    from app.state import StateManager
    state = StateManager(folder / ".uc_state.json", uc_id)
    analysis_parts: list[str] = []
    for step_num, label in [
        (2, "Technical Summary"), (3, "Consistency Check"),
        (5, "Logic Analysis"),   (6, "UC Scoring"),
        (7, "Improvement Suggestions"),
    ]:
        data = state.get_output(step_num)
        if data:
            analysis_parts.append(f"### {label}\n{json.dumps(data, indent=2)}")
    analysis_text = "\n\n".join(analysis_parts) if analysis_parts else "No analysis run yet."

    system_prompt = f"""You are an expert Splunk security analyst assistant reviewing the Use Case "{uc_id}".

## Current Files

### search.spl
```
{files['spl']}
```

### README.md
{files['readme']}

### settings.json
```json
{files['settings']}
```

## Pipeline Analysis
{analysis_text}

## How to suggest file edits
When the user asks you to edit, rewrite, fix, or improve a file you MUST wrap the
complete replacement content in the following XML tags — never use partial diffs or
just describe what to change:

<edit file="spl">
… complete new content of search.spl here …
</edit>

<edit file="readme">
… complete new content of README.md here …
</edit>

<edit file="settings">
… complete new content of settings.json here …
</edit>

Rules:
- Always include the FULL file content inside the tags, not snippets.
- You may emit multiple edit tags in one reply (e.g. fix both SPL and README).
- Surround the edit tags with a brief explanation in plain markdown.
- For Q&A that does not require a file change, respond normally without edit tags."""

    try:
        history_msgs: list[dict] = json.loads(history)[-20:]
    except Exception:
        history_msgs = []

    messages = history_msgs + [{"role": "user", "content": message}]

    try:
        raw = _llm._backend.send(system_prompt, messages)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)

    edits, reply = _parse_edits(raw)
    return JSONResponse({"reply": reply, "edits": edits})


# ---------------------------------------------------------------------------
# Routes — State reset
# ---------------------------------------------------------------------------

@app.post("/uc/{uc_id}/reset")
async def reset_state(uc_id: str, from_step: int = Form(default=1)):
    folder = _get_uc_folder(uc_id)
    from app.state import StateManager
    StateManager(folder / ".uc_state.json", uc_id).reset_from(from_step)
    return RedirectResponse(url=f"/uc/{uc_id}?tab=pipeline", status_code=303)
