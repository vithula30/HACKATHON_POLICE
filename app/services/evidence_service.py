import csv
import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from xml.sax.saxutils import escape as xml_escape
import openpyxl
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors
from sqlalchemy.orm import Session

from app.config import EXPORT_DIR
from app.database import (
    Case,
    Conversation,
    CorrelationLink,
    ExtractedIndicator,
    Message,
    PlatformConnection,
    PolicyReceipt,
    SuspectProfile,
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def build_consolidated_records(db: Session, case_id: int) -> List[Dict[str, Any]]:
    """
    Maps case data 1:1 to all 17 Expected Output fields in Problem Statement Section C.
    """
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise ValueError("Case not found")

    convs = db.query(Conversation).filter(Conversation.case_id == case_id).all()
    conns = {c.platform: c for c in db.query(PlatformConnection).all()}
    links = db.query(CorrelationLink).filter(CorrelationLink.case_id == case_id).all()

    rows: List[Dict[str, Any]] = []
    for conv in convs:
        msgs = db.query(Message).filter(Message.conversation_id == conv.id).order_by(Message.id.asc()).all()
        inds = db.query(ExtractedIndicator).filter(ExtractedIndicator.conversation_id == conv.id).all()
        receipts = db.query(PolicyReceipt).filter(PolicyReceipt.conversation_id == conv.id).all()
        profile = db.query(SuspectProfile).filter(SuspectProfile.conversation_id == conv.id).first()
        conn = conns.get(conv.platform)

        conv_links = [
            f"{l.tier} -> {l.target_account if l.source_conversation_id == conv.id else l.source_account} ({l.shared_indicator}) [{l.human_status}]"
            for l in links
            if l.source_conversation_id == conv.id or l.target_conversation_id == conv.id
        ]

        history_str = " || ".join(f"[{m.timestamp.isoformat()}] {m.direction.upper()}: {m.content}" for m in msgs)
        actions_str = " || ".join(f"{r.decision.upper()} ({r.triggered_rule}): {r.proposed_text[:80]}" for r in receipts)
        ind_str = " || ".join(f"{i.indicator_type}={i.normalized_value} [{i.classification}] (msg#{i.message_id})" for i in inds)
        ev_refs = " || ".join(f"msg#{m.id}:{m.sha256_hash[:12]}" for m in msgs)

        human_ver_states = [i.human_status for i in inds] + [l.human_status for l in links]
        if "Accepted" in human_ver_states:
            hv = "Accepted"
        elif "Rejected" in human_ver_states and "Pending" not in human_ver_states:
            hv = "Rejected"
        else:
            hv = "Pending"

        rows.append(
            {
                "Case Reference": case.case_ref,
                "Platform": conv.platform,
                "Account Identifier": conv.suspect_handle,
                "Integration Status": conn.status if conn else "Pending Approval",
                "Conversation Status": conv.status,
                "Conversation History": history_str or "No messages yet",
                "AI Actions": actions_str or "None",
                "Extracted Identifiers": ind_str or "None",
                "Associated Accounts": " || ".join(conv_links) or "None",
                "Fraud Classification": profile.fraud_classification if profile else case.category,
                "Behavioural Findings": profile.behavioural_findings if profile else "",
                "Identity Information": ", ".join(
                    f"{i.raw_value} ({i.classification})" for i in inds if i.indicator_type in ("name_alias", "location")
                ) or "None disclosed",
                "Evidence Reference": ev_refs or "None",
                "AI Assessment": profile.ai_assessment if profile else "",
                "Human Verification": hv,
                "Investigator Remarks": profile.investigator_remarks if profile else "",
                "Report Export": "PDF / CSV / XLSX",
            }
        )
    return rows


def export_case_package(db: Session, case_id: int) -> Dict[str, Any]:
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise ValueError("Case not found")

    export_time = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    pkg_dir = EXPORT_DIR / f"{case.case_ref}_{export_time}"
    pkg_dir.mkdir(parents=True, exist_ok=True)

    records = build_consolidated_records(db, case_id)
    convs = db.query(Conversation).filter(Conversation.case_id == case_id).all()
    msgs = (
        db.query(Message)
        .filter(Message.conversation_id.in_([c.id for c in convs]))
        .order_by(Message.id.asc())
        .all()
        if convs
        else []
    )
    inds = db.query(ExtractedIndicator).filter(ExtractedIndicator.case_id == case_id).all()
    links = db.query(CorrelationLink).filter(CorrelationLink.case_id == case_id).all()

    # 1. Immutable raw messages JSON
    raw_json_path = pkg_dir / "original_messages.json"
    raw_json_path.write_text(
        json.dumps(
            [
                {
                    "message_id": m.id,
                    "conversation_id": m.conversation_id,
                    "direction": m.direction,
                    "sender": m.sender,
                    "content": m.content,
                    "external_msg_id": m.external_msg_id,
                    "timestamp": m.timestamp.isoformat(),
                    "sha256_hash": m.sha256_hash,
                }
                for m in msgs
            ],
            indent=2,
        ),
        encoding="utf-8",
    )

    # 2. CSV Export (PS Section C 17 columns)
    csv_path = pkg_dir / "consolidated_intelligence.csv"
    fieldnames = list(records[0].keys()) if records else ["Case Reference"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow(r)

    # 3. XLSX Export
    xlsx_path = pkg_dir / "consolidated_intelligence.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Intelligence Records"
    ws.append(fieldnames)
    for r in records:
        ws.append([r[k] for k in fieldnames])
    wb.save(xlsx_path)

    # 4. PDF Investigation Report
    pdf_path = pkg_dir / "investigation_report.pdf"
    doc = SimpleDocTemplate(str(pdf_path), pagesize=A4)
    styles = getSampleStyleSheet()
    story = [
        Paragraph(f"<b>Cybercrime Investigation Evidence Report — {xml_escape(case.case_ref)}</b>", styles["Title"]),
        Spacer(1, 8),
        Paragraph(
            f"<b>Title:</b> {xml_escape(case.title)} | <b>Category:</b> {xml_escape(case.category)} | <b>Approval:</b> {xml_escape(case.approval_status)}",
            styles["Normal"],
        ),
        Paragraph(f"<b>Export Timestamp (UTC):</b> {xml_escape(export_time)}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("<b>1. Extracted Investigative Identifiers (Source-Linked)</b>", styles["Heading2"]),
    ]
    ind_rows = [["Type", "Normalized Value", "Classification", "Msg ID", "Human Status"]]
    for i in inds:
        ind_rows.append([i.indicator_type, i.normalized_value[:40], i.classification, f"#{i.message_id}", i.human_status])
    if len(ind_rows) == 1:
        ind_rows.append(["-", "No indicators extracted", "-", "-", "-"])
    t1 = Table(ind_rows, repeatRows=1)
    t1.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story.append(t1)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>2. Cross-Platform Correlation Link Cards</b>", styles["Heading2"]))
    link_rows = [["Tier", "Accounts", "Shared Indicator", "Human Status"]]
    for l in links:
        link_rows.append([l.tier, f"{l.source_account} <-> {l.target_account}", l.shared_indicator[:35], l.human_status])
    if len(link_rows) == 1:
        link_rows.append(["-", "No cross-platform links", "-", "-"])
    t2 = Table(link_rows, repeatRows=1)
    t2.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story.append(t2)
    story.append(Spacer(1, 12))
    story.append(
        Paragraph(
            "<i>Disclaimer: All AI classifications and cross-platform links are investigative leads pending human verification. "
            "Section 63 Bharatiya Sakshya Adhiniyam certificate alignment must be reviewed by legal counsel prior to court filing.</i>",
            styles["Normal"],
        )
    )
    doc.build(story)

    # 5. Section 63 BSA Electronic Evidence Certificate Template (Draft for Legal Review)
    bsa_path = pkg_dir / "section_63_certificate.txt"
    bsa_template = (
        "DRAFT CERTIFICATE UNDER SECTION 63 OF THE BHARATIYA SAKSHYA ADHINIYAM, 2023\n"
        "(To be reviewed, completed, and signed by authorized legal/technical custodian before court filing)\n"
        "========================================================================================\n"
        f"Case Reference      : {case.case_ref}\n"
        f"Case Title          : {case.title}\n"
        f"Category            : {case.category}\n"
        f"Export Time (UTC)   : {export_time}\n"
        f"Total Messages      : {len(msgs)}\n"
        f"Total Indicators    : {len(inds)}\n\n"
        "Part A — Statement of Electronic Record Production:\n"
        "1. The electronic records exported in original_messages.json were captured by SentinelTrace\n"
        "   during authorized investigative engagement and stored separately from AI summaries/annotations.\n"
        "2. Each message is fingerprinted with SHA-256 at ingestion and logged in a hash-chained audit log.\n"
        "3. File integrity hashes (SHA-256) are recorded in manifest.json and verifiable via verify_package.py.\n\n"
        "Part B — Custodian / Hash Verification Declaration:\n"
        "Custodian Name & Designation : ________________________________________\n"
        "Device / System Identifier   : ________________________________________\n"
        "Signature & Date             : ________________________________________\n"
    )
    bsa_path.write_text(bsa_template, encoding="utf-8")

    # 6. SHA-256 Manifest
    files_to_hash = [raw_json_path, csv_path, xlsx_path, pdf_path, bsa_path]
    manifest = {
        "case_ref": case.case_ref,
        "export_time_utc": export_time,
        "files": {f.name: sha256_file(f) for f in files_to_hash},
    }
    manifest_path = pkg_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # 6. Bundle into a downloadable ZIP
    zip_path = EXPORT_DIR / f"{case.case_ref}_{export_time}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in [*files_to_hash, manifest_path]:
            zf.write(f, arcname=f.name)

    return {
        "package_name": zip_path.name,
        "package_dir": str(pkg_dir),
        "zip_path": str(zip_path),
        "csv_path": str(csv_path),
        "xlsx_path": str(xlsx_path),
        "pdf_path": str(pdf_path),
        "bsa_certificate_path": str(bsa_path),
        "manifest": manifest,
    }
