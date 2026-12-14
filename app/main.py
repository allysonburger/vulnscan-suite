import csv
import html
import io
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.database import get_conn, init_db, utcnow_iso
from app.scanner_engine import run_scan_pipeline, update_nuclei_templates

STATIC_DIR = Path(__file__).resolve().parent / "static"
executor = ThreadPoolExecutor(max_workers=2)
WIB_TZ = timezone(timedelta(hours=7))


def format_wib(iso_str: str | None) -> str:
    if not iso_str:
        return "-"
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.astimezone(WIB_TZ).strftime("%d %b %Y, %H:%M:%S WIB")
    except ValueError:
        return iso_str


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield
    executor.shutdown(wait=False)


app = FastAPI(title="VulnScan Suite API", version="2.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ScanCreateRequest(BaseModel):
    target: str = Field(..., min_length=3, max_length=255)
    label: Optional[str] = None
    tools: list[str] = Field(default_factory=lambda: ["nmap", "httpx", "nuclei"])
    scan_mode: str = Field("server_full", pattern="^(standard|deep|server_full)$")


VALID_TOOLS = {"nmap", "subfinder", "httpx", "nuclei", "nikto"}
SEV_ORDER = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}


@app.get("/")
def serve_ui():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/history")
def serve_history_ui():
    return FileResponse(str(STATIC_DIR / "history.html"))


@app.post("/api/system/update-templates")
def api_update_templates():
    executor.submit(update_nuclei_templates)
    return {"status": "started", "message": "Update template Nuclei sedang dijalankan di background."}


@app.post("/api/scans", status_code=202)
def create_scan(payload: ScanCreateRequest):
    target = payload.target.strip()
    selected_tools = [t for t in payload.tools if t in VALID_TOOLS]
    if not selected_tools:
        raise HTTPException(status_code=400, detail="Pilih minimal satu alat pemindaian.")

    label = (payload.label or target).strip()
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (target, label, tools_json, scan_mode, status, current_step, progress, created_at)
            VALUES (?, ?, ?, ?, 'queued', 'Menunggu antrean', 0, ?)
            """,
            (target, label, json.dumps(selected_tools), payload.scan_mode, utcnow_iso()),
        )
        scan_id = cur.lastrowid

    executor.submit(run_scan_pipeline, scan_id, target, selected_tools, payload.scan_mode)
    return {"scan_id": scan_id, "status": "queued"}


@app.get("/api/scans")
def list_scans(limit: int = Query(default=200, ge=1, le=500)):
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT s.*,
                   (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS total_findings,
                   (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.severity IN ('Critical','High')) AS crit_high
            FROM scans s
            ORDER BY s.id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [
        {
            "id": r["id"],
            "target": r["target"],
            "label": r["label"],
            "tools": json.loads(r["tools_json"] or "[]"),
            "scan_mode": r["scan_mode"],
            "status": r["status"],
            "current_step": r["current_step"],
            "progress": r["progress"],
            "total_findings": r["total_findings"],
            "crit_high": r["crit_high"],
            "error_message": r["error_message"],
            "created_at": r["created_at"],
            "started_at": r["started_at"],
            "finished_at": r["finished_at"],
            "created_at_wib": format_wib(r["created_at"]),
            "finished_at_wib": format_wib(r["finished_at"]),
        }
        for r in rows
    ]


def _load_scan_bundle(scan_id: int) -> dict:
    with get_conn() as conn:
        s = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not s:
            raise HTTPException(status_code=404, detail="Scan tidak ditemukan")
        findings_rows = conn.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
        logs_rows = conn.execute("SELECT * FROM tool_logs WHERE scan_id = ? ORDER BY id ASC", (scan_id,)).fetchall()

    findings = [
        {
            "id": f["id"],
            "tool": f["tool"],
            "severity": f["severity"],
            "title": f["title"],
            "target_location": f["target_location"],
            "cve_id": f["cve_id"],
            "cwe_id": f["cwe_id"],
            "cvss_score": f["cvss_score"],
            "description": f["description"],
            "evidence": f["evidence"],
            "recommendation": f["recommendation"],
            "references": json.loads(f["references_json"] or "[]"),
            "created_at": f["created_at"],
        }
        for f in findings_rows
    ]
    findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["id"]))

    sev_counts = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Info")}
    for f in findings:
        if f["severity"] in sev_counts:
            sev_counts[f["severity"]] += 1

    return {
        "scan": {
            "id": s["id"],
            "target": s["target"],
            "label": s["label"],
            "tools": json.loads(s["tools_json"] or "[]"),
            "scan_mode": s["scan_mode"],
            "status": s["status"],
            "current_step": s["current_step"],
            "progress": s["progress"],
            "discovered_hosts": json.loads(s["discovered_hosts_json"] or "[]"),
            "open_ports": json.loads(s["open_ports_json"] or "[]"),
            "error_message": s["error_message"],
            "created_at": s["created_at"],
            "started_at": s["started_at"],
            "finished_at": s["finished_at"],
            "started_at_wib": format_wib(s["started_at"]),
            "finished_at_wib": format_wib(s["finished_at"]),
        },
        "summary": sev_counts,
        "findings": findings,
        "tool_logs": [dict(l) for l in logs_rows],
    }


@app.get("/api/scans/{scan_id}")
def get_scan_detail(scan_id: int):
    return _load_scan_bundle(scan_id)


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Scan tidak ditemukan")
    return {"deleted": True}


@app.get("/api/scans/{scan_id}/report/json")
def report_json(scan_id: int):
    bundle = _load_scan_bundle(scan_id)
    return JSONResponse(
        content=bundle,
        headers={"Content-Disposition": f'attachment; filename="vuln-report-scan-{scan_id}.json"'},
    )


@app.get("/api/scans/{scan_id}/report/csv")
def report_csv(scan_id: int):
    bundle = _load_scan_bundle(scan_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["No", "Tool", "Severity", "CVSS", "CVE", "CWE", "Title", "Location", "Description", "Recommendation", "Evidence"]
    )
    for idx, f in enumerate(bundle["findings"], start=1):
        writer.writerow(
            [
                idx,
                f["tool"],
                f["severity"],
                f["cvss_score"] if f["cvss_score"] is not None else "",
                f["cve_id"],
                f["cwe_id"],
                f["title"],
                f["target_location"],
                f["description"],
                f["recommendation"],
                f["evidence"],
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="vuln-report-scan-{scan_id}.csv"'},
    )


@app.get("/api/scans/{scan_id}/report/html", response_class=HTMLResponse)
def report_html(scan_id: int):
    bundle = _load_scan_bundle(scan_id)
    s = bundle["scan"]
    sm = bundle["summary"]
    e = html.escape

    sorted_ports = sorted(s["open_ports"], key=lambda p: (str(p.get("protocol", "tcp")), int(p.get("port", 0))))
    ports_rows = "".join(
        f"<tr><td>{e(str(p.get('host')))}</td><td><strong>{e(str(p.get('port')))}/{e(str(p.get('protocol')))}</strong></td>"
        f"<td>{e(str(p.get('service')))}</td><td>{e(str(p.get('banner')))}</td></tr>"
        for p in sorted_ports
    ) or "<tr><td colspan='4'>Tidak ada data port terbuka.</td></tr>"

    hosts_rows = "".join(
        f"<tr><td>{e(str(h.get('url')))}</td><td>{e(str(h.get('status_code')))}</td>"
        f"<td>{e(str(h.get('title')))}</td><td>{e(str(h.get('webserver')))}</td>"
        f"<td>{e(', '.join(h.get('tech') or []))}</td></tr>"
        for h in s["discovered_hosts"]
    ) or "<tr><td colspan='5'>Tidak ada data endpoint HTTP dari Httpx.</td></tr>"

    findings_blocks = ""
    for idx, f in enumerate(bundle["findings"], start=1):
        refs_html = "".join(
            f"<li><a href='{e(r)}' target='_blank'>{e(r)}</a></li>" for r in f["references"]
        )
        findings_blocks += f"""
        <div class="finding-card">
          <div class="finding-head">
            <span class="badge sev-{e(f['severity'])}">{e(f['severity'])}</span>
            <h3>{idx}. {e(f['title'])}</h3>
          </div>
          <div class="meta-line">
            <span><strong>Tool:</strong> {e(f['tool'])}</span>
            <span><strong>Lokasi:</strong> {e(f['target_location'])}</span>
            {f"<span><strong>CVE:</strong> {e(f['cve_id'])}</span>" if f['cve_id'] else ""}
            {f"<span><strong>CWE:</strong> {e(f['cwe_id'])}</span>" if f['cwe_id'] else ""}
            {f"<span><strong>CVSS:</strong> {e(str(f['cvss_score']))}</span>" if f['cvss_score'] is not None else ""}
          </div>
          <p><strong>Deskripsi:</strong> {e(f['description'])}</p>
          <p><strong>Rekomendasi Perbaikan:</strong></p>
          <pre class="box">{e(f['recommendation'])}</pre>
          <p><strong>Bukti Teknis (Evidence / PoC):</strong></p>
          <pre class="box">{e(f['evidence'])}</pre>
          {f"<p><strong>Referensi:</strong></p><ul>{refs_html}</ul>" if refs_html else ""}
        </div>
        """

    if not findings_blocks:
        findings_blocks = "<p>Tidak ditemukan kerentanan pada pemindaian ini.</p>"

    page = f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Laporan Pemindaian Keamanan — {e(s['label'])} (#{s['id']})</title>
<style>
  body {{ font-family: "Segoe UI", Arial, sans-serif; color: #1e293b; margin: 0; padding: 32px; background: #f8fafc; }}
  .wrap {{ max-width: 980px; margin: 0 auto; background: #fff; padding: 36px; border-radius: 10px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); }}
  .print-bar {{ display: flex; justify-content: flex-end; gap: 10px; margin-bottom: 18px; }}
  .btn {{ background: #2563eb; color: #fff; border: none; padding: 9px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; text-decoration: none; font-size: 13px; }}
  .btn-gray {{ background: #475569; }}
  h1 {{ margin: 0 0 6px; color: #0f172a; }}
  h2 {{ border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; margin-top: 28px; color: #0f172a; font-size: 18px; }}
  .sub {{ color: #64748b; font-size: 14px; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 18px 0; }}
  .stat {{ padding: 14px; border-radius: 8px; text-align: center; border: 1px solid #e2e8f0; }}
  .stat strong {{ display: block; font-size: 24px; }}
  .stat span {{ font-size: 12px; color: #475569; text-transform: uppercase; font-weight: 600; }}
  .s-Critical {{ border-top: 4px solid #dc2626; }}
  .s-High {{ border-top: 4px solid #ea580c; }}
  .s-Medium {{ border-top: 4px solid #d97706; }}
  .s-Low {{ border-top: 4px solid #2563eb; }}
  .s-Info {{ border-top: 4px solid #64748b; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 10px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }}
  th {{ background: #f1f5f9; }}
  .finding-card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 16px; page-break-inside: avoid; }}
  .finding-head {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }}
  .finding-head h3 {{ margin: 0; font-size: 15px; }}
  .badge {{ padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; text-transform: uppercase; }}
  .sev-Critical {{ background: #dc2626; }}
  .sev-High {{ background: #ea580c; }}
  .sev-Medium {{ background: #d97706; }}
  .sev-Low {{ background: #2563eb; }}
  .sev-Info {{ background: #64748b; }}
  .meta-line {{ display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px; color: #475569; margin-bottom: 10px; background: #f8fafc; padding: 8px; border-radius: 6px; }}
  .box {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; font-size: 12px; white-space: pre-wrap; word-break: break-word; overflow-x: auto; }}
  @media print {{
    body {{ background: #fff; padding: 0; }}
    .wrap {{ box-shadow: none; padding: 0; }}
    .print-bar {{ display: none; }}
  }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="print-bar">
      <a class="btn btn-gray" href="/api/scans/{scan_id}/report/csv">Unduh CSV</a>
      <a class="btn btn-gray" href="/api/scans/{scan_id}/report/json">Unduh JSON</a>
      <button class="btn" onclick="window.print()">Cetak / Simpan sebagai PDF</button>
    </div>

    <h1>Laporan Hasil Vulnerability Scanning</h1>
    <div class="sub">
      Scan ID: <strong>#{s['id']}</strong> &nbsp;|&nbsp;
      Target: <strong>{e(s['target'])}</strong> ({e(s['label'])}) &nbsp;|&nbsp;
      Mode: <strong>{e(s['scan_mode'].upper())}</strong> &nbsp;|&nbsp;
      Tools: <strong>{e(', '.join(s['tools']).upper())}</strong><br/>
      Waktu Mulai: {e(format_wib(s['started_at']))} &nbsp;|&nbsp; Waktu Selesai: {e(format_wib(s['finished_at']))}
    </div>

    <h2>1. Ringkasan Eksekutif (Distribusi Severity)</h2>
    <div class="grid">
      <div class="stat s-Critical"><strong>{sm['Critical']}</strong><span>Critical</span></div>
      <div class="stat s-High"><strong>{sm['High']}</strong><span>High</span></div>
      <div class="stat s-Medium"><strong>{sm['Medium']}</strong><span>Medium</span></div>
      <div class="stat s-Low"><strong>{sm['Low']}</strong><span>Low</span></div>
      <div class="stat s-Info"><strong>{sm['Info']}</strong><span>Info</span></div>
    </div>

    <h2>2. Inventaris Port &amp; Layanan Terbuka (Nmap TCP/UDP)</h2>
    <table>
      <thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Version / Banner</th></tr></thead>
      <tbody>{ports_rows}</tbody>
    </table>

    <h2>3. Endpoint Web &amp; Teknologi Terdeteksi (Httpx)</h2>
    <table>
      <thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Web Server</th><th>Teknologi</th></tr></thead>
      <tbody>{hosts_rows}</tbody>
    </table>

    <h2>4. Rincian Temuan Kerentanan &amp; Rekomendasi</h2>
    {findings_blocks}
  </div>
</body>
</html>"""
    return HTMLResponse(content=page)