import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from app.database import BASE_DIR, add_finding, add_tool_log, update_scan, utcnow_iso

LOCAL_BIN_DIR = BASE_DIR / "bin"
TEMPLATES_DIR = Path(os.getenv("NUCLEI_TEMPLATES_DIR", str(Path.home() / "nuclei-templates")))

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "unknown": "Info",
}

# Daftar umum port layanan sensitif lintas kategori server (remote access, DB, cache, broker, container, manajemen)
SENSITIVE_TCP_PORTS = {
    21: ("FTP Service (Plaintext)", "High", "Nonaktifkan FTP plaintext dan beralih ke SFTP/FTPS, atau tutup port di firewall."),
    22: ("SSH Remote Access", "Low", "Nonaktifkan login password & root SSH, gunakan autentikasi kunci publik (Ed25519), dan batasi IP via firewall."),
    23: ("Telnet Service (Plaintext)", "Critical", "Segera matikan layanan Telnet karena seluruh trafik dikirim tanpa enkripsi; ganti dengan SSH."),
    111: ("RPCbind / Portmapper", "Medium", "Tutup port 111 dari jaringan yang tidak tepercaya untuk mencegah enumerasi layanan RPC/NFS."),
    139: ("NetBIOS / SMB", "High", "Tutup port 139 dari jaringan luar melalui firewall."),
    389: ("LDAP Directory (Plaintext)", "Medium", "Beralih ke LDAPS (636) atau StartTLS dan batasi akses hanya untuk jaringan internal."),
    445: ("SMB File Sharing", "High", "Batasi port 445 hanya ke subnet internal tepercaya dan nonaktifkan SMBv1."),
    1433: ("Microsoft SQL Server", "High", "Jangan ekspos database langsung ke jaringan luas; batasi akses hanya ke IP aplikasi."),
    1521: ("Oracle Database", "High", "Batasi akses listener database menggunakan firewall dan jaringan privat."),
    2049: ("NFS File Share", "High", "Batasi mount NFS hanya untuk IP host tepercaya pada /etc/exports dan firewall."),
    2181: ("ZooKeeper Coordination Service", "High", "Batasi akses hanya ke node cluster internal dan aktifkan autentikasi/TLS."),
    2375: ("Docker Daemon API (Unencrypted)", "Critical", "Jangan ekspos Docker API tanpa TLS; bind ke unix socket lokal atau aktifkan mutual TLS."),
    2379: ("etcd Key-Value Store", "Critical", "Aktifkan autentikasi klien mTLS dan blokir akses dari luar node cluster."),
    3306: ("MySQL / MariaDB Database", "High", "Bind ke 127.0.0.1 atau subnet privat serta blokir akses eksternal di firewall."),
    3389: ("RDP Remote Desktop", "High", "Batasi RDP hanya melalui VPN/bastion, aktifkan NLA, dan terapkan proteksi brute-force."),
    5432: ("PostgreSQL Database", "High", "Batasi listen_addresses dan pg_hba.conf hanya untuk host aplikasi yang sah."),
    5672: ("AMQP / RabbitMQ Broker", "Medium", "Aktifkan TLS (5671) dan autentikasi kuat serta batasi akses melalui firewall."),
    5900: ("VNC Remote Desktop", "High", "Jangan ekspos VNC langsung ke jaringan; gunakan SSH tunnel/VPN dan autentikasi kuat."),
    5985: ("WinRM HTTP (Plaintext)", "Medium", "Gunakan WinRM over HTTPS (5986) dan batasi IP manajemen melalui firewall."),
    6379: ("Redis In-Memory Store", "Critical", "Bind ke 127.0.0.1, aktifkan requirepass/ACL & TLS, dan blokir port 6379 di firewall."),
    6443: ("Kubernetes API Server", "Medium", "Batasi akses API server hanya ke jaringan manajemen/VPN dan pastikan RBAC ketat."),
    8080: ("HTTP Alternate / Admin / Proxy", "Low", "Pastikan layanan pada port 8080 menggunakan HTTPS, autentikasi kuat, dan pembatasan akses bila bersifat internal."),
    9092: ("Message Broker / Streaming Service", "High", "Aktifkan enkripsi TLS + autentikasi (SASL/mTLS) serta batasi akses ke jaringan internal."),
    9094: ("Message Broker External Listener", "High", "Jangan ekspos listener broker tanpa TLS dan autentikasi; batasi bind IP serta aturan firewall."),
    9200: ("Search / Indexing HTTP API", "High", "Aktifkan autentikasi & HTTPS/TLS serta batasi akses port melalui firewall."),
    9300: ("Cluster Transport / Inter-Node Port", "High", "Aktifkan enkripsi TLS antar-node dan blokir akses dari luar subnet cluster."),
    10250: ("Kubelet API", "Critical", "Nonaktifkan anonymous-auth pada Kubelet dan batasi akses hanya dari control plane."),
    11211: ("Memcached Service", "High", "Bind ke 127.0.0.1 dan nonaktifkan listener UDP untuk mencegah kebocoran data/amplifikasi."),
    27017: ("MongoDB Database", "Critical", "Aktifkan autentikasi, bind ke jaringan internal, dan blokir akses luar di firewall."),
}

SENSITIVE_UDP_PORTS = {
    53: ("DNS Service (UDP)", "Low", "Pastikan rekursi DNS dibatasi hanya untuk klien internal agar tidak disalahgunakan untuk amplifikasi DDoS."),
    69: ("TFTP Service (UDP)", "High", "Nonaktifkan TFTP jika tidak diperlukan karena tidak mendukung autentikasi maupun enkripsi."),
    123: ("NTP Service (UDP)", "Low", "Pastikan fitur monlist dinonaktifkan dan batasi akses NTP sesuai kebijakan jaringan."),
    161: ("SNMP Service (UDP)", "High", "Hindari SNMPv1/v2c dengan community default (public/private); beralih ke SNMPv3 dan batasi IP."),
    500: ("IKE / IPsec VPN (UDP)", "Low", "Pastikan IKEv2 dengan cipher modern aktif dan batasi akses peer bila memungkinkan."),
    514: ("Syslog Listener (UDP)", "Medium", "Batasi IP pengirim log di firewall atau beralih ke Syslog over TLS (TCP 6514)."),
    11211: ("Memcached UDP Amplification", "Critical", "Segera matikan listener UDP Memcached (-U 0) dan blokir port 11211 di firewall."),
}

# Port server tambahan di luar Top 1000 Nmap untuk mode Standard/Deep (mode server_full memindai seluruh 1-65535)
COMMON_EXTRA_SERVER_PORTS = (
    "2049,2181,2375,2376,2379,3000,4000,4443,5000,5044,5050,5601,5672,"
    "5985,5986,6379,6443,7000,8000,8080,8081,8088,8090,8200,8220,8443,"
    "8888,9000,9090,9092,9093,9094,9100,9200,9300,9443,9600,10250,11211,"
    "15672,27017,50000"
)

WEAK_SSH_PATTERNS = (
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "ssh-dss",
    "3des-cbc",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "arcfour",
    "hmac-md5",
    "hmac-sha1",
)

# Path sensitif universal yang relevan di berbagai stack web & server
UNIVERSAL_SENSITIVE_PATHS = [
    ("/.env", "Exposed Environment File (.env)", "Critical", "env"),
    ("/.git/config", "Exposed Git Repository Config (.git/config)", "High", "git"),
    ("/docker-compose.yml", "Exposed Docker Compose File", "High", "compose"),
    ("/docker-compose.yaml", "Exposed Docker Compose File", "High", "compose"),
    ("/credentials.json", "Exposed Credentials JSON File", "Critical", "json_secret"),
    ("/creds.json", "Exposed Credentials JSON File", "Critical", "json_secret"),
    ("/config.json", "Exposed Configuration JSON File", "High", "json_secret"),
    ("/phpinfo.php", "Exposed PHPInfo Diagnostic Page", "Medium", "phpinfo"),
    ("/server-status", "Exposed Web Server Status Page", "Medium", "server_status"),
    ("/backup.sql", "Exposed SQL Database Backup", "Critical", "sql_dump"),
    ("/dump.sql", "Exposed SQL Database Backup", "Critical", "sql_dump"),
    ("/swagger.json", "Exposed OpenAPI / Swagger Specification", "Low", "swagger"),
    ("/openapi.json", "Exposed OpenAPI Specification", "Low", "swagger"),
    ("/v2/api-docs", "Exposed Springfox API Docs", "Low", "swagger"),
    ("/actuator/env", "Exposed Spring Boot Actuator Environment", "High", "actuator"),
    ("/metrics", "Exposed Unauthenticated Metrics Endpoint", "Low", "metrics"),
]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def find_tool(name: str) -> str | None:
    """Cari binary di folder lokal ./bin, PATH sistem, dan folder instalasi umum Windows."""
    for candidate in (LOCAL_BIN_DIR / name, LOCAL_BIN_DIR / f"{name}.exe"):
        if candidate.is_file():
            return str(candidate)

    found = shutil.which(name)
    if found:
        return found

    if name == "nmap":
        for win_path in (
            Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
            Path(r"C:\Program Files\Nmap\nmap.exe"),
        ):
            if win_path.is_file():
                return str(win_path)
    return None


def find_nikto_cmd() -> list[str] | None:
    nikto_bin = find_tool("nikto")
    if nikto_bin:
        return [nikto_bin]

    perl_bin = shutil.which("perl")
    if not perl_bin:
        return None

    env_path = os.getenv("NIKTO_PATH", "")
    candidates = [
        Path(env_path) if env_path else None,
        BASE_DIR / "nikto" / "program" / "nikto.pl",
        Path("/opt/nikto/program/nikto.pl"),
    ]
    for p in candidates:
        if p and p.is_file():
            return [perl_bin, str(p)]
    return None


def normalize_url(url: str) -> str:
    clean = url.strip()
    parsed = urlparse(clean)
    if not parsed.scheme or not parsed.netloc:
        return clean.rstrip("/")
    netloc = parsed.netloc
    if parsed.scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif parsed.scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    path = "" if parsed.path in ("", "/") else parsed.path.rstrip("/")
    return f"{parsed.scheme}://{netloc}{path}"


def parse_target(raw_target: str) -> tuple[str, str | None, bool]:
    clean = raw_target.strip()
    initial_url = None
    if clean.startswith(("http://", "https://")):
        initial_url = normalize_url(clean)
        parsed = urlparse(initial_url)
        host = parsed.hostname or clean
    else:
        host = clean.split("/")[0]
        if ":" in host and not host.startswith("["):
            host = host.split(":")[0]

    is_ip = False
    try:
        ipaddress.ip_network(clean if "/" in clean and not initial_url else host, strict=False)
        is_ip = True
    except ValueError:
        is_ip = False

    return host, initial_url, is_ip


def ensure_nuclei_templates(nuclei_bin: str) -> bool:
    if TEMPLATES_DIR.exists() and any(TEMPLATES_DIR.rglob("*.yaml")):
        return True
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [nuclei_bin, "-ud", str(TEMPLATES_DIR), "-ut", "-silent", "-nc"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    return any(TEMPLATES_DIR.rglob("*.yaml"))


def update_nuclei_templates() -> tuple[bool, str]:
    nuclei_bin = find_tool("nuclei")
    if not nuclei_bin:
        return False, "Binary nuclei tidak ditemukan di folder bin/ maupun PATH sistem."
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            [nuclei_bin, "-ud", str(TEMPLATES_DIR), "-ut", "-nc"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )
        return proc.returncode == 0, ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-600:]
    except subprocess.TimeoutExpired:
        return False, "Update template Nuclei melebihi batas waktu 300 detik."


def _http_fetch(url: str, timeout: int = 5) -> tuple[int | None, dict[str, str], str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={"User-Agent": "VulnScan-Suite/2.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(32768).decode("utf-8", errors="replace")
            return resp.status, headers, body
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        try:
            body = e.read(32768).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return e.code, headers, body
    except Exception:
        return None, {}, ""


def _probe_tls(host: str, port: int) -> tuple[bool, str, str]:
    """Uji apakah layanan pada host:port mendukung handshake TLS secara aktif."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=4) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                ver = tls_sock.version() or "Unknown TLS"
                cipher = tls_sock.cipher()
                cipher_name = cipher[0] if cipher else "-"
                return True, ver, f"TLS aktif ({ver}, cipher: {cipher_name})"
    except ssl.SSLError as e:
        return False, "", f"Handshake TLS gagal / layanan plaintext ({getattr(e, 'reason', None) or str(e)})"
    except Exception as e:
        return False, "", f"Tidak mendukung TLS ({str(e)})"


def _run_subfinder(scan_id: int, domain: str) -> list[str]:
    t0 = time.time()
    subfinder_bin = find_tool("subfinder")
    if not subfinder_bin:
        add_tool_log(scan_id, "subfinder", "subfinder", "Dilewati: binary 'subfinder' tidak ditemukan di ./bin atau PATH.", 0)
        return []

    cmd = [subfinder_bin, "-d", domain, "-silent", "-timeout", "10", "-max-time", "2"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90, check=False
        )
        subs = sorted({line.strip() for line in (proc.stdout or "").splitlines() if line.strip()})
        out_text = (proc.stdout or "").strip() or (proc.stderr or "").strip() or "(tidak ditemukan subdomain tambahan)"
    except subprocess.TimeoutExpired:
        subs = []
        out_text = "Subfinder timeout setelah 90 detik."

    add_tool_log(scan_id, "subfinder", " ".join(cmd), out_text, time.time() - t0)
    return subs[:40]


def _extract_open_ports_from_xml(xml_text: str) -> list[tuple[int, str, str]]:
    ports: list[tuple[int, str, str]] = []
    if not xml_text.strip():
        return ports
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ports
    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.attrib.get("state") != "open":
            continue
        try:
            pnum = int(port_el.attrib.get("portid", "0"))
        except ValueError:
            continue
        if pnum <= 0:
            continue
        proto = port_el.attrib.get("protocol", "tcp")
        svc_el = port_el.find("service")
        svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
        ports.append((pnum, proto, svc_name))
    return ports


def _record_exposed_port(scan_id: int, host: str, port_num: int, proto: str, svc_name: str, banner: str):
    table = SENSITIVE_UDP_PORTS if proto == "udp" else SENSITIVE_TCP_PORTS
    if port_num in table:
        label, severity, rec = table[port_num]
        add_finding(
            scan_id,
            {
                "tool": "nmap",
                "severity": severity,
                "title": f"Port Layanan Sensitif Terbuka: {label} ({port_num}/{proto})",
                "target_location": f"{host}:{port_num}/{proto}",
                "cwe_id": "CWE-284",
                "cvss_score": 9.0 if severity == "Critical" else (7.5 if severity == "High" else (5.0 if severity == "Medium" else 3.1)),
                "description": f"Nmap mendeteksi port {port_num}/{proto} ({svc_name}) terbuka dengan banner: {banner}.",
                "evidence": f"Host: {host}\nPort: {port_num}/{proto}\nService: {svc_name}\nBanner: {banner}",
                "recommendation": rec,
            },
        )
    elif proto == "tcp" and port_num not in (80, 443):
        # Catat port non-standar lainnya secara universal agar tidak ada layanan terbuka yang luput dari audit
        add_finding(
            scan_id,
            {
                "tool": "nmap",
                "severity": "Low",
                "title": f"Port Layanan Non-Standar Terbuka: {svc_name} ({port_num}/tcp)",
                "target_location": f"{host}:{port_num}/tcp",
                "cwe_id": "CWE-284",
                "cvss_score": 3.7,
                "description": f"Port non-standar {port_num}/tcp ({svc_name}) terbuka ke jaringan dengan banner: {banner}.",
                "evidence": f"Host: {host}\nPort: {port_num}/tcp\nService: {svc_name}\nBanner: {banner}",
                "recommendation": "Verifikasi kebutuhan bisnis layanan pada port ini. Jika hanya untuk komunikasi internal, bind ke localhost/private network dan tutup aksesnya di firewall.",
            },
        )


def _run_nmap(scan_id: int, host: str, scan_mode: str) -> list[dict]:
    t0 = time.time()
    nmap_bin = find_tool("nmap")
    if not nmap_bin:
        add_tool_log(scan_id, "nmap", "nmap", "Dilewati: binary 'nmap' tidak ditemukan di PATH sistem.", 0)
        return []

    open_ports: list[dict] = []
    discovered_tcp: set[int] = set()
    discovered_udp: list[tuple[int, str]] = []
    log_chunks: list[str] = []

    # Tahap 1A: Fast discovery Top 1000 + port server umum (menjamin port utama selalu cepat tertangkap)
    disc_cmds = [
        (
            "Top 1000 TCP",
            [
                nmap_bin, "-sT", "-Pn", "--open", "-T4",
                "--max-retries", "1", "--host-timeout", "90s",
                "--top-ports", "1000", "-oX", "-", host,
            ],
            105,
        ),
        (
            "Extra Common Server Ports",
            [
                nmap_bin, "-sT", "-Pn", "--open", "-T4",
                "--max-retries", "1", "--host-timeout", "45s",
                "-p", COMMON_EXTRA_SERVER_PORTS, "-oX", "-", host,
            ],
            60,
        ),
    ]

    # Tahap 1B: Full TCP 1-65535 (dipecah 4 blok agar stabil dan tahan timeout di Windows)
    if scan_mode == "server_full":
        for rng in ("1-16384", "16385-32768", "32769-49152", "49153-65535"):
            disc_cmds.append(
                (
                    f"Full TCP {rng}",
                    [
                        nmap_bin, "-sT", "-Pn", "--open", "-T4",
                        "--max-retries", "1",
                        "--initial-rtt-timeout", "150ms",
                        "--max-rtt-timeout", "400ms",
                        "--min-rate", "1500",
                        "--host-timeout", "75s",
                        "-p", rng, "-oX", "-", host,
                    ],
                    90,
                )
            )

    for label, cmd, t_sec in disc_cmds:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=t_sec, check=False
            )
            found = [p for p, proto, _ in _extract_open_ports_from_xml(proc.stdout or "") if proto == "tcp"]
            discovered_tcp.update(found)
            err_note = f"\nstderr: {proc.stderr.strip()}" if (proc.stderr or "").strip() else ""
            log_chunks.append(f"[{label} rc={proc.returncode}] Open TCP: {sorted(found)}{err_note}")
        except subprocess.TimeoutExpired:
            log_chunks.append(f"[{label} Timeout {t_sec}s] dilewati (hasil blok lain tetap disimpan)")

    # Tahap 1C: UDP Top 50 Ports khusus mode server_full
    if scan_mode == "server_full":
        update_scan(scan_id, progress=34, current_step="Nmap: Memindai port UDP terpopuler (-sU)...")
        udp_cmd = [
            nmap_bin, "-sU", "-Pn", "--open", "-T4",
            "--top-ports", "50", "--max-retries", "1",
            "--host-timeout", "60s", "-oX", "-", host,
        ]
        try:
            proc = subprocess.run(
                udp_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=75, check=False
            )
            stderr_l = (proc.stderr or "").lower()
            if "requires root" in stderr_l or "privileged" in stderr_l or "administrator" in stderr_l:
                log_chunks.append(f"[UDP Scan Dilewati] Butuh hak Administrator: {proc.stderr.strip()}")
                add_finding(
                    scan_id,
                    {
                        "tool": "nmap",
                        "severity": "Info",
                        "title": "UDP Port Scan Dilewati (Butuh Run as Administrator)",
                        "target_location": f"{host} (UDP)",
                        "description": "Pemindaian port UDP (-sU) membutuhkan raw socket Npcap sehingga PowerShell/Uvicorn perlu dijalankan sebagai Administrator.",
                        "evidence": (proc.stderr or "").strip()[:1000],
                        "recommendation": "Buka PowerShell menggunakan 'Run as Administrator', aktifkan .venv, lalu jalankan ulang server VulnScan Suite agar pemindaian UDP ikut berjalan.",
                    },
                )
            else:
                udp_found = [(p, svc) for p, proto, svc in _extract_open_ports_from_xml(proc.stdout or "") if proto == "udp"]
                discovered_udp.extend(udp_found)
                log_chunks.append(f"[UDP Top 50 rc={proc.returncode}] Open UDP: {udp_found}")
        except subprocess.TimeoutExpired:
            log_chunks.append("[UDP Top 50 Timeout 75s]")

    for pnum, svc_name in discovered_udp:
        open_ports.append(
            {
                "host": host,
                "port": pnum,
                "protocol": "udp",
                "service": svc_name,
                "banner": "UDP open",
            }
        )
        _record_exposed_port(scan_id, host, pnum, "udp", svc_name, "UDP open")

    if not discovered_tcp:
        add_tool_log(scan_id, "nmap", "nmap universal", "\n\n".join(log_chunks) or "(tidak ada port TCP terbuka)", time.time() - t0)
        return open_ports

    # Tahap 2: Service version detection + NSE universal lintas protokol hanya pada port terbuka
    update_scan(scan_id, progress=40, current_step=f"Nmap: Deteksi versi & NSE scripts pada {len(discovered_tcp)} port TCP...")
    port_arg = ",".join(str(p) for p in sorted(discovered_tcp))
    scripts = (
        "vuln,ssl-enum-ciphers,ssl-cert,http-methods,http-title,ssh-auth-methods,"
        "ssh2-enum-algos,ftp-anon,smb-security-mode,smb2-security-mode,rdp-enum-encryption,banner"
        if scan_mode in ("deep", "server_full")
        else "ssl-enum-ciphers,ssl-cert,http-methods,http-title,ssh-auth-methods,ssh2-enum-algos,ftp-anon,smb-security-mode"
    )
    version_flag = ["--version-intensity", "5"] if scan_mode == "server_full" else ["--version-light"]
    detail_cmd = [
        nmap_bin, "-sT", "-sV", *version_flag, "-Pn", "--open", "-T4",
        "-p", port_arg,
        "--script", scripts,
        "--script-timeout", "25s",
        "--host-timeout", "240s",
        "-oX", "-", host,
    ]
    detail_timeout = 270 if scan_mode in ("deep", "server_full") else 150

    raw_xml = ""
    try:
        proc = subprocess.run(
            detail_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=detail_timeout, check=False
        )
        raw_xml = proc.stdout or ""
        err_note = f"\nstderr: {proc.stderr.strip()}" if (proc.stderr or "").strip() else ""
        log_chunks.append(f"[Service & NSE rc={proc.returncode}] {' '.join(detail_cmd)}{err_note}\n{raw_xml[:20000]}")
    except subprocess.TimeoutExpired:
        log_chunks.append(f"[Service & NSE Timeout {detail_timeout}s]")

    add_tool_log(scan_id, "nmap", " ".join(detail_cmd), "\n\n".join(log_chunks), time.time() - t0)

    root = None
    if raw_xml.strip():
        try:
            root = ET.fromstring(raw_xml)
        except ET.ParseError:
            root = None

    if root is None:
        for p in sorted(discovered_tcp):
            open_ports.append({"host": host, "port": p, "protocol": "tcp", "service": "unknown", "banner": "-"})
            _record_exposed_port(scan_id, host, p, "tcp", "unknown", "-")
        return open_ports

    parsed_ports: set[int] = set()
    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.attrib.get("state") != "open":
            continue

        port_num = int(port_el.attrib.get("portid", "0"))
        parsed_ports.add(port_num)
        proto = port_el.attrib.get("protocol", "tcp")
        svc_el = port_el.find("service")
        svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
        tunnel = svc_el.attrib.get("tunnel", "") if svc_el is not None else ""
        product = svc_el.attrib.get("product", "") if svc_el is not None else ""
        version = svc_el.attrib.get("version", "") if svc_el is not None else ""
        banner = f"{product} {version}".strip() or "-"

        open_ports.append(
            {
                "host": host,
                "port": port_num,
                "protocol": proto,
                "service": svc_name,
                "tunnel": tunnel,
                "banner": banner,
            }
        )

        _record_exposed_port(scan_id, host, port_num, proto, svc_name, banner)

        for script_el in port_el.findall("script"):
            sid = script_el.attrib.get("id", "")
            sout = (script_el.attrib.get("output") or "").strip()
            if not sout:
                continue
            sout_low = sout.lower()

            if sid == "ftp-anon" and "anonymous ftp login allowed" in sout_low:
                add_finding(
                    scan_id,
                    {
                        "tool": "nmap-nse",
                        "severity": "High",
                        "title": "Anonymous FTP Login Allowed",
                        "target_location": f"{host}:{port_num}/{proto}",
                        "cwe_id": "CWE-287",
                        "cvss_score": 7.5,
                        "description": "Server FTP mengizinkan login anonim tanpa kredensial yang valid.",
                        "evidence": sout[:2000],
                        "recommendation": "Nonaktifkan anonymous_enable pada konfigurasi FTP dan beralih ke SFTP.",
                    },
                )
            elif sid in ("smb-security-mode", "smb2-security-mode") and (
                "message signing enabled but not required" in sout_low or "message signing disabled" in sout_low
            ):
                add_finding(
                    scan_id,
                    {
                        "tool": "nmap-nse",
                        "severity": "Medium",
                        "title": "SMB Message Signing Not Required",
                        "target_location": f"{host}:{port_num}/{proto}",
                        "cwe_id": "CWE-345",
                        "cvss_score": 5.9,
                        "description": "Layanan SMB tidak mewajibkan message signing sehingga rentan terhadap serangan SMB Relay / MitM.",
                        "evidence": sout[:2000],
                        "recommendation": "Aktifkan kewajiban SMB signing pada konfigurasi Samba (server signing = mandatory) atau Group Policy Windows.",
                    },
                )
            elif sid == "rdp-enum-encryption" and any(x in sout_low for x in ("native rdp", "ssl: no", "credssp (nla): no", "40-bit", "56-bit")):
                add_finding(
                    scan_id,
                    {
                        "tool": "nmap-nse",
                        "severity": "Medium",
                        "title": "Weak RDP Security / NLA Not Enforced",
                        "target_location": f"{host}:{port_num}/{proto}",
                        "cwe_id": "CWE-326",
                        "cvss_score": 5.9,
                        "description": "Layanan RDP tidak mewajibkan Network Level Authentication (NLA) atau mendukung enkripsi lemah.",
                        "evidence": sout[:2000],
                        "recommendation": "Wajibkan Network Level Authentication (NLA), TLS, dan batasi akses RDP melalui VPN.",
                    },
                )
            elif sid == "ssh-auth-methods" and "password" in sout_low:
                add_finding(
                    scan_id,
                    {
                        "tool": "nmap-nse",
                        "severity": "Medium",
                        "title": "SSH Password Authentication Enabled",
                        "target_location": f"{host}:{port_num}/{proto}",
                        "cwe_id": "CWE-307",
                        "cvss_score": 5.3,
                        "description": "Layanan SSH masih mengizinkan autentikasi menggunakan password sehingga rentan terhadap brute-force.",
                        "evidence": sout[:2500],
                        "recommendation": "Ubah 'PasswordAuthentication no' pada /etc/ssh/sshd_config, gunakan kunci publik (Ed25519), dan aktifkan Fail2ban.",
                    },
                )
            elif sid == "ssh2-enum-algos":
                matched_weak = [alg for alg in WEAK_SSH_PATTERNS if alg in sout_low]
                if matched_weak:
                    add_finding(
                        scan_id,
                        {
                            "tool": "nmap-nse",
                            "severity": "Low",
                            "title": "Weak SSH Cryptographic Algorithms Supported",
                            "target_location": f"{host}:{port_num}/{proto}",
                            "cwe_id": "CWE-327",
                            "cvss_score": 3.7,
                            "description": f"SSH masih mendukung algoritma kriptografi lemah/usang: {', '.join(matched_weak)}.",
                            "evidence": sout[:2500],
                            "recommendation": "Nonaktifkan cipher CBC, MAC SHA1/MD5, dan KEX SHA1 pada /etc/ssh/sshd_config; gunakan hanya chacha20-poly1305 / aes256-gcm dan hmac-sha2-512.",
                        },
                    )
            elif sid == "ssl-cert":
                exp_match = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", sout)
                if exp_match:
                    try:
                        exp_dt = datetime.fromisoformat(exp_match.group(1)).replace(tzinfo=timezone.utc)
                        if exp_dt < datetime.now(timezone.utc):
                            add_finding(
                                scan_id,
                                {
                                    "tool": "nmap-nse",
                                    "severity": "Medium",
                                    "title": "Expired SSL/TLS Certificate",
                                    "target_location": f"{host}:{port_num}/{proto}",
                                    "cwe_id": "CWE-295",
                                    "cvss_score": 5.3,
                                    "description": f"Sertifikat SSL/TLS pada port {port_num} sudah kedaluwarsa sejak {exp_match.group(1)} UTC.",
                                    "evidence": sout[:2000],
                                    "recommendation": "Perbarui sertifikat SSL/TLS menggunakan CA tepercaya dan aktifkan perpanjangan otomatis.",
                                },
                            )
                    except ValueError:
                        pass
                subj = re.search(r"Subject:\s*(.+)", sout)
                iss = re.search(r"Issuer:\s*(.+)", sout)
                if subj and iss and subj.group(1).strip() == iss.group(1).strip():
                    add_finding(
                        scan_id,
                        {
                            "tool": "nmap-nse",
                            "severity": "Low",
                            "title": "Self-Signed SSL/TLS Certificate",
                            "target_location": f"{host}:{port_num}/{proto}",
                            "cwe_id": "CWE-295",
                            "cvss_score": 3.7,
                            "description": "Layanan menggunakan sertifikat SSL/TLS self-signed yang tidak ditandatangani oleh Certificate Authority (CA) tepercaya.",
                            "evidence": sout[:2000],
                            "recommendation": "Gunakan sertifikat dari CA publik atau Internal PKI resmi organisasi.",
                        },
                    )
            elif sid == "ssl-enum-ciphers" and any(x in sout_low for x in ("tlsv1.0", "tlsv1.1", "sslv3", "least strength: c", "least strength: d", "least strength: f")):
                add_finding(
                    scan_id,
                    {
                        "tool": "nmap-nse",
                        "severity": "Medium",
                        "title": "Weak TLS Protocol or Cipher Suite Enabled",
                        "target_location": f"{host}:{port_num}/{proto}",
                        "cwe_id": "CWE-327",
                        "cvss_score": 5.9,
                        "description": "Server masih mendukung protokol TLS usang (TLSv1.0/1.1/SSLv3) atau cipher suite berkekuatan lemah.",
                        "evidence": sout[:2500],
                        "recommendation": "Batasi konfigurasi layanan hanya ke TLSv1.2 dan TLSv1.3 dengan cipher modern (AEAD / ECDHE).",
                    },
                )
            elif sid == "http-methods" and any(m in sout for m in ("PUT", "DELETE", "TRACE")):
                # REST API memang umum memakai DELETE/PUT; hanya tandai TRACE jika layanan adalah REST API
                if "rest api" in banner.lower() and "TRACE" not in sout:
                    continue
                add_finding(
                    scan_id,
                    {
                        "tool": "nmap-nse",
                        "severity": "Medium",
                        "title": "Potentially Risky HTTP Methods Enabled",
                        "target_location": f"{host}:{port_num}/{proto}",
                        "cwe_id": "CWE-749",
                        "cvss_score": 5.3,
                        "description": "Web server mengizinkan metode HTTP berisiko (PUT/DELETE/TRACE).",
                        "evidence": sout[:2500],
                        "recommendation": "Batasi metode HTTP pada konfigurasi web server hanya ke metode yang benar-benar diperlukan (misal GET, POST, HEAD).",
                    },
                )
            elif "vulnerable" in sout_low or "cve-" in sout_low:
                is_generic_banner = (
                    sid == "vulners"
                    and ("or later" in banner.lower() or "or earlier" in banner.lower() or not re.search(r"\d+\.\d+", banner))
                )
                cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", sout, flags=re.IGNORECASE)))
                if is_generic_banner:
                    add_finding(
                        scan_id,
                        {
                            "tool": "nmap-nse",
                            "severity": "Info",
                            "title": f"Generic Banner — Unverified CVE Match ({svc_name} port {port_num})",
                            "target_location": f"{host}:{port_num}/{proto}",
                            "cvss_score": 0.0,
                            "description": (
                                f"Banner layanan terlalu generik ('{banner}') sehingga daftar CVE dari Nmap vulners "
                                "berpotensi besar false positive. Verifikasi versi aktual layanan langsung dari server sebelum remediasi."
                            ),
                            "evidence": f"Detected Banner: {banner}\nSample NSE output:\n{sout[:900]}",
                            "recommendation": "Periksa versi aktual paket/aplikasi di server secara langsung sebelum merujuk ke daftar CVE otomatis.",
                        },
                    )
                else:
                    note_backport = (
                        " (Catatan: verifikasi dengan versi paket OS/dpkg/rpm karena distro Linux sering melakukan backport security patch.)"
                        if sid == "vulners"
                        else ""
                    )
                    add_finding(
                        scan_id,
                        {
                            "tool": "nmap-nse",
                            "severity": "High",
                            "title": f"Nmap NSE Potential Vulnerability: {sid} ({svc_name})",
                            "target_location": f"{host}:{port_num}/{proto}",
                            "cve_id": ", ".join(cves[:5]).upper(),
                            "cvss_score": 7.5,
                            "description": f"Skrip Nmap NSE ({sid}) melaporkan potensi CVE berdasarkan banner layanan {svc_name} port {port_num}.{note_backport}",
                            "evidence": sout[:2500],
                            "recommendation": "Verifikasi versi aktual paket/aplikasi di server dan lakukan patching jika memang masih termasuk versi rentan.",
                        },
                    )

    for p in sorted(discovered_tcp - parsed_ports):
        open_ports.append({"host": host, "port": p, "protocol": "tcp", "service": "unknown", "banner": "-"})
        _record_exposed_port(scan_id, host, p, "tcp", "unknown", "-")

    return open_ports


def _run_httpx(scan_id: int, candidates: list[str]) -> tuple[list[dict], list[str]]:
    t0 = time.time()
    httpx_bin = find_tool("httpx")
    if not httpx_bin:
        add_tool_log(scan_id, "httpx", "httpx", "Dilewati: binary 'httpx' tidak ditemukan di ./bin atau PATH.", 0)
        return [], []

    clean_inputs = sorted(
        {
            normalize_url(c) if c.startswith(("http://", "https://")) else c.strip()
            for c in candidates
            if c and c.strip()
        }
    )
    if not clean_inputs:
        return [], []

    live_hosts: list[dict] = []
    live_urls: list[str] = []
    seen_urls: set[str] = set()

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("\n".join(clean_inputs) + "\n")
        in_file = tf.name

    cmd = [
        httpx_bin, "-l", in_file, "-json", "-silent", "-nc",
        "-title", "-status-code", "-tech-detect", "-web-server",
        "-timeout", "6", "-threads", "30",
    ]
    raw_lines: list[str] = []
    stderr_txt = ""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False
        )
        stderr_txt = (proc.stderr or "").strip()
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            raw_lines.append(line)
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue

            raw_url = ev.get("url")
            if not raw_url:
                continue
            norm_url = normalize_url(raw_url)
            if norm_url in seen_urls:
                continue
            seen_urls.add(norm_url)

            live_urls.append(norm_url)
            host_info = {
                "url": norm_url,
                "status_code": ev.get("status_code"),
                "title": ev.get("title") or "-",
                "webserver": ev.get("webserver") or "-",
                "tech": ev.get("tech") or [],
            }
            live_hosts.append(host_info)
    except subprocess.TimeoutExpired:
        raw_lines.append("Httpx timeout setelah 120 detik.")
    finally:
        try:
            os.remove(in_file)
        except OSError:
            pass

    log_body = "\n".join(raw_lines) or stderr_txt or "(tidak ada endpoint HTTP aktif)"
    add_tool_log(scan_id, "httpx", " ".join(cmd), log_body, time.time() - t0)
    return live_hosts, sorted(set(live_urls))


def _run_universal_security_audit(
    scan_id: int,
    host: str,
    open_ports: list[dict],
    live_hosts: list[dict],
    live_urls: list[str],
):
    """
    Audit keamanan universal (berlaku untuk semua jenis server & aplikasi):
    1. Audit enkripsi TLS aktif vs plaintext pada semua port TCP terbuka (selain SSH 22 & HTTP 80)
    2. Audit autentikasi HTTP plaintext & API/layanan non-standar tanpa autentikasi
    3. Audit HTTP security headers (diringkas 1 temuan per URL)
    4. Audit kebocoran file & endpoint sensitif umum (.env, .git, backup, swagger, actuator, dll.)
    """
    t0 = time.time()
    logs: list[str] = []

    http_port_map: dict[int, dict] = {}
    for h in live_hosts:
        parsed = urlparse(h["url"])
        p = parsed.port or (443 if parsed.scheme == "https" else 80)
        http_port_map[p] = h

    # 1. Universal TLS / Encryption Audit pada setiap port TCP terbuka
    for pinfo in open_ports:
        if pinfo.get("protocol", "tcp") != "tcp":
            continue
        port_num = int(pinfo.get("port", 0))
        if port_num in (0, 22, 80):
            continue

        svc_name = pinfo.get("service", "unknown")
        is_tls, tls_ver, tls_detail = _probe_tls(host, port_num)
        logs.append(f"[TLS Probe {host}:{port_num} ({svc_name})] {tls_detail}")

        if is_tls:
            if tls_ver in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                add_finding(
                    scan_id,
                    {
                        "tool": "security-audit",
                        "severity": "Medium",
                        "title": f"Deprecated TLS Protocol Active ({tls_ver}) on Port {port_num}/tcp",
                        "target_location": f"{host}:{port_num}/tcp",
                        "cwe_id": "CWE-327",
                        "cvss_score": 5.9,
                        "description": f"Layanan {svc_name} pada port {port_num}/tcp masih menerima koneksi protokol usang ({tls_ver}).",
                        "evidence": f"Target: {host}:{port_num}/tcp\nResult: {tls_detail}",
                        "recommendation": "Nonaktifkan TLSv1.0/TLSv1.1/SSLv3 dan gunakan hanya TLSv1.2 dan TLSv1.3.",
                    },
                )
        else:
            # Cek apakah port ini adalah layanan HTTP atau layanan jaringan sensitif yang berjalan plaintext
            http_info = http_port_map.get(port_num)
            if http_info and http_info["url"].startswith("http://"):
                tech_low = {str(t).lower() for t in http_info.get("tech") or []}
                sc = http_info.get("status_code")
                if sc == 401 or "basic" in tech_low:
                    add_finding(
                        scan_id,
                        {
                            "tool": "security-audit",
                            "severity": "Medium",
                            "title": f"HTTP Authentication Exposed Over Plaintext ({http_info['url']})",
                            "target_location": http_info["url"],
                            "cwe_id": "CWE-319",
                            "cvss_score": 6.5,
                            "description": (
                                f"Endpoint {http_info['url']} meminta autentikasi (HTTP {sc}) melalui koneksi HTTP tanpa enkripsi TLS "
                                "sehingga kredensial berisiko disadap di jaringan."
                            ),
                            "evidence": json.dumps(http_info, indent=2, ensure_ascii=False),
                            "recommendation": "Aktifkan HTTPS/TLS pada layanan ini atau tempatkan di balik reverse proxy HTTPS dan nonaktifkan akses HTTP plaintext.",
                        },
                    )
                else:
                    add_finding(
                        scan_id,
                        {
                            "tool": "security-audit",
                            "severity": "Low",
                            "title": f"Web / API Service Running Over Unencrypted HTTP ({http_info['url']})",
                            "target_location": http_info["url"],
                            "cwe_id": "CWE-319",
                            "cvss_score": 4.3,
                            "description": f"Layanan HTTP pada {http_info['url']} berjalan tanpa enkripsi HTTPS/TLS.",
                            "evidence": f"URL: {http_info['url']}\nHTTP Status: {sc}\nTLS Probe: {tls_detail}",
                            "recommendation": "Aktifkan HTTPS/TLS (minimal TLS 1.2/1.3) dan alihkan seluruh trafik HTTP ke HTTPS.",
                        },
                    )
            else:
                sev_plain = "High" if port_num in SENSITIVE_TCP_PORTS and SENSITIVE_TCP_PORTS[port_num][1] in ("Critical", "High") else "Medium"
                add_finding(
                    scan_id,
                    {
                        "tool": "security-audit",
                        "severity": sev_plain,
                        "title": f"Network Service Running Without TLS Encryption (Plaintext): {svc_name} ({port_num}/tcp)",
                        "target_location": f"{host}:{port_num}/tcp",
                        "cwe_id": "CWE-319",
                        "cvss_score": 7.4 if sev_plain == "High" else 5.3,
                        "description": (
                            f"Layanan jaringan pada port {port_num}/tcp ({svc_name}) tidak mengaktifkan enkripsi TLS "
                            "sehingga komunikasi data, token, atau kredensial berpotensi terkirim dalam bentuk plaintext."
                        ),
                        "evidence": f"Host: {host}:{port_num}/tcp\nService: {svc_name}\nBanner: {pinfo.get('banner', '-')}\nTLS Probe: {tls_detail}",
                        "recommendation": "Aktifkan enkripsi TLS/SSL (minimal TLS 1.2/1.3) serta autentikasi pada layanan terkait, dan batasi akses port melalui firewall.",
                    },
                )

    # 2. Universal HTTP Security Audit pada seluruh endpoint web aktif
    clean_web = sorted({normalize_url(u) for u in live_urls if u and u.startswith(("http://", "https://"))})
    for base_u in clean_web:
        parsed = urlparse(base_u)
        port_num = parsed.port or (443 if parsed.scheme == "https" else 80)

        code, hdrs, body = _http_fetch(f"{base_u}/", timeout=5)
        if code is not None:
            ctype = hdrs.get("content-type", "").lower()

            # Deteksi universal: API / layanan internal pada port non-standar yang merespons JSON terbuka tanpa autentikasi
            if port_num not in (80, 443) and code == 200 and ("application/json" in ctype or body.strip().startswith("{")):
                try:
                    jobj = json.loads(body)
                    if isinstance(jobj, dict) and len(jobj) > 0:
                        logs.append(f"[Unauthenticated JSON API] {base_u}/ -> HTTP 200 keys={list(jobj.keys())[:8]}")
                        add_finding(
                            scan_id,
                            {
                                "tool": "security-audit",
                                "severity": "High",
                                "title": f"Unauthenticated Internal HTTP/JSON API Exposed ({base_u})",
                                "target_location": f"{base_u}/",
                                "cwe_id": "CWE-306",
                                "cvss_score": 7.5,
                                "description": (
                                    f"Endpoint pada port non-standar {base_u}/ mengembalikan data JSON (HTTP 200) tanpa autentikasi, "
                                    "yang berisiko membocorkan informasi versi, konfigurasi node, atau data internal layanan."
                                ),
                                "evidence": f"GET {base_u}/\nStatus: {code}\nContent-Type: {ctype}\nResponse Preview:\n{body[:1200]}",
                                "recommendation": "Aktifkan autentikasi pada API ini, bind hanya ke 127.0.0.1/jaringan privat jika untuk monitoring internal, dan blokir port di firewall.",
                            },
                        )
                except Exception:
                    pass

            # Audit HTTP Security Headers (digabung 1 kartu bersih per URL, hanya untuk respons normal bukan 403 blokir WAF)
            if code in (200, 301, 302, 307, 308):
                missing_hdrs: list[str] = []
                if "x-content-type-options" not in hdrs:
                    missing_hdrs.append("X-Content-Type-Options")
                if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", "").lower():
                    missing_hdrs.append("X-Frame-Options / CSP frame-ancestors")
                if "content-security-policy" not in hdrs:
                    missing_hdrs.append("Content-Security-Policy")
                if parsed.scheme == "https" and "strict-transport-security" not in hdrs:
                    missing_hdrs.append("Strict-Transport-Security (HSTS)")

                if missing_hdrs:
                    add_finding(
                        scan_id,
                        {
                            "tool": "security-audit",
                            "severity": "Low",
                            "title": f"Missing HTTP Security Headers ({len(missing_hdrs)} headers)",
                            "target_location": base_u,
                            "cwe_id": "CWE-693",
                            "cvss_score": 3.1,
                            "description": f"Endpoint {base_u} tidak menyertakan header keamanan penting: {', '.join(missing_hdrs)}.",
                            "evidence": f"URL: {base_u}/\nHTTP Status: {code}\nMissing Headers:\n- " + "\n- ".join(missing_hdrs),
                            "recommendation": "Tambahkan header keamanan HTTP yang hilang pada konfigurasi web server atau reverse proxy sesuai standar OWASP Secure Headers Project.",
                        },
                    )

        # 3. Audit kebocoran file & endpoint sensitif universal
        for path, title, sev, check_type in UNIVERSAL_SENSITIVE_PATHS:
            target_u = f"{base_u}{path}"
            sc, shdrs, sbody = _http_fetch(target_u, timeout=4)
            if sc != 200 or not sbody.strip():
                continue

            sctype = shdrs.get("content-type", "").lower()
            sbody_low = sbody.lower()
            if "<html" in sbody_low[:300] and check_type not in ("phpinfo", "server_status"):
                continue

            matched = False
            if check_type == "env":
                matched = ("=" in sbody) and any(
                    k in sbody.upper() for k in ("PASSWORD", "SECRET", "TOKEN", "API_KEY", "DB_", "APP_KEY", "AUTH", "HOST=")
                )
            elif check_type == "git":
                matched = "[core]" in sbody_low and "repositoryformatversion" in sbody_low
            elif check_type == "compose":
                matched = "services:" in sbody_low and ("image:" in sbody_low or "ports:" in sbody_low)
            elif check_type == "json_secret":
                try:
                    jobj = json.loads(sbody)
                    if isinstance(jobj, (dict, list)) and any(
                        k in sbody_low for k in ("password", "secret", "token", "api_key", "passwd", "private_key")
                    ):
                        matched = True
                except Exception:
                    matched = False
            elif check_type == "phpinfo":
                matched = "php version" in sbody_low and "phpinfo()" in sbody_low
            elif check_type == "server_status":
                matched = "apache server status" in sbody_low or "active connections:" in sbody_low
            elif check_type == "sql_dump":
                matched = any(k in sbody_low[:1500] for k in ("create table", "insert into", "mysqldump", "postgresql database dump"))
            elif check_type == "swagger":
                matched = '"openapi"' in sbody_low or '"swagger"' in sbody_low
            elif check_type == "actuator":
                matched = '"propertysources"' in sbody_low or '"activeprofiles"' in sbody_low
            elif check_type == "metrics":
                matched = "# help " in sbody_low or "# type " in sbody_low

            if matched:
                logs.append(f"[SENSITIVE EXPOSURE HIT] {target_u} (HTTP 200)")
                add_finding(
                    scan_id,
                    {
                        "tool": "security-audit",
                        "severity": sev,
                        "title": f"{title} ({path})",
                        "target_location": target_u,
                        "cwe_id": "CWE-200" if sev in ("Low", "Medium") else "CWE-538",
                        "cvss_score": 9.1 if sev == "Critical" else (7.5 if sev == "High" else (5.3 if sev == "Medium" else 3.7)),
                        "description": f"Endpoint sensitif {target_u} dapat diakses secara terbuka (HTTP 200) dan berpotensi membocorkan kredensial, konfigurasi, atau informasi sistem.",
                        "evidence": f"URL: {target_u}\nContent-Type: {sctype or '-'}\nPreview:\n{sbody[:1200]}",
                        "recommendation": "Hapus file/endpoint sensitif dari web root, batasi aksesnya di web server/reverse proxy, dan rotasi seluruh kredensial jika ada yang terekspos.",
                    },
                )

    add_tool_log(
        scan_id,
        "security-audit",
        f"universal audit ({len(open_ports)} ports, {len(clean_web)} web URLs)",
        "\n".join(logs) or "(selesai tanpa anomali tambahan)",
        time.time() - t0,
    )


def _nuclei_remediation(info: dict, template_id: str, matcher_name: str = "") -> str:
    if info.get("remediation"):
        return str(info["remediation"])

    tid = template_id.lower()
    if tid == "weak-hsts-detect":
        return "Tingkatkan nilai max-age pada header Strict-Transport-Security minimal 1 tahun (31536000 detik)."
    if tid == "xss-deprecated-header":
        return "Hapus header X-XSS-Protection lama atau atur ke '0' dan terapkan Content-Security-Policy (CSP)."
    if tid == "http-trace":
        return "Nonaktifkan metode HTTP TRACE pada konfigurasi web server."
    if tid in ("external-service-interaction", "request-based-interaction"):
        return "Validasi header Host/X-Forwarded-Host dengan allowlist domain resmi untuk mencegah Host Header Injection / SSRF."
    if tid == "waf-detect":
        return "Temuan informasional: WAF aktif melindungi endpoint ini. Pastikan IP origin tidak terekspos langsung ke internet."
    if tid == "wildcard-tls":
        return "Pertimbangkan sertifikat TLS khusus per subdomain untuk layanan kritis."
    if tid in ("azure-domain-tenant", "dns-saas-service-detection", "aaaa-fingerprint", "ssl-issuer", "ssl-dns-names", "tls-version"):
        return "Temuan informasional (fingerprinting/inventaris). Pastikan konfigurasi DNS/TLS tetap sesuai standar keamanan."

    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    tset = {t.lower() for t in tags}

    if "cve" in tset:
        return "Segera perbarui komponen/aplikasi ke versi aman terbaru yang menutup CVE ini, atau terapkan rule mitigasi di WAF/firewall."
    if tset & {"exposure", "panel", "config", "backup", "logs"}:
        return "Batasi akses endpoint/panel hanya untuk jaringan internal/VPN dan hapus file konfigurasi atau backup dari web root."
    if tset & {"ssl", "tls"}:
        return "Gunakan hanya TLS 1.2/1.3 dengan cipher suite kuat dan sertifikat yang valid."
    if "default-login" in tset:
        return "Segera ganti username/password bawaan dengan kredensial kuat serta aktifkan pembatasan IP atau MFA."
    return f"Tinjau bukti teknis dari template Nuclei ({template_id}), verifikasi konfigurasi target, dan lakukan hardening sesuai referensi advisory."


def _template_args_for(subdirs: list[str], fallback_pt: str) -> list[str]:
    args: list[str] = []
    for sd in subdirs:
        p = TEMPLATES_DIR / sd
        if p.is_dir():
            args.extend(["-t", str(p)])
    if args:
        return args
    return ["-t", str(TEMPLATES_DIR), "-pt", fallback_pt]


def _execute_nuclei_passes(
    scan_id: int,
    nuclei_bin: str,
    targets: list[str],
    passes: list[tuple[str, list[str], int]],
    seen_keys: set[str],
    log_entries: list[str],
):
    clean_targets = sorted({t.strip() for t in targets if t and t.strip()})
    if not clean_targets:
        return

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("\n".join(clean_targets) + "\n")
        target_file = tf.name

    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as of:
        out_file = of.name

    base_cmd = [
        nuclei_bin, "-l", target_file,
        "-jsonl", "-o", out_file, "-silent", "-nc", "-duc",
        "-etags", "dos,fuzz,intrusive",
        "-rl", "250", "-c", "40", "-timeout", "5", "-retries", "1", "-mhe", "100",
    ]

    try:
        for label, extra_args, timeout_sec in passes:
            cmd = base_cmd + extra_args
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_sec, check=False
                )
                err_txt = (proc.stderr or "").strip()
                msg = f"[{label}] rc={proc.returncode} ({len(clean_targets)} target)"
                if err_txt:
                    msg += f" | stderr: {err_txt[:500]}"
                log_entries.append(msg)
            except subprocess.TimeoutExpired:
                log_entries.append(f"[{label}] Timeout ({timeout_sec}s) — hasil parsial tetap diproses.")

            if not os.path.exists(out_file):
                continue

            with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    tid = ev.get("template-id", "unknown")
                    # Hindari duplikasi noise karena header keamanan sudah diringkas di universal audit
                    if tid == "http-missing-security-headers":
                        continue

                    matched_at = ev.get("matched-at") or ev.get("host") or clean_targets[0]
                    matcher_name = ev.get("matcher-name", "") or ""
                    extracted = ev.get("extracted-results") or []

                    if tid == "cookies-without-httponly" and extracted:
                        if all("xsrf" in str(x).lower() or "csrf" in str(x).lower() for x in extracted):
                            continue

                    dedup_key = f"{tid}|{matched_at}|{matcher_name}"
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)

                    info = ev.get("info") or {}
                    cls = info.get("classification") or {}
                    sev = SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), "Info")

                    cves = cls.get("cve-id") or []
                    if isinstance(cves, str):
                        cves = [cves]
                    cwes = cls.get("cwe-id") or []
                    if isinstance(cwes, str):
                        cwes = [cwes]
                    refs = info.get("reference") or []
                    if isinstance(refs, str):
                        refs = [refs]

                    cvss = None
                    if cls.get("cvss-score") is not None:
                        try:
                            cvss = round(float(cls["cvss-score"]), 1)
                        except (TypeError, ValueError):
                            cvss = None

                    base_title = info.get("name") or tid
                    display_title = (
                        f"{base_title} ({matcher_name})"
                        if matcher_name and matcher_name.lower() not in base_title.lower()
                        else base_title
                    )

                    evidence_obj = {
                        "template_id": tid,
                        "type": ev.get("type", ""),
                        "matched_at": matched_at,
                        "matcher_name": matcher_name,
                        "extracted_results": extracted,
                        "curl_command": ev.get("curl-command", ""),
                    }
                    log_entries.append(f"[{sev.upper()}] {tid} ({matcher_name or '-'}) -> {matched_at}")

                    add_finding(
                        scan_id,
                        {
                            "tool": "nuclei",
                            "severity": sev,
                            "title": display_title,
                            "target_location": matched_at,
                            "cve_id": ", ".join(cves[:5]).upper(),
                            "cwe_id": cwes[0].upper() if cwes else "",
                            "cvss_score": cvss,
                            "description": info.get("description") or f"Temuan terdeteksi oleh template Nuclei `{tid}`.",
                            "evidence": json.dumps(evidence_obj, indent=2, ensure_ascii=False),
                            "recommendation": _nuclei_remediation(info, tid, matcher_name),
                            "references": refs[:6],
                        },
                    )

            with open(out_file, "w", encoding="utf-8"):
                pass
    finally:
        for p in (target_file, out_file):
            try:
                os.remove(p)
            except OSError:
                pass


def _run_nuclei(
    scan_id: int,
    web_urls: list[str],
    open_ports: list[dict],
    host: str,
    is_ip: bool,
    scan_mode: str,
):
    t0 = time.time()
    nuclei_bin = find_tool("nuclei")
    if not nuclei_bin:
        add_tool_log(scan_id, "nuclei", "nuclei", "Dilewati: binary 'nuclei' tidak ditemukan di ./bin atau PATH.", 0)
        return

    if not ensure_nuclei_templates(nuclei_bin):
        add_tool_log(
            scan_id,
            "nuclei",
            "nuclei",
            f"Dilewati: template Nuclei belum tersedia di {TEMPLATES_DIR}. Unduh manual terlebih dahulu.",
            time.time() - t0,
        )
        return

    seen_keys: set[str] = set()
    log_entries: list[str] = []

    clean_web = sorted({normalize_url(u) for u in web_urls if u and u.startswith(("http://", "https://"))})
    if clean_web:
        http_t = _template_args_for(["http"], "http")
        if scan_mode in ("deep", "server_full"):
            web_passes = [
                ("Web Critical/High/Medium", http_t + ["-severity", "critical,high,medium"], 300),
                ("Web Low & Key Misconfig", http_t + ["-severity", "low"], 150),
                (
                    "Web Exposure/Panel/Default-Login",
                    http_t + ["-tags", "misconfig,exposure,panel,default-login,config,backup,cors,swagger,api", "-severity", "info"],
                    120,
                ),
            ]
        else:
            web_passes = [
                ("Web Auto-Tech CVE", http_t + ["-as"], 180),
                (
                    "Web Misconfig & Exposure",
                    http_t + [
                        "-tags", "misconfig,exposure,panel,default-login,config,backup,swagger,api,cors,headers",
                        "-etags", "dos,fuzz,intrusive,cve",
                    ],
                    150,
                ),
            ]
        _execute_nuclei_passes(scan_id, nuclei_bin, clean_web, web_passes, seen_keys, log_entries)

    net_targets = sorted(
        {
            f"{p['host']}:{p['port']}"
            for p in open_ports
            if p.get("host") and p.get("port") and p.get("protocol", "tcp") == "tcp"
        }
    )
    if net_targets:
        net_t = _template_args_for(["network", "ssl", "javascript"], "tcp,ssl,javascript")
        net_passes = [
            ("Network/SSL/JS Scan", net_t, 240 if scan_mode in ("deep", "server_full") else 120),
        ]
        _execute_nuclei_passes(scan_id, nuclei_bin, net_targets, net_passes, seen_keys, log_entries)

    if not is_ip and host:
        dns_t = _template_args_for(["dns"], "dns")
        dns_passes = [("DNS Scan", dns_t, 60)]
        _execute_nuclei_passes(scan_id, nuclei_bin, [host], dns_passes, seen_keys, log_entries)

    add_tool_log(scan_id, "nuclei", "nuclei multi-track", "\n".join(log_entries) or "(tidak ada temuan Nuclei)", time.time() - t0)


def _run_nikto(scan_id: int, web_urls: list[str], scan_mode: str):
    t0 = time.time()
    nikto_prefix = find_nikto_cmd()
    if not nikto_prefix:
        add_tool_log(scan_id, "nikto", "nikto", "Dilewati: Nikto (atau Perl) belum terpasang di lokal.", 0)
        return

    urls_to_scan = web_urls[: (3 if scan_mode in ("deep", "server_full") else 2)]
    if not urls_to_scan:
        return

    maxtime = "180s" if scan_mode in ("deep", "server_full") else "90s"
    all_logs: list[str] = []

    for url in urls_to_scan:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as of:
            out_file = of.name

        cmd = nikto_prefix + [
            "-h", url, "-Format", "json", "-o", out_file,
            "-maxtime", maxtime, "-nointeractive", "-ask", "no",
        ]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=200, check=False
            )
            all_logs.append(f"=== Nikto: {url} ===\n{((proc.stdout or proc.stderr or ''))[:12000]}")
        except subprocess.TimeoutExpired:
            all_logs.append(f"=== Nikto: {url} ===\nTimeout ({maxtime}).")

        parsed_any = False
        try:
            if os.path.exists(out_file) and os.path.getsize(out_file) > 2:
                with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                    data = json.load(f)
                hosts_data = data if isinstance(data, list) else [data]
                for hobj in hosts_data:
                    for v in hobj.get("vulnerabilities", []):
                        msg = (v.get("msg") or "").strip()
                        if not msg:
                            continue
                        parsed_any = True
                        v_url = f"{url.rstrip('/')}{v.get('url', '')}"
                        msg_low = msg.lower()
                        if any(k in msg_low for k in ("rce", "sql", "password", "backup", ".env", ".git", "admin", "shell")):
                            sev = "High"
                        elif any(k in msg_low for k in ("header", "x-frame", "x-content", "cookie", "cors", "directory", "trace", "put")):
                            sev = "Medium"
                        else:
                            sev = "Low"

                        add_finding(
                            scan_id,
                            {
                                "tool": "nikto",
                                "severity": sev,
                                "title": msg[:140],
                                "target_location": v_url,
                                "cwe_id": "CWE-16",
                                "description": msg,
                                "evidence": f"Nikto ID: {v.get('id', '-')}\nMethod: {v.get('method', 'GET')}\nURL: {v_url}\nDetail: {msg}",
                                "recommendation": "Periksa konfigurasi web server pada path/header terkait, matikan fitur yang tidak diperlukan, dan terapkan hardening standar OWASP.",
                            },
                        )
        except Exception:
            pass
        finally:
            try:
                os.remove(out_file)
            except OSError:
                pass

        if not parsed_any and all_logs:
            for line in all_logs[-1].splitlines():
                if line.startswith("+ ") and not any(x in line for x in ("Target IP:", "Target Hostname:", "Target Port:", "Start Time:", "End Time:", "host(s) tested")):
                    msg = line[2:].strip()
                    add_finding(
                        scan_id,
                        {
                            "tool": "nikto",
                            "severity": "Low",
                            "title": msg[:140],
                            "target_location": url,
                            "description": msg,
                            "evidence": msg,
                            "recommendation": "Tinjau konfigurasi web server terkait temuan Nikto ini dan terapkan hardening sesuai kebutuhan.",
                        },
                    )

    add_tool_log(scan_id, "nikto", f"nikto ({len(urls_to_scan)} URL)", "\n\n".join(all_logs), time.time() - t0)


def run_scan_pipeline(scan_id: int, raw_target: str, tools: list[str], scan_mode: str = "standard"):
    try:
        update_scan(scan_id, status="running", started_at=utcnow_iso(), progress=5, current_step="Inisialisasi target")
        host, initial_url, is_ip = parse_target(raw_target)

        open_ports: list[dict] = []
        web_candidates: list[str] = []
        live_hosts: list[dict] = []
        live_urls: list[str] = []

        if initial_url:
            web_candidates.append(initial_url)
        elif not is_ip:
            web_candidates.extend([f"https://{host}", f"http://{host}"])

        if "subfinder" in tools and not is_ip:
            update_scan(scan_id, progress=12, current_step="Subfinder: Mencari subdomain...")
            root_domain = host.removeprefix("www.")
            subs = _run_subfinder(scan_id, root_domain)
            web_candidates.extend(subs)

        if "nmap" in tools:
            step_msg = (
                "Nmap: Full Audit (TCP 1–65535 + UDP Top 50 + NSE Lintas Protokol)..."
                if scan_mode == "server_full"
                else "Nmap: Memindai port terbuka, versi layanan & NSE scripts..."
            )
            update_scan(scan_id, progress=20, current_step=step_msg)
            open_ports = _run_nmap(scan_id, host, scan_mode)
            update_scan(scan_id, open_ports_json=json.dumps(open_ports, ensure_ascii=False))

            # Universal auto-discovery: kirim semua port TCP terbuka (kecuali SSH 22) ke Httpx
            for p in open_ports:
                if p.get("protocol", "tcp") == "tcp" and int(p.get("port", 0)) not in (0, 22):
                    web_candidates.append(f"{host}:{p['port']}")

        if "httpx" in tools:
            update_scan(scan_id, progress=50, current_step="Httpx: Mendeteksi layanan web/API aktif & tech stack di semua port...")
            if not web_candidates:
                web_candidates.extend([f"https://{host}", f"http://{host}"])
            live_hosts, live_urls = _run_httpx(scan_id, web_candidates)
            update_scan(scan_id, discovered_hosts_json=json.dumps(live_hosts, ensure_ascii=False))
            final_web_urls = live_urls
        else:
            final_web_urls = [initial_url] if initial_url else []

        # Universal Security Audit (TLS/Plaintext, Unauth API, Security Headers, Exposed Files)
        update_scan(scan_id, progress=62, current_step="Security Audit: Uji TLS, HTTP Headers, API Terbuka & File Sensitif...")
        _run_universal_security_audit(scan_id, host, open_ports, live_hosts, final_web_urls)

        if "nuclei" in tools:
            update_scan(scan_id, progress=75, current_step="Nuclei: Memindai CVE, Misconfig, Panel, Network & SSL/TLS...")
            _run_nuclei(scan_id, final_web_urls, open_ports, host, is_ip, scan_mode)

        if "nikto" in tools:
            update_scan(scan_id, progress=90, current_step="Nikto: Memindai kerentanan web server...")
            _run_nikto(scan_id, final_web_urls, scan_mode)

        update_scan(
            scan_id,
            status="completed",
            progress=100,
            current_step="Pemindaian selesai",
            finished_at=utcnow_iso(),
        )
    except Exception as exc:
        update_scan(
            scan_id,
            status="failed",
            current_step="Gagal menjalankan scan",
            error_message=str(exc),
            finished_at=utcnow_iso(),
        )