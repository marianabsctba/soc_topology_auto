#!/usr/bin/env python3
"""
SOC Assessment (Sizing & Implantação) - ZIP único em Downloads + Topologia em HTML (offline)

- Não grava arquivos no projeto (nem output/)
- Gera um ÚNICO ZIP em Downloads contendo:
  - report.html (topologia visual offline estilo "rede" por camadas/lanes)
  - inventory.json
  - evidence.json
  - topology.json (nodes/edges)

Windows + Linux (best effort). Opcional: nmap em CIDR(s) se existir.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import zipfile
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# =========================
# Utils
# =========================

def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def is_windows() -> bool:
    return platform.system().lower() == "windows"


def which(cmd: str) -> Optional[str]:
    return shutil.which(cmd)


def get_downloads_dir() -> Path:
    home = Path.home()
    if is_windows():
        up = os.environ.get("USERPROFILE")
        if up:
            p = Path(up) / "Downloads"
            if p.exists():
                return p
        return home / "Downloads"
    return home / "Downloads"


def safe_filename(s: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", (s or "").strip())
    s = s.strip("_")
    return s or "soc_assess"


def decode_bytes(b: Optional[bytes]) -> str:
    if not b:
        return ""
    for enc in ("utf-8", "cp1252", "utf-16", "latin-1"):
        try:
            return b.decode(enc)
        except Exception:
            pass
    return b.decode("latin-1", errors="replace")


def run_cmd(cmd: str, timeout: int = 60) -> Dict[str, Any]:
    try:
        proc = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=False,
            timeout=timeout,
        )
        return {
            "cmd": cmd,
            "rc": proc.returncode,
            "stdout": decode_bytes(proc.stdout).strip(),
            "stderr": decode_bytes(proc.stderr).strip(),
        }
    except subprocess.TimeoutExpired:
        return {"cmd": cmd, "rc": 124, "stdout": "", "stderr": f"timeout after {timeout}s"}
    except Exception as e:
        return {"cmd": cmd, "rc": 1, "stdout": "", "stderr": f"exception: {e}"}


def html_escape(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def split_host_port(s: str) -> Tuple[str, int]:
    s = (s or "").strip()
    if not s:
        return "", 0
    if ":" not in s:
        return s, 0
    host, port_s = s.rsplit(":", 1)
    try:
        return host.strip("[]"), int(port_s)
    except Exception:
        return host.strip("[]"), 0


def hostname_fqdn() -> Tuple[str, str]:
    hn = socket.gethostname()
    try:
        fq = socket.getfqdn()
    except Exception:
        fq = hn
    return hn, fq


def dedupe_listeners(items: List["Listener"]) -> List["Listener"]:
    seen = set()
    out: List[Listener] = []
    for it in items:
        key = (it.proto, it.local, it.port)
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


def dedupe_connections(items: List["Connection"]) -> List["Connection"]:
    seen = set()
    out: List[Connection] = []
    for it in items:
        key = (it.proto, it.local, it.lport, it.remote, it.rport)
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


def dedupe_findings(items: List["Finding"]) -> List["Finding"]:
    seen = set()
    out: List[Finding] = []
    for it in items:
        key = (it.category, it.name, it.confidence, (it.evidence or "").strip())
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


def dedupe_products(items: List["EndpointProduct"]) -> List["EndpointProduct"]:
    seen = set()
    out: List[EndpointProduct] = []
    for it in items:
        key = ((it.vendor or "").lower(), (it.product or "").lower(), (it.version or "").lower(), it.source)
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


# =========================
# Data model
# =========================

@dataclass
class Finding:
    category: str          # Endpoint Security | Agent | Log Source | Collector | Identity | Network | Cloud
    name: str
    confidence: str        # CONFIRMADO | A_VALIDAR | NAO_DETECTADO
    evidence: str


@dataclass
class Listener:
    proto: str
    local: str
    port: int
    process: Optional[str] = None


@dataclass
class Connection:
    proto: str
    local: str
    lport: int
    remote: str
    rport: int
    process: Optional[str] = None


@dataclass
class EndpointProduct:
    vendor: str
    product: str
    version: Optional[str]
    category: str          # EDR | AV | XDR | DLP | MDM/UEM | VPN | Proxy/SWG | PAM | Other
    confidence: str        # CONFIRMADO | A_VALIDAR
    source: str            # SecurityCenter2 | Defender | Uninstall | Service/Process
    evidence: str


@dataclass
class HostFacts:
    hostname: str
    fqdn: str
    os: str
    arch: str
    collected_at: str
    domain: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    cpu: Optional[str] = None
    ram_gb: Optional[float] = None


@dataclass
class Inventory:
    host: HostFacts
    dns_servers: List[str]
    routes: List[str]
    listeners: List[Listener]
    connections: List[Connection]
    endpoint_products: List[EndpointProduct]
    findings: List[Finding]
    sizing_hints: Dict[str, Any]
    nmap: Optional[Dict[str, Any]] = None
    notes: Optional[List[str]] = None


# =========================
# Constants / Heuristics
# =========================

INTERESTING_PORTS = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    88: "Kerberos",
    135: "RPC",
    139: "NetBIOS",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    514: "Syslog",
    636: "LDAPS",
    1514: "Wazuh Remoted",
    1515: "Wazuh Authd/Enrollment",
    3389: "RDP",
    5044: "Beats/Logstash",
    5601: "Kibana/Wazuh Dashboard",
    8080: "Web",
    8443: "Web TLS",
    9200: "Elasticsearch/OpenSearch",
}

# Heurística por keywords em processos/serviços/softwares (A_VALIDAR ou CONFIRMADO se bater com fonte forte)
# Você pode ir adicionando aqui sem mexer no parser.
ENDPOINT_SIGNATURES = [
    # vendor, product, category, keywords
    ("Microsoft", "Microsoft Defender", "AV/EDR", ["windefend", "defender", "mdatp", "msmpeng"]),
    ("CrowdStrike", "Falcon Sensor", "EDR", ["csfalcon", "falcon-sensor", "crowdstrike"]),
    ("SentinelOne", "SentinelOne Agent", "EDR", ["sentinelagent", "sentinelone"]),
    ("Sophos", "Sophos Endpoint", "EDR/AV", ["sophos", "savservice", "sophoshealth", "sophos mdr"]),
    ("Trend Micro", "Trend Micro Endpoint", "EDR/AV", ["trend", "tmlisten", "ntrtscan", "ds_agent"]),
    ("Trellix/McAfee", "McAfee Endpoint", "AV/EDR", ["mcafee", "trellix", "mfetp", "mfevtps"]),
    ("Bitdefender", "Bitdefender Endpoint", "AV/EDR", ["bitdefender", "bdservicehost", "epsecurityservice"]),
    ("Kaspersky", "Kaspersky Endpoint", "AV/EDR", ["kaspersky", "avp"]),
    ("ESET", "ESET Endpoint", "AV/EDR", ["eset", "ekrn"]),
    ("Symantec", "Symantec Endpoint Protection", "AV/EDR", ["symantec", "sep", "smc"]),
    ("Palo Alto", "Cortex XDR Agent", "EDR", ["cortex", "xdr", "cyvera"]),
    ("VMware", "Carbon Black", "EDR", ["carbon black", "cb", "parity", "repcli"]),
    ("Fortinet", "FortiClient", "VPN/Endpoint", ["forticlient", "fortinet"]),
    ("Cisco", "AnyConnect/Secure Client", "VPN", ["anyconnect", "cisco secure client"]),
    ("Zscaler", "Zscaler Client Connector", "Proxy/SWG", ["zscaler", "zcc"]),
    ("Netskope", "Netskope Client", "Proxy/SWG", ["netskope"]),
    ("Palo Alto", "GlobalProtect", "VPN", ["globalprotect"]),
    ("Okta", "Okta Verify", "MFA", ["okta"]),
    ("Duo", "Duo Security", "MFA", ["duo"]),
    ("Wazuh", "Wazuh Agent", "Agent", ["wazuh-agent", "ossec-agent", "wazuhsvc"]),
    ("Elastic", "Elastic Agent", "Agent", ["elastic-agent"]),
    ("Elastic", "Beats (Filebeat/Winlogbeat/Auditbeat)", "Agent", ["filebeat", "winlogbeat", "auditbeat"]),
    ("Osquery", "Osquery", "Agent", ["osqueryd", "osqueryi"]),
    ("Splunk", "Splunk Universal Forwarder", "Agent", ["splunkforwarder", "splunkd"]),
]

CLOUD_HINTS = [
    ("AWS", ["amazonaws.com", "aws", "ec2", "cloudfront"]),
    ("Azure", ["windows.net", "azure", "microsoftonline.com"]),
    ("GCP", ["googleapis.com", "gcp", "googleusercontent.com"]),
]


# =========================
# Collect evidence
# =========================

def collect_evidence() -> Dict[str, Any]:
    cmds: List[str] = []

    if is_windows():
        cmds += [
            "whoami",
            "hostname",
            "ver",
            "systeminfo",
            "ipconfig /all",
            "route print",
            "arp -a",
            "netstat -ano",
            "tasklist /v",
            "sc query type= service state= all",

            # DNS
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses | Sort-Object -Unique"',

            # Hardware (sizing)
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,Domain,TotalPhysicalMemory | Format-List"',
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfLogicalProcessors | Format-List"',

            # Endpoint Security (fontes fortes)
            # Security Center (AV registrados) - pode falhar sem permissão, mas tentamos
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,pathToSignedProductExe,productState,timestamp | ConvertTo-Json -Depth 4 } catch { \"ERROR: SecurityCenter2 \" + $_.Exception.Message }"',
            # Defender
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntispywareEnabled,AntivirusEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,NISEnabled,OnAccessProtectionEnabled,RealTimeProtectionEnabled,SignatureVersion,EngineVersion,AntivirusSignatureVersion,FullScanAge,QuickScanAge | ConvertTo-Json -Depth 4 } catch { \"ERROR: Get-MpComputerStatus \" + $_.Exception.Message }"',

            # Softwares instalados (Registry Uninstall) - bom pra “inventário”
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $paths=@(\"HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*\",\"HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*\"); Get-ItemProperty $paths -ErrorAction SilentlyContinue | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate | Where-Object {$_.DisplayName} | Sort-Object Publisher,DisplayName | ConvertTo-Json -Depth 4 } catch { \"ERROR: Uninstall \" + $_.Exception.Message }"',

            # Capacidade de telemetria (logs/audit)
            r'wevtutil el',
            r'auditpol /get /category:*',
        ]
    else:
        cmds += [
            "whoami",
            "hostname",
            "uname -a",
            "cat /etc/os-release",
            "ip -br a",
            "ip a",
            "ip r",
            "cat /etc/resolv.conf",
            "ip neigh || arp -n",
            "ss -tunap",
            "ss -lunp",
            "ps aux",
            "systemctl list-units --type=service --state=running",
            "journalctl --disk-usage",
            # installed packages best effort (dpkg/rpm)
            "dpkg -l | head -n 200",
            "rpm -qa | head -n 200",
        ]

    results = [run_cmd(c, timeout=180 if "systeminfo" in c.lower() else 90) for c in cmds]
    hn, fq = hostname_fqdn()
    return {
        "collected_at": now_iso(),
        "host": hn,
        "fqdn": fq,
        "platform": platform.platform(),
        "commands": results,
    }


# =========================
# Parse evidence into inventory
# =========================

def evidence_blob(evidence: Dict[str, Any]) -> str:
    parts: List[str] = []
    for c in evidence.get("commands", []):
        parts.append(c.get("cmd", ""))
        parts.append(c.get("stdout", ""))
        parts.append(c.get("stderr", ""))
    return "\n".join(parts).lower()


def get_cmd_out(evidence: Dict[str, Any], contains: str) -> str:
    contains = contains.lower()
    for c in evidence.get("commands", []):
        if contains in (c.get("cmd") or "").lower():
            return c.get("stdout") or ""
    return ""


def parse_dns_servers_windows(evidence: Dict[str, Any]) -> List[str]:
    servers = set()
    out = get_cmd_out(evidence, "Get-DnsClientServerAddress".lower())
    if out:
        for line in out.splitlines():
            line = line.strip()
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", line):
                servers.add(line)
    if servers:
        return sorted(servers)

    out = get_cmd_out(evidence, "ipconfig /all")
    if out:
        lines = out.splitlines()
        for i, line in enumerate(lines):
            if "dns servers" in line.lower():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    servers.add(m.group(1))
                for j in range(i + 1, min(i + 6, len(lines))):
                    m2 = re.search(r"(\d+\.\d+\.\d+\.\d+)", lines[j])
                    if m2:
                        servers.add(m2.group(1))
                    else:
                        break
    return sorted(servers)


def parse_routes_windows(evidence: Dict[str, Any]) -> List[str]:
    out = get_cmd_out(evidence, "route print")
    lines = [ln.rstrip() for ln in out.splitlines() if ln.strip()]
    return lines[:250] if lines else []


def parse_netstat_windows(evidence: Dict[str, Any]) -> Tuple[List[Listener], List[Connection]]:
    listeners: List[Listener] = []
    conns: List[Connection] = []
    netstat_out = get_cmd_out(evidence, "netstat -ano")

    for line in netstat_out.splitlines():
        line = line.strip()
        if not line or line.lower().startswith(("proto", "active")):
            continue
        parts = re.split(r"\s+", line)
        if len(parts) < 4:
            continue

        proto = parts[0].upper()

        if proto == "UDP":
            local = parts[1] if len(parts) >= 2 else ""
            lhost, lport = split_host_port(local)
            if lport:
                listeners.append(Listener(proto="UDP", local=lhost, port=lport))
            continue

        if proto == "TCP" and len(parts) >= 5:
            local = parts[1]
            remote = parts[2]
            state = parts[3].upper()
            lhost, lport = split_host_port(local)
            rhost, rport = split_host_port(remote)

            if state == "LISTENING":
                if lport:
                    listeners.append(Listener(proto="TCP", local=lhost, port=lport))
            else:
                if lport and rport:
                    conns.append(Connection(proto="TCP", local=lhost, lport=lport, remote=rhost, rport=rport))

    return dedupe_listeners(listeners), dedupe_connections(conns)


def parse_dns_servers_linux(evidence: Dict[str, Any]) -> List[str]:
    servers = set()
    out = get_cmd_out(evidence, "cat /etc/resolv.conf")
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("nameserver"):
            parts = line.split()
            if len(parts) >= 2:
                servers.add(parts[1])
    return sorted(servers)


def parse_routes_linux(evidence: Dict[str, Any]) -> List[str]:
    out = get_cmd_out(evidence, "ip r")
    lines = [ln.rstrip() for ln in out.splitlines() if ln.strip()]
    return lines[:250] if lines else []


def parse_ss_linux(evidence: Dict[str, Any]) -> Tuple[List[Listener], List[Connection]]:
    listeners: List[Listener] = []
    conns: List[Connection] = []
    ss_out = get_cmd_out(evidence, "ss -tunap")

    for line in ss_out.splitlines():
        line = line.strip()
        if not line or line.lower().startswith(("netid", "state")):
            continue

        parts = re.split(r"\s+", line)
        if len(parts) < 6:
            continue

        proto = parts[0].lower()
        state = parts[1].upper()
        local = parts[4] if len(parts) > 4 else ""
        peer = parts[5] if len(parts) > 5 else ""

        proc = None
        m = re.search(r'users:\(\(\("([^"]+)"', line)
        if m:
            proc = m.group(1)

        lhost, lport = split_host_port(local)
        rhost, rport = split_host_port(peer)

        if state == "LISTEN":
            if lport:
                listeners.append(Listener(proto=proto.upper(), local=lhost, port=lport, process=proc))
        else:
            if lport and rport:
                conns.append(Connection(proto=proto.upper(), local=lhost, lport=lport, remote=rhost, rport=rport, process=proc))

    return dedupe_listeners(listeners), dedupe_connections(conns)


def parse_windows_hw(evidence: Dict[str, Any]) -> Dict[str, Any]:
    info = {"manufacturer": None, "model": None, "domain": None, "ram_gb": None, "cpu": None, "logical_processors": None}

    out = get_cmd_out(evidence, "Get-CimInstance Win32_ComputerSystem".lower())
    if out:
        for line in out.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if k == "manufacturer":
                info["manufacturer"] = v
            elif k == "model":
                info["model"] = v
            elif k == "domain":
                info["domain"] = v
            elif k == "totalphysicalmemory":
                try:
                    mem_bytes = float(re.sub(r"[^\d.]", "", v))
                    info["ram_gb"] = round(mem_bytes / (1024 ** 3), 2)
                except Exception:
                    pass

    out = get_cmd_out(evidence, "Get-CimInstance Win32_Processor".lower())
    if out:
        for line in out.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if k == "name":
                info["cpu"] = v
            elif k == "numberoflogicalprocessors":
                try:
                    info["logical_processors"] = int(re.sub(r"[^\d]", "", v))
                except Exception:
                    pass

    return info


# =========================
# Endpoint security detection (Windows strong sources + heuristic)
# =========================

def parse_securitycenter2_av(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    """
    CONFIRMADO quando conseguimos ler SecurityCenter2 AntiVirusProduct.
    """
    out = get_cmd_out(evidence, "SecurityCenter2".lower())
    if not out:
        return []

    if out.strip().startswith("ERROR:"):
        return []

    try:
        data = json.loads(out)
    except Exception:
        return []

    items = data if isinstance(data, list) else [data]
    prods: List[EndpointProduct] = []
    for it in items:
        dn = (it.get("displayName") or "").strip()
        path = (it.get("pathToSignedProductExe") or "").strip()
        ts = (it.get("timestamp") or "").strip()
        if not dn:
            continue
        vendor = dn.split(" ")[0] if dn else "Unknown"
        prods.append(EndpointProduct(
            vendor=vendor,
            product=dn,
            version=None,
            category="AV/EDR",
            confidence="CONFIRMADO",
            source="SecurityCenter2",
            evidence=f"displayName={dn}; exe={path}; timestamp={ts}"
        ))
    return prods


def parse_defender_status(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    """
    CONFIRMADO quando Get-MpComputerStatus retorna JSON válido.
    """
    out = get_cmd_out(evidence, "Get-MpComputerStatus".lower())
    if not out:
        return []
    if out.strip().startswith("ERROR:"):
        return []
    try:
        d = json.loads(out)
    except Exception:
        return []

    enabled = bool(d.get("AntivirusEnabled")) or bool(d.get("RealTimeProtectionEnabled")) or bool(d.get("AMServiceEnabled"))
    if not enabled:
        return []

    ver = d.get("AntivirusSignatureVersion") or d.get("SignatureVersion") or d.get("EngineVersion")
    evidence_txt = " | ".join([
        f"AV={d.get('AntivirusEnabled')}",
        f"RTP={d.get('RealTimeProtectionEnabled')}",
        f"Tamper={d.get('IsTamperProtected')}",
        f"Sig={d.get('AntivirusSignatureVersion')}",
        f"Engine={d.get('EngineVersion')}",
    ])
    return [EndpointProduct(
        vendor="Microsoft",
        product="Microsoft Defender",
        version=str(ver) if ver else None,
        category="AV/EDR",
        confidence="CONFIRMADO",
        source="Defender",
        evidence=evidence_txt
    )]


def parse_uninstall_inventory(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    """
    A_VALIDAR: inventário por Uninstall keys.
    Útil pra descobrir DLP/VPN/EDR/Proxy/MDM etc.
    """
    out = get_cmd_out(evidence, "Uninstall".lower())
    if not out:
        return []
    if out.strip().startswith("ERROR:"):
        return []

    try:
        data = json.loads(out)
    except Exception:
        return []

    items = data if isinstance(data, list) else [data]
    prods: List[EndpointProduct] = []
    for it in items:
        name = (it.get("DisplayName") or "").strip()
        ver = (it.get("DisplayVersion") or "").strip() or None
        pub = (it.get("Publisher") or "").strip()
        if not name:
            continue

        # classifica por assinatura
        cat = "Other"
        vendor = pub or (name.split(" ")[0] if name else "Unknown")
        lowered = f"{pub} {name}".lower()

        for v, prod, category, kws in ENDPOINT_SIGNATURES:
            if any(kw.lower() in lowered for kw in kws):
                vendor = v
                cat = category
                break

        # filtra alguns ruídos comuns (você pode ajustar depois)
        if len(name) < 3:
            continue

        prods.append(EndpointProduct(
            vendor=vendor,
            product=name,
            version=ver,
            category=cat,
            confidence="A_VALIDAR",
            source="Uninstall",
            evidence=f"Publisher={pub}"
        ))

    return prods


def heuristic_from_process_services(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    """
    A_VALIDAR: detecta por keywords em tasklist/sc query.
    """
    blob = evidence_blob(evidence)
    prods: List[EndpointProduct] = []
    for v, prod, category, kws in ENDPOINT_SIGNATURES:
        hit = None
        for kw in kws:
            if kw.lower() in blob:
                hit = kw
                break
        if hit:
            prods.append(EndpointProduct(
                vendor=v,
                product=prod,
                version=None,
                category=category,
                confidence="A_VALIDAR",
                source="Service/Process",
                evidence=f"match='{hit}'"
            ))
    return prods


def detect_endpoint_products(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    prods: List[EndpointProduct] = []
    if is_windows():
        prods += parse_securitycenter2_av(evidence)
        prods += parse_defender_status(evidence)
        prods += heuristic_from_process_services(evidence)
        prods += parse_uninstall_inventory(evidence)
    else:
        # Linux: por enquanto heurístico (melhorar depois com dpkg/rpm + systemctl mapping)
        prods += heuristic_from_process_services(evidence)

    # dedupe
    prods = dedupe_products(prods)

    # Se SecurityCenter2 trouxe produto X, e uninstall trouxe o mesmo nome, a gente pode “subir” confiança.
    # Mantemos ambos, mas o report vai destacar CONFIRMADO primeiro.
    return prods


def detect_findings(evidence: Dict[str, Any], listeners: List[Listener], conns: List[Connection], endpoint_products: List[EndpointProduct]) -> List[Finding]:
    findings: List[Finding] = []

    # Endpoint security tools (do inventário)
    for p in endpoint_products:
        findings.append(Finding(
            category="Endpoint Security",
            name=f"{p.vendor} - {p.product}",
            confidence=p.confidence,
            evidence=f"{p.category} | {p.source} | {p.evidence}"
        ))

    # Identity hints (ports)
    ports_seen = {l.port for l in listeners}
    if any(p in ports_seen for p in (88, 389, 636, 445, 53)):
        ev = ", ".join(str(p) for p in sorted(ports_seen.intersection({88, 389, 636, 445, 53})))
        findings.append(Finding(category="Identity", name="Serviços de Identidade (AD/LDAP/Kerberos/SMB/DNS)", confidence="A_VALIDAR", evidence=f"listeners ports: {ev}"))
    else:
        findings.append(Finding(category="Identity", name="Serviços de Identidade (AD/LDAP/Kerberos/SMB/DNS)", confidence="NAO_DETECTADO", evidence=""))

    # Collector hints by ports
    collector_ports = {514, 1514, 1515, 5044, 9200, 5601}
    seen = ports_seen.intersection(collector_ports)
    if seen:
        ev = ", ".join(f"{p}({INTERESTING_PORTS.get(p,'')})" for p in sorted(seen))
        findings.append(Finding(category="Collector", name="Listeners típicos de coleta (SIEM/forwarders)", confidence="A_VALIDAR", evidence=ev))
    else:
        findings.append(Finding(category="Collector", name="Listeners típicos de coleta (SIEM/forwarders)", confidence="NAO_DETECTADO", evidence=""))

    # Cloud hints: remote destinations
    remotes = [c.remote.lower() for c in conns if c.remote]
    rem_blob = "\n".join(remotes)
    for cname, kws in CLOUD_HINTS:
        hit = None
        for kw in kws:
            if kw.lower() in rem_blob:
                hit = kw
                break
        if hit:
            findings.append(Finding(category="Cloud", name=f"Indícios de {cname}", confidence="A_VALIDAR", evidence=f"remote match='{hit}'"))
        else:
            findings.append(Finding(category="Cloud", name=f"Indícios de {cname}", confidence="NAO_DETECTADO", evidence=""))

    return dedupe_findings(findings)


def sizing_hints(listeners: List[Listener], conns: List[Connection], endpoint_products: List[EndpointProduct], findings: List[Finding]) -> Dict[str, Any]:
    hints: Dict[str, Any] = {}

    ports = sorted({l.port for l in listeners})
    hints["interesting_listeners"] = [{"port": p, "label": INTERESTING_PORTS.get(p, "")} for p in ports if p in INTERESTING_PORTS]
    hints["connection_count_observed"] = len(conns)
    hints["listener_count_observed"] = len(listeners)

    confirmed_products = [asdict(p) for p in endpoint_products if p.confidence == "CONFIRMADO"]
    hints["endpoint_security_confirmed"] = confirmed_products

    # Data sources capacity (Windows)
    if is_windows():
        wevt = get_cmd_out({"commands": []}, "noop")  # placeholder to keep structure in mind
        # (we don't parse more here, but evidence.json will have auditpol/wevtutil)

    recs = []
    if any(p.confidence == "CONFIRMADO" for p in endpoint_products):
        recs.append("Há produtos de endpoint security CONFIRMADOS neste host. Validar escopo (quantos endpoints/servidores) e integração (agent/API/syslog) para sizing do SOC.")
    else:
        recs.append("Nenhum produto de endpoint security foi CONFIRMADO. Pode ser endpoint sem AV/EDR ou coleta bloqueada. Validar com TI/segurança do cliente.")
    if any(l.port in (514, 5044, 1514, 1515) for l in listeners):
        recs.append("Há listeners típicos de forwarding/coleta (Syslog/Beats/Wazuh). Validar origens e retenção (hot/warm/cold) para sizing.")
    if any(l.port in (88, 389, 636, 445, 53) for l in listeners):
        recs.append("Há indícios de serviços de identidade/DNS/AD. Validar integração de logs (Security, AD auditing, etc.) e requisitos de correlação.")
    hints["recommendations"] = recs

    # A validar
    hints["a_validar"] = [asdict(f) for f in findings if f.confidence == "A_VALIDAR"]

    return hints


def build_inventory(evidence: Dict[str, Any]) -> Inventory:
    hn = evidence.get("host") or socket.gethostname()
    fq = evidence.get("fqdn") or socket.getfqdn()
    os_name = evidence.get("platform") or platform.platform()
    arch = platform.machine() or ""

    domain = None
    manufacturer = None
    model = None
    cpu = None
    ram_gb = None

    dns: List[str] = []
    routes: List[str] = []
    listeners: List[Listener] = []
    conns: List[Connection] = []
    notes: List[str] = []

    if is_windows():
        dns = parse_dns_servers_windows(evidence)
        routes = parse_routes_windows(evidence)
        listeners, conns = parse_netstat_windows(evidence)
        hw = parse_windows_hw(evidence)
        domain = hw.get("domain")
        manufacturer = hw.get("manufacturer")
        model = hw.get("model")
        cpu = hw.get("cpu")
        ram_gb = hw.get("ram_gb")
        if not dns:
            notes.append("DNS servers não detectados (PowerShell restrito?).")
    else:
        dns = parse_dns_servers_linux(evidence)
        routes = parse_routes_linux(evidence)
        listeners, conns = parse_ss_linux(evidence)

    listeners = dedupe_listeners(listeners)
    conns = dedupe_connections(conns)

    endpoint_products = detect_endpoint_products(evidence)
    findings = detect_findings(evidence, listeners, conns, endpoint_products)
    hints = sizing_hints(listeners, conns, endpoint_products, findings)

    host = HostFacts(
        hostname=hn,
        fqdn=fq,
        os=os_name,
        arch=arch,
        collected_at=evidence.get("collected_at") or now_iso(),
        domain=domain,
        manufacturer=manufacturer,
        model=model,
        cpu=cpu,
        ram_gb=ram_gb,
    )

    return Inventory(
        host=host,
        dns_servers=dns,
        routes=routes,
        listeners=listeners,
        connections=conns,
        endpoint_products=endpoint_products,
        findings=findings,
        sizing_hints=hints,
        notes=notes or None,
        nmap=None,
    )


# =========================
# Optional Nmap
# =========================

def parse_nmap_grepable(out: str) -> Dict[str, Any]:
    hosts = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("Host:"):
            continue
        m = re.search(r"Host:\s+(\S+).+Status:\s+(\S+)", line)
        if not m:
            continue
        ip = m.group(1)
        status = m.group(2)
        if status.lower() != "up":
            continue
        ports = []
        pm = re.search(r"Ports:\s+(.+)$", line)
        if pm:
            blob = pm.group(1)
            for p in blob.split(","):
                p = p.strip()
                parts = p.split("/")
                if len(parts) >= 3:
                    try:
                        port = int(parts[0])
                    except Exception:
                        continue
                    state = parts[1]
                    proto = parts[2]
                    svc = parts[4] if len(parts) >= 5 else ""
                    if state == "open":
                        ports.append({"port": port, "proto": proto, "service": svc})
        hosts.append({"ip": ip, "open_ports": ports})
    return {"count_up": len(hosts), "hosts_up": hosts}


def run_nmap(cidrs: List[str]) -> Dict[str, Any]:
    nmap = which("nmap")
    if not nmap:
        return {"error": "nmap not found"}

    ports = ",".join(str(p) for p in sorted(INTERESTING_PORTS.keys()))
    targets = " ".join(f'"{c}"' for c in cidrs)
    cmd = f'{nmap} -n -Pn -sS --open -p {ports} -oG - {targets}'
    res = run_cmd(cmd, timeout=300)
    if res["rc"] != 0 and not res["stdout"]:
        return {"error": res.get("stderr") or "nmap failed", "raw": res}
    summary = parse_nmap_grepable(res.get("stdout", ""))
    summary["raw_rc"] = res["rc"]
    return summary


# =========================
# Topology graph (lanes)
# =========================

def build_topology(inv: Inventory) -> Dict[str, Any]:
    """
    Topologia em camadas estilo "rede":
      endpoints -> identity -> collectors -> siem -> network -> internet
    """
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    def add_node(node_id: str, label: str, lane: str, kind: str) -> None:
        nodes.append({"id": node_id, "label": label, "lane": lane, "kind": kind})

    def add_edge(src: str, dst: str, label: str = "") -> None:
        edges.append({"from": src, "to": dst, "label": label})

    # Host (endpoint principal)
    host_id = "host"
    host_label = inv.host.hostname
    if inv.host.domain:
        host_label += f"\\nDomain: {inv.host.domain}"
    add_node(host_id, host_label, lane="endpoints", kind="host")

    # Endpoint security bucket (confirmados primeiro, depois a_validar)
    confirmed = [p for p in inv.endpoint_products if p.confidence == "CONFIRMADO"]
    aval = [p for p in inv.endpoint_products if p.confidence != "CONFIRMADO"]

    if confirmed or aval:
        add_node("eps", "Endpoint Security\\n(ferramentas)", lane="endpoints", kind="bucket")
        add_edge(host_id, "eps", "protect")

        # primeiro CONFIRMADO
        i = 1
        for p in (confirmed[:10] + aval[:10]):
            nid = f"ep{i}"
            kind = "agent" if p.confidence == "CONFIRMADO" else "service"
            add_node(nid, f"{p.vendor}\\n{p.product}", lane="endpoints", kind=kind)
            add_edge("eps", nid, p.source)
            i += 1

    # Identity lane (inferência por listeners)
    ports_seen = {l.port for l in inv.listeners}
    id_ports = sorted(ports_seen.intersection({88, 389, 636, 445, 53}))
    if id_ports:
        add_node("identity", "Identity/AD/DNS\\n(A validar)", lane="identity", kind="bucket_warn")
        add_edge(host_id, "identity", "auth/dns")
        for i, p in enumerate(id_ports[:10], start=1):
            nid = f"id{i}"
            add_node(nid, f"{p} {INTERESTING_PORTS.get(p,'')}", lane="identity", kind="service")
            add_edge("identity", nid, "")

    # Collectors lane
    collector_ports = sorted(ports_seen.intersection({514, 1514, 1515, 5044}))
    if collector_ports:
        add_node("collectors", "Collectors/Forwarders\\n(A validar)", lane="collectors", kind="bucket")
        add_edge(host_id, "collectors", "logs")
        for i, p in enumerate(collector_ports[:10], start=1):
            nid = f"col{i}"
            add_node(nid, f"{p} {INTERESTING_PORTS.get(p,'')}", lane="collectors", kind="collector")
            add_edge("collectors", nid, "")

    # SIEM lane (index/dashboard) por portas típicas
    siem_ports = sorted(ports_seen.intersection({9200, 5601}))
    if siem_ports:
        add_node("siem", "SIEM/Index/Dashboard\\n(A validar)", lane="siem", kind="bucket")
        add_edge("collectors" if collector_ports else host_id, "siem", "ingest")
        for i, p in enumerate(siem_ports[:10], start=1):
            nid = f"si{i}"
            add_node(nid, f"{p} {INTERESTING_PORTS.get(p,'')}", lane="siem", kind="siem")
            add_edge("siem", nid, "")

    # Network lane (nmap)
    if inv.nmap and inv.nmap.get("hosts_up"):
        add_node("net", f"Rede (nmap)\\n({inv.nmap.get('count_up',0)} up)", lane="network", kind="bucket")
        add_edge(host_id, "net", "discover")
        for i, h in enumerate(inv.nmap["hosts_up"][:18], start=1):
            ip = h.get("ip", f"host{i}")
            ports = h.get("open_ports", [])
            show = []
            for pp in ports:
                prt = pp.get("port")
                if prt in INTERESTING_PORTS:
                    show.append(str(prt))
            top_ports = ", ".join(show[:6]) if show else ", ".join(str(pp.get("port")) for pp in ports[:6]) or "-"
            nid = f"n{i}"
            add_node(nid, f"{ip}\\nopen: {top_ports}", lane="network", kind="netnode")
            add_edge("net", nid, "")

    # Internet lane (destinos remotos observados)
    freq: Dict[str, int] = {}
    for c in inv.connections:
        r = (c.remote or "").strip("[]")
        if not r or r in ("*", "0.0.0.0", "::"):
            continue
        freq[r] = freq.get(r, 0) + 1
    top_remotes = sorted(freq.items(), key=lambda x: x[1], reverse=True)[:12]
    if top_remotes:
        add_node("internet", "Cloud/Internet (observado)", lane="internet", kind="bucket")
        add_edge(host_id, "internet", "flows")
        for i, (r, count) in enumerate(top_remotes, start=1):
            nid = f"r{i}"
            add_node(nid, f"{r}\\nflows={count}", lane="internet", kind="remote")
            add_edge("internet", nid, "")

    # dedupe nodes/edges by id/from-to-label
    node_by_id: Dict[str, Dict[str, Any]] = {}
    for n in nodes:
        node_by_id[n["id"]] = n
    nodes = list(node_by_id.values())

    edge_seen = set()
    edges2 = []
    for e in edges:
        k = (e["from"], e["to"], e.get("label",""))
        if k in edge_seen:
            continue
        edge_seen.add(k)
        edges2.append(e)

    return {"nodes": nodes, "edges": edges2}


# =========================
# HTML report (offline topology with lanes)
# =========================

def build_report_html(inv: Inventory, topology: Dict[str, Any]) -> str:
    # Findings table
    rows = []
    for f in inv.findings:
        badge = f.confidence
        rows.append(
            "<tr>"
            f"<td>{html_escape(f.category)}</td>"
            f"<td>{html_escape(f.name)}</td>"
            f"<td><span class='badge {badge.lower()}'>{html_escape(badge)}</span></td>"
            f"<td class='mono'>{html_escape(f.evidence)}</td>"
            "</tr>"
        )
    findings_table = "\n".join(rows) if rows else "<tr><td colspan='4'>-</td></tr>"

    # Endpoint products summary
    confirmed_eps = [p for p in inv.endpoint_products if p.confidence == "CONFIRMADO"]
    aval_eps = [p for p in inv.endpoint_products if p.confidence != "CONFIRMADO"]

    eps_rows = []
    for p in confirmed_eps + aval_eps:
        eps_rows.append(
            "<tr>"
            f"<td>{html_escape(p.vendor)}</td>"
            f"<td>{html_escape(p.product)}</td>"
            f"<td>{html_escape(p.category)}</td>"
            f"<td><span class='badge {p.confidence.lower()}'>{html_escape(p.confidence)}</span></td>"
            f"<td>{html_escape(p.source)}</td>"
            f"<td class='mono'>{html_escape(p.version or '')}</td>"
            f"<td class='mono'>{html_escape(p.evidence)}</td>"
            "</tr>"
        )
    eps_table = "\n".join(eps_rows) if eps_rows else "<tr><td colspan='7'>Nenhuma ferramenta detectada.</td></tr>"

    recs = inv.sizing_hints.get("recommendations", []) if inv.sizing_hints else []
    recs_html = "".join(f"<li>{html_escape(r)}</li>" for r in recs) if recs else "<li>-</li>"

    dns_html = ", ".join(inv.dns_servers) if inv.dns_servers else "-"
    routes_preview = "\n".join(inv.routes[:80]) if inv.routes else "-"
    listeners_preview = "\n".join(
        f"{l.proto} {l.local}:{l.port} {INTERESTING_PORTS.get(l.port,'')}".strip()
        for l in inv.listeners[:160]
    ) or "-"
    conns_preview = "\n".join(
        f"{c.proto} {c.local}:{c.lport} -> {c.remote}:{c.rport}".strip()
        for c in inv.connections[:160]
    ) or "-"

    topo_json = json.dumps(topology, ensure_ascii=False)

    return f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SOC Assessment Report - {html_escape(inv.host.hostname)}</title>
  <style>
    body {{ font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial; margin: 24px; color: #111; background: #fff; }}
    h1 {{ margin: 0 0 6px 0; }}
    .sub {{ color:#444; margin-bottom: 18px; }}
    .grid {{ display:grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
    .card {{ border:1px solid #e5e7eb; border-radius: 12px; padding: 14px 16px; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace; font-size: 12px; white-space: pre-wrap; }}
    table {{ width:100%; border-collapse: collapse; }}
    th, td {{ border-bottom: 1px solid #eee; padding: 10px 8px; vertical-align: top; text-align:left; }}
    th {{ background: #fafafa; }}
    .badge {{ display:inline-block; padding: 2px 8px; border-radius: 999px; border:1px solid #e5e7eb; font-size: 12px; }}
    .confirmado {{ background:#ecfdf5; border-color:#10b981; }}
    .a_validar {{ background:#fffbeb; border-color:#f59e0b; }}
    .nao_detectado {{ background:#f8fafc; border-color:#cbd5e1; }}
    .hint {{ color:#374151; font-size: 13px; }}
    .topoWrap {{ border:1px solid #e5e7eb; border-radius: 12px; padding: 10px; }}
    .btn {{ cursor:pointer; border:1px solid #e5e7eb; border-radius: 10px; padding: 8px 10px; background:#fff; }}
    .btn:hover {{ background:#fafafa; }}
  </style>
</head>
<body>
  <h1>SOC Assessment Report</h1>
  <div class="sub">Coletado em {html_escape(inv.host.collected_at)} — discovery para sizing/implantação de SOC</div>

  <div class="grid">
    <div class="card">
      <div><b>Host:</b> {html_escape(inv.host.hostname)}</div>
      <div><b>FQDN:</b> {html_escape(inv.host.fqdn)}</div>
      <div><b>OS:</b> {html_escape(inv.host.os)}</div>
      <div><b>Arch:</b> {html_escape(inv.host.arch)}</div>
      <div><b>Domain:</b> {html_escape(inv.host.domain or "-")}</div>
    </div>
    <div class="card">
      <div><b>Fabricante/Modelo:</b> {html_escape((inv.host.manufacturer or "-") + " / " + (inv.host.model or "-"))}</div>
      <div><b>CPU:</b> {html_escape(inv.host.cpu or "-")}</div>
      <div><b>RAM (GB):</b> {html_escape(str(inv.host.ram_gb) if inv.host.ram_gb is not None else "-")}</div>
      <div><b>DNS:</b> {html_escape(dns_html)}</div>
      <div class="hint" style="margin-top:10px;"><b>Observação:</b> coleta “best effort” e pode ser parcial em ambientes com hardening/GPO/EDR.</div>
    </div>
  </div>

  <h2 style="margin-top:18px;">Topologia (offline) — estilo rede</h2>
  <div class="topoWrap">
    <div class="hint" style="margin-bottom:10px;">
      <button class="btn" onclick="downloadTopologyJson()">baixar topology.json</button>
    </div>
    <svg id="toposvg" width="100%" height="520" viewBox="0 0 1500 520" role="img" aria-label="Topologia">
      <rect x="0" y="0" width="1500" height="520" fill="#ffffff"></rect>
    </svg>
  </div>

  <h2 style="margin-top:18px;">Endpoint Security & Ferramentas (detecção)</h2>
  <div class="card">
    <table>
      <thead>
        <tr><th>Vendor</th><th>Produto</th><th>Categoria</th><th>Status</th><th>Fonte</th><th>Versão</th><th>Evidência</th></tr>
      </thead>
      <tbody>
        {eps_table}
      </tbody>
    </table>
  </div>

  <h2 style="margin-top:18px;">Findings (data sources)</h2>
  <div class="card">
    <table>
      <thead>
        <tr><th>Categoria</th><th>Item</th><th>Status</th><th>Evidência</th></tr>
      </thead>
      <tbody>
        {findings_table}
      </tbody>
    </table>
  </div>

  <div class="grid" style="margin-top:12px;">
    <div class="card">
      <h2>Recomendações para sizing</h2>
      <ul>{recs_html}</ul>
      <div class="hint"><b>Contagens:</b> conexões observadas={inv.sizing_hints.get("connection_count_observed",0)}; listeners={inv.sizing_hints.get("listener_count_observed",0)}</div>
    </div>
    <div class="card">
      <h2>Routes (amostra)</h2>
      <div class="mono">{html_escape(routes_preview)}</div>
    </div>
  </div>

  <div class="grid" style="margin-top:12px;">
    <div class="card">
      <h2>Listeners (amostra - sem duplicados)</h2>
      <div class="mono">{html_escape(listeners_preview)}</div>
    </div>
    <div class="card">
      <h2>Conexões (amostra - sem duplicados)</h2>
      <div class="mono">{html_escape(conns_preview)}</div>
    </div>
  </div>

  <script>
    const TOPO = {topo_json};

    function downloadTopologyJson() {{
      const blob = new Blob([JSON.stringify(TOPO, null, 2)], {{type:"application/json"}});
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "topology.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(()=>URL.revokeObjectURL(a.href), 500);
    }}

    function drawTopology() {{
      const svg = document.getElementById("toposvg");
      while (svg.childNodes.length > 1) svg.removeChild(svg.lastChild);

      const nodes = TOPO.nodes || [];
      const edges = TOPO.edges || [];

      // Lanes (colunas) estilo topologia de rede
      const lanes = [
        {{ key: "endpoints", title: "Endpoints / Host", x: 40,  w: 220 }},
        {{ key: "identity",  title: "Identity (AD/DNS)", x: 280, w: 220 }},
        {{ key: "collectors",title: "Collectors / Forwarders", x: 520, w: 220 }},
        {{ key: "siem",      title: "SIEM / Index / Dashboard", x: 760, w: 220 }},
        {{ key: "network",   title: "Network (nmap)", x: 1000, w: 220 }},
        {{ key: "internet",  title: "Cloud / Internet", x: 1240, w: 220 }},
      ];

      for (const L of lanes) {{
        const rect = document.createElementNS("http://www.w3.org/2000/svg","rect");
        rect.setAttribute("x", L.x);
        rect.setAttribute("y", 20);
        rect.setAttribute("width", L.w);
        rect.setAttribute("height", 480);
        rect.setAttribute("rx", 14);
        rect.setAttribute("fill", "#fafafa");
        rect.setAttribute("stroke", "#e5e7eb");
        rect.setAttribute("stroke-width", "1");
        svg.appendChild(rect);

        const t = document.createElementNS("http://www.w3.org/2000/svg","text");
        t.setAttribute("x", L.x + 10);
        t.setAttribute("y", 45);
        t.setAttribute("font-size", "13");
        t.setAttribute("fill", "#111");
        t.textContent = L.title;
        svg.appendChild(t);
      }}

      const laneMap = {{}};
      for (const L of lanes) laneMap[L.key] = L;

      const byLane = {{}};
      for (const n of nodes) {{
        const k = n.lane || "endpoints";
        if (!byLane[k]) byLane[k] = [];
        byLane[k].push(n);
      }}

      const pos = {{}};
      for (const k in byLane) {{
        const list = byLane[k];
        const L = laneMap[k] || laneMap["endpoints"];
        let y = 90;
        for (const n of list) {{
          pos[n.id] = {{ x: L.x + (L.w/2), y: y }};
          y += 74;
        }}
      }}

      function style(kind) {{
        const map = {{
          host:        {{ fill:"#111",   stroke:"#111",   text:"#fff" }},
          bucket:      {{ fill:"#e2e8f0", stroke:"#94a3b8", text:"#111" }},
          bucket_warn: {{ fill:"#fffbeb", stroke:"#f59e0b", text:"#111" }},
          agent:       {{ fill:"#10b981", stroke:"#059669", text:"#fff" }},
          service:     {{ fill:"#0ea5e9", stroke:"#0284c7", text:"#fff" }},
          collector:   {{ fill:"#8b5cf6", stroke:"#7c3aed", text:"#fff" }},
          siem:        {{ fill:"#64748b", stroke:"#475569", text:"#fff" }},
          netnode:     {{ fill:"#334155", stroke:"#1f2937", text:"#fff" }},
          remote:      {{ fill:"#ef4444", stroke:"#dc2626", text:"#fff" }},
        }};
        return map[kind] || {{ fill:"#e5e7eb", stroke:"#cbd5e1", text:"#111" }};
      }}

      for (const e of edges) {{
        const a = pos[e.from], b = pos[e.to];
        if (!a || !b) continue;

        const line = document.createElementNS("http://www.w3.org/2000/svg","line");
        line.setAttribute("x1", a.x);
        line.setAttribute("y1", a.y);
        line.setAttribute("x2", b.x);
        line.setAttribute("y2", b.y);
        line.setAttribute("stroke", "#cbd5e1");
        line.setAttribute("stroke-width", "2");
        svg.appendChild(line);

        if (e.label) {{
          const t = document.createElementNS("http://www.w3.org/2000/svg","text");
          t.setAttribute("x", (a.x + b.x)/2);
          t.setAttribute("y", (a.y + b.y)/2 - 6);
          t.setAttribute("font-size", "12");
          t.setAttribute("fill", "#334155");
          t.textContent = e.label;
          svg.appendChild(t);
        }}
      }}

      for (const n of nodes) {{
        const p = pos[n.id];
        if (!p) continue;
        const s = style(n.kind);

        const g = document.createElementNS("http://www.w3.org/2000/svg","g");
        g.setAttribute("transform", "translate(" + p.x + "," + p.y + ")");
        svg.appendChild(g);

        const w = (n.kind === "host") ? 220 : 200;
        const h = 56;

        const r = document.createElementNS("http://www.w3.org/2000/svg","rect");
        r.setAttribute("x", -w/2);
        r.setAttribute("y", -h/2);
        r.setAttribute("width", w);
        r.setAttribute("height", h);
        r.setAttribute("rx", 12);
        r.setAttribute("fill", s.fill);
        r.setAttribute("stroke", s.stroke);
        r.setAttribute("stroke-width", 2);
        g.appendChild(r);

        const text = document.createElementNS("http://www.w3.org/2000/svg","text");
        text.setAttribute("x", "0");
        text.setAttribute("y", "-6");
        text.setAttribute("text-anchor", "middle");
        text.setAttribute("font-size", "13");
        text.setAttribute("fill", s.text);

        const lines = String(n.label || "").split("\\n").slice(0, 3);
        for (let i=0;i<lines.length;i++) {{
          const tsp = document.createElementNS("http://www.w3.org/2000/svg","tspan");
          tsp.setAttribute("x","0");
          tsp.setAttribute("dy", i===0 ? "0" : "16");
          tsp.textContent = lines[i];
          text.appendChild(tsp);
        }}
        g.appendChild(text);
      }}
    }}

    drawTopology();
  </script>
</body>
</html>
"""


# =========================
# ZIP creation (only output)
# =========================

def write_zip_to_downloads(zip_name_base: str, report_html: str, inventory: Inventory, evidence: Dict[str, Any], topology: Dict[str, Any]) -> Path:
    downloads = get_downloads_dir()
    downloads.mkdir(parents=True, exist_ok=True)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    zip_name = f"{safe_filename(zip_name_base)}_{ts}.zip"
    zip_path = downloads / zip_name

    inv_json = json.dumps(asdict(inventory), ensure_ascii=False, indent=2)
    ev_json = json.dumps(evidence, ensure_ascii=False, indent=2)
    topo_json = json.dumps(topology, ensure_ascii=False, indent=2)

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("report.html", report_html)
        z.writestr("inventory.json", inv_json)
        z.writestr("evidence.json", ev_json)
        z.writestr("topology.json", topo_json)
        z.writestr(
            "README.txt",
            "SOC Assessment bundle\n"
            "- Abra report.html (topologia offline)\n"
            "- inventory.json/evidence.json/topology.json para evidência e integração\n"
        )

    return zip_path


# =========================
# Main
# =========================

def main() -> int:
    ap = argparse.ArgumentParser(description="SOC Assessment (zip-only in Downloads) + HTML topology offline (lanes)")
    ap.add_argument("--cidr", action="append", default=[], help="CIDR(s) para nmap (opcional). Pode repetir.")
    ap.add_argument("--zip-name", default=None, help="Prefixo do ZIP (ex: Cliente_ABC).")
    args = ap.parse_args()

    print("[+] Coletando evidências...")
    evidence = collect_evidence()

    print("[+] Construindo inventário...")
    inv = build_inventory(evidence)

    if args.cidr:
        print("[+] nmap (opcional) ...")
        inv.nmap = run_nmap(args.cidr)  # type: ignore

    print("[+] Montando topologia...")
    topo = build_topology(inv)

    print("[+] Gerando report.html ...")
    html = build_report_html(inv, topo)

    base = args.zip_name or f"soc_assess_{inv.host.hostname}"
    zip_path = write_zip_to_downloads(base, html, inv, evidence, topo)

    print(f"[OK] ZIP gerado em Downloads: {zip_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())