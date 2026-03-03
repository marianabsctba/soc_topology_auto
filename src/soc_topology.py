#!/usr/bin/env python3
"""
SOC Assessment (Sizing & Implantação) - ZIP único em Downloads + Report HTML offline + Topologia estilo PlantUML

Regras:
- NÃO grava arquivos no projeto (nem output/). Só gera 1 ZIP em Downloads.
- ZIP contém: report.html, inventory.json, evidence.json, topology.json, README.txt
- Windows + Linux (best effort)
- Endpoint Security:
  - CONFIRMADO: SecurityCenter2 (AV registrado) + Defender (Get-MpComputerStatus)
  - A_VALIDAR: Uninstall registry + heurística por strings (bem controlada)
- Dedup: listeners, conexões, produtos

Uso:
  py .\src\soc_topology.py --zip-name "Cliente_ABC"
  py .\src\soc_topology.py --zip-name "Cliente_ABC" --cidr 10.0.0.0/24
"""

from __future__ import annotations

import argparse
import ipaddress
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


def get_cmd_out(evidence: Dict[str, Any], cmd_contains: str) -> str:
    cc = cmd_contains.lower()
    for c in evidence.get("commands", []):
        if cc in (c.get("cmd") or "").lower():
            return c.get("stdout") or ""
    return ""


def is_public_ip(host: str) -> bool:
    """
    Retorna True se host for IPv4/IPv6 público.
    Se for hostname, retorna False (não resolve DNS).
    """
    h = (host or "").strip().strip("[]")
    if not h:
        return False
    # ignora loopback e placeholders
    if h in ("127.0.0.1", "::1", "0.0.0.0", "::"):
        return False
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_global
    except Exception:
        return False


def is_private_ip(host: str) -> bool:
    h = (host or "").strip().strip("[]")
    if not h:
        return False
    if h in ("127.0.0.1", "::1", "0.0.0.0", "::"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except Exception:
        return False


# =========================
# Dedup helpers
# =========================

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


def dedupe_products(items: List["EndpointProduct"]) -> List["EndpointProduct"]:
    seen = set()
    out: List[EndpointProduct] = []
    for it in items:
        key = (
            (it.vendor or "").strip().lower(),
            (it.product or "").strip().lower(),
            (it.version or "").strip().lower(),
            it.source,
            it.confidence,
            (it.category or "").strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


# =========================
# Data model
# =========================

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
    category: str          # AV/EDR | VPN | Proxy/SWG | Agent | DLP | MDM/UEM | PAM/MFA | Other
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
    sizing_hints: Dict[str, Any]
    nmap: Optional[Dict[str, Any]] = None
    notes: Optional[List[str]] = None


# =========================
# Heuristics / Signatures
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

# Heurística controlada: keywords mais "fortes" (evita falso positivo por "security/endpoint" genérico)
# Use termos bem específicos de vendor/produto/serviço.
ENDPOINT_SIGNATURES = [
    # vendor, product, category, keywords
    ("Microsoft", "Microsoft Defender", "AV/EDR", ["msmpeng", "windefend", "mdatp"]),
    ("CrowdStrike", "Falcon Sensor", "AV/EDR", ["csfalcon", "falcon-sensor"]),
    ("SentinelOne", "SentinelOne Agent", "AV/EDR", ["sentinelagent", "sentinelone"]),
    ("Sophos", "Sophos Endpoint", "AV/EDR", ["savservice", "sophoshealth", "sophos endpoint", "sophosinterceptx"]),
    ("Trend Micro", "Trend Micro Endpoint", "AV/EDR", ["ntrtscan", "tmlisten", "trend micro apex", "ds_agent"]),
    ("Trellix/McAfee", "McAfee Endpoint", "AV/EDR", ["mfetp", "mfevtps", "mcshield"]),
    ("Bitdefender", "Bitdefender Endpoint", "AV/EDR", ["bdservicehost", "epsecurityservice"]),
    ("Kaspersky", "Kaspersky Endpoint", "AV/EDR", ["avp.exe", "kavfs", "kaspersky endpoint security"]),
    ("ESET", "ESET Endpoint", "AV/EDR", ["ekrn.exe", "eset security"]),
    ("Symantec", "Symantec Endpoint Protection", "AV/EDR", ["smc.exe", "sep master service", "symantec endpoint protection"]),
    ("Palo Alto", "Cortex XDR Agent", "AV/EDR", ["cyvera", "cortex xdr", "xdr agent"]),
    ("VMware", "Carbon Black", "AV/EDR", ["carbon black", "cb defense", "repcli"]),

    ("Fortinet", "FortiClient", "VPN", ["forticlient", "fortitray"]),
    ("Cisco", "Cisco Secure Client / AnyConnect", "VPN", ["vpnui.exe", "anyconnect", "cisco secure client"]),
    ("Palo Alto", "GlobalProtect", "VPN", ["pan gps", "globalprotect"]),

    ("Zscaler", "Zscaler Client Connector", "Proxy/SWG", ["zscaler", "zccservice", "zsatunnel"]),
    ("Netskope", "Netskope Client", "Proxy/SWG", ["netskope", "stagent", "nsclient"]),

    ("Wazuh", "Wazuh Agent", "Agent", ["wazuh-agent", "ossec-agent", "wazuhsvc"]),
    ("Elastic", "Elastic Agent", "Agent", ["elastic-agent"]),
    ("Elastic", "Beats (Filebeat/Winlogbeat/Auditbeat)", "Agent", ["filebeat", "winlogbeat", "auditbeat"]),
    ("Osquery", "Osquery", "Agent", ["osqueryd", "osqueryi"]),
    ("Splunk", "Splunk Universal Forwarder", "Agent", ["splunkforwarder", "splunkd"]),
]

CLOUD_HINTS = [
    ("AWS", ["amazonaws.com", "cloudfront"]),
    ("Azure", ["windows.net", "microsoftonline.com"]),
    ("GCP", ["googleapis.com", "googleusercontent.com"]),
]


# =========================
# Evidence collection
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

            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses | Sort-Object -Unique"',

            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,Domain,TotalPhysicalMemory | Format-List"',
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfLogicalProcessors | Format-List"',

            # Endpoint Security - fontes fortes
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,pathToSignedProductExe,productState,timestamp | ConvertTo-Json -Depth 4 } catch { \"ERROR: SecurityCenter2 \" + $_.Exception.Message }"',
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntispywareEnabled,AntivirusEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,NISEnabled,OnAccessProtectionEnabled,RealTimeProtectionEnabled,SignatureVersion,EngineVersion,AntivirusSignatureVersion | ConvertTo-Json -Depth 4 } catch { \"ERROR: Get-MpComputerStatus \" + $_.Exception.Message }"',

            # Inventário (A_VALIDAR)
            r'powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $paths=@(\"HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*\",\"HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*\"); Get-ItemProperty $paths -ErrorAction SilentlyContinue | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate | Where-Object {$_.DisplayName} | Sort-Object Publisher,DisplayName | ConvertTo-Json -Depth 4 } catch { \"ERROR: Uninstall \" + $_.Exception.Message }"',

            # Telemetria disponível (capacidade)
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
# Parsers: network
# =========================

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
    out = get_cmd_out(evidence, "netstat -ano")

    for line in out.splitlines():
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
    out = get_cmd_out(evidence, "ss -tunap")

    for line in out.splitlines():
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


# =========================
# Parsers: hardware (Windows)
# =========================

def parse_windows_hw(evidence: Dict[str, Any]) -> Dict[str, Any]:
    info = {"manufacturer": None, "model": None, "domain": None, "ram_gb": None, "cpu": None}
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

    return info


# =========================
# Endpoint Security Detection (strong + controlled heuristic)
# =========================

def parse_securitycenter2_av(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    out = get_cmd_out(evidence, "SecurityCenter2".lower())
    if not out or out.strip().startswith("ERROR:"):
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
        # vendor aproximado
        vendor = dn.split(" ")[0] if dn else "Unknown"
        prods.append(EndpointProduct(
            vendor=vendor,
            product=dn,
            version=None,
            category="AV/EDR",
            confidence="CONFIRMADO",
            source="SecurityCenter2",
            evidence=f"exe={path}; timestamp={ts}"
        ))
    return prods


def parse_defender_status(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    out = get_cmd_out(evidence, "Get-MpComputerStatus".lower())
    if not out or out.strip().startswith("ERROR:"):
        return []
    try:
        d = json.loads(out)
    except Exception:
        return []

    enabled = bool(d.get("AntivirusEnabled")) or bool(d.get("RealTimeProtectionEnabled")) or bool(d.get("AMServiceEnabled"))
    if not enabled:
        return []

    ver = d.get("AntivirusSignatureVersion") or d.get("SignatureVersion") or d.get("EngineVersion")
    ev = " | ".join([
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
        evidence=ev
    )]


def parse_uninstall_inventory(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    """
    A_VALIDAR (inventário). Filtra agressivamente para não criar "todos os EDRs":
    - só entra se bater em assinatura específica (ENDPOINT_SIGNATURES), OU
    - publisher/nome contiver vendor forte (trend micro, kaspersky, crowdstrike etc.)
    """
    out = get_cmd_out(evidence, "Uninstall".lower())
    if not out or out.strip().startswith("ERROR:"):
        return []

    try:
        data = json.loads(out)
    except Exception:
        return []

    items = data if isinstance(data, list) else [data]
    prods: List[EndpointProduct] = []

    # vendors fortes (fallback)
    strong_vendors = [
        "microsoft", "crowdstrike", "sentinelone", "sophos", "trend micro", "kaspersky", "eset",
        "symantec", "broadcom", "trellix", "mcafee", "bitdefender", "zscaler", "netskope",
        "palo alto", "vmware", "carbon black", "splunk", "wazuh", "elastic"
    ]

    for it in items:
        name = (it.get("DisplayName") or "").strip()
        ver = (it.get("DisplayVersion") or "").strip() or None
        pub = (it.get("Publisher") or "").strip()
        if not name:
            continue

        lowered = f"{pub} {name}".lower()

        matched = None
        for v, prod, category, kws in ENDPOINT_SIGNATURES:
            if any(kw.lower() in lowered for kw in kws):
                matched = (v, prod, category)
                break

        # fallback vendor check (bem mais restritivo que antes)
        has_strong_vendor = any(v in lowered for v in strong_vendors)

        if not matched and not has_strong_vendor:
            continue

        if matched:
            vendor, product, category = matched
            prods.append(EndpointProduct(
                vendor=vendor,
                product=name,  # mantém o nome real do uninstall
                version=ver,
                category=category,
                confidence="A_VALIDAR",
                source="Uninstall",
                evidence=f"Publisher={pub}"
            ))
        else:
            vendor = pub or (name.split(" ")[0] if name else "Unknown")
            prods.append(EndpointProduct(
                vendor=vendor,
                product=name,
                version=ver,
                category="Other",
                confidence="A_VALIDAR",
                source="Uninstall",
                evidence=f"Publisher={pub}"
            ))

    # limita para não explodir relatório
    prods = dedupe_products(prods)
    return prods[:80]


def heuristic_from_process_services(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    """
    A_VALIDAR: matching controlado por keywords fortes nas evidências.
    """
    blob = "\n".join(
        (c.get("stdout") or "") + "\n" + (c.get("stderr") or "")
        for c in evidence.get("commands", [])
    ).lower()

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
    return dedupe_products(prods)


def detect_endpoint_products(evidence: Dict[str, Any]) -> List[EndpointProduct]:
    products: List[EndpointProduct] = []

    if is_windows():
        strong = []
        strong += parse_securitycenter2_av(evidence)
        strong += parse_defender_status(evidence)
        strong = dedupe_products(strong)

        products += strong

        weak = []
        weak += heuristic_from_process_services(evidence)
        weak += parse_uninstall_inventory(evidence)
        weak = dedupe_products(weak)

        # Se já existe CONFIRMADO do mesmo vendor, não duplicar com A_VALIDAR do mesmo vendor+produto genérico
        confirmed_vendors = {p.vendor.strip().lower() for p in strong}
        filtered_weak: List[EndpointProduct] = []
        for p in weak:
            v = p.vendor.strip().lower()
            if v in confirmed_vendors and "defender" in (p.product or "").lower():
                continue
            filtered_weak.append(p)

        products += filtered_weak
    else:
        products += heuristic_from_process_services(evidence)

    return dedupe_products(products)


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
# Inventory builder
# =========================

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

    # sizing hints
    ports_seen = {l.port for l in listeners}
    confirmed = [p for p in endpoint_products if p.confidence == "CONFIRMADO"]
    aval = [p for p in endpoint_products if p.confidence != "CONFIRMADO"]

    sizing: Dict[str, Any] = {}
    sizing["listener_count_observed"] = len(listeners)
    sizing["connection_count_observed"] = len(conns)
    sizing["endpoint_security_confirmed_count"] = len(confirmed)
    sizing["endpoint_security_a_validar_count"] = len(aval)
    sizing["interesting_listeners"] = [{"port": p, "label": INTERESTING_PORTS.get(p, "")} for p in sorted(ports_seen) if p in INTERESTING_PORTS]

    recs: List[str] = []
    if confirmed:
        recs.append("Há Endpoint Security CONFIRMADO neste host (fonte forte). Validar escopo (qtd endpoints/servidores) e integração para sizing do SOC.")
    else:
        recs.append("Nenhum Endpoint Security foi CONFIRMADO por fonte forte. Pode ser bloqueio/permissão ou ausência no host. Validar com TI/segurança do cliente.")
    if any(p in ports_seen for p in (514, 5044, 1514, 1515)):
        recs.append("Há listeners típicos de forwarding/coleta (Syslog/Beats/Wazuh). Validar origens e retenção para sizing.")
    if any(p in ports_seen for p in (53, 88, 389, 636, 445)):
        recs.append("Há indícios de identidade/DNS/AD. Validar ingestão de logs e requisitos de correlação no SIEM.")
    sizing["recommendations"] = recs

    return Inventory(
        host=host,
        dns_servers=dns,
        routes=routes,
        listeners=listeners,
        connections=conns,
        endpoint_products=endpoint_products,
        sizing_hints=sizing,
        notes=notes or None,
        nmap=None,
    )


# =========================
# Topology: PlantUML-style boxes + connectors
# =========================

def build_topology(inv: Inventory) -> Dict[str, Any]:
    """
    Topologia enxuta (tipo PlantUML):
      Host -> Endpoint Security -> Identity -> Collectors -> SIEM -> Internet
           -> Network (nmap) (opcional)
    """
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    def add_node(node_id: str, label: str, lane: str, kind: str) -> None:
        nodes.append({"id": node_id, "label": label, "lane": lane, "kind": kind})

    def add_edge(src: str, dst: str, label: str = "") -> None:
        edges.append({"from": src, "to": dst, "label": label})

    # Host
    host_label = inv.host.hostname + (f"\\nDomain: {inv.host.domain}" if inv.host.domain else "")
    add_node("host", host_label, "endpoints", "host")

    # Endpoint security: uma caixa só
    confirmed = [p for p in inv.endpoint_products if p.confidence == "CONFIRMADO"]
    aval = [p for p in inv.endpoint_products if p.confidence != "CONFIRMADO"]
    if confirmed or aval:
        add_node("eps", f"Endpoint Security\\n{len(confirmed)} confirmado(s) / {len(aval)} a validar", "endpoints", "bucket")
        add_edge("host", "eps", "protect")

    # Identity (por portas)
    ports_seen = {l.port for l in inv.listeners}
    if ports_seen.intersection({53, 88, 389, 636, 445}):
        add_node("identity", "Identity (AD/DNS)\\nA validar", "identity", "bucket_warn")
        add_edge("host", "identity", "auth/dns")

    # Collectors/Forwarders
    if ports_seen.intersection({514, 1514, 1515, 5044}):
        add_node("collectors", "Collectors / Forwarders\\nA validar", "collectors", "bucket")
        add_edge("host", "collectors", "logs")

    # SIEM
    if ports_seen.intersection({9200, 5601}):
        add_node("siem", "SIEM / Index / Dashboard\\nA validar", "siem", "bucket")
        # se tiver collectors, liga deles; senão liga do host
        add_edge("collectors" if any(n["id"] == "collectors" for n in nodes) else "host", "siem", "ingest")

    # Network (nmap)
    if inv.nmap and inv.nmap.get("hosts_up"):
        add_node("net", f"Network (nmap)\\n{inv.nmap.get('count_up',0)} host(s) up", "network", "bucket")
        add_edge("host", "net", "discover")

    # Remotos: separar internos vs públicos
    freq_pub: Dict[str, int] = {}
    freq_priv: Dict[str, int] = {}
    for c in inv.connections:
        r = (c.remote or "").strip().strip("[]")
        if not r or r in ("*", "0.0.0.0", "::", "127.0.0.1", "::1"):
            continue
        if is_public_ip(r):
            freq_pub[r] = freq_pub.get(r, 0) + 1
        elif is_private_ip(r):
            freq_priv[r] = freq_priv.get(r, 0) + 1

    if freq_priv:
        add_node("internal_flows", f"Internal Flows\\n{len(freq_priv)} destino(s)", "network", "bucket_warn")
        add_edge("host", "internal_flows", "flows")

    if freq_pub:
        add_node("internet", "Cloud / Internet\\n(observado)", "internet", "bucket")
        add_edge("host", "internet", "flows")

    # dedupe nodes by id
    node_by_id: Dict[str, Dict[str, Any]] = {}
    for n in nodes:
        node_by_id[n["id"]] = n
    nodes = list(node_by_id.values())

    # dedupe edges
    edge_seen = set()
    edges2 = []
    for e in edges:
        k = (e["from"], e["to"], e.get("label", ""))
        if k in edge_seen:
            continue
        edge_seen.add(k)
        edges2.append(e)

    return {"nodes": nodes, "edges": edges2}


# =========================
# HTML report (offline)
# =========================

def build_report_html(inv: Inventory, topology: Dict[str, Any]) -> str:
    # Endpoint products table (separado por categoria correta)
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

    # Network previews
    dns_html = ", ".join(inv.dns_servers) if inv.dns_servers else "-"
    routes_preview = "\n".join(inv.routes[:80]) if inv.routes else "-"
    listeners_preview = "\n".join(
        f"{l.proto} {l.local}:{l.port} {INTERESTING_PORTS.get(l.port,'')}".strip()
        for l in inv.listeners[:180]
    ) or "-"
    conns_preview = "\n".join(
        f"{c.proto} {c.local}:{c.lport} -> {c.remote}:{c.rport}".strip()
        for c in inv.connections[:180]
    ) or "-"

    recs = inv.sizing_hints.get("recommendations", []) if inv.sizing_hints else []
    recs_html = "".join(f"<li>{html_escape(r)}</li>" for r in recs) if recs else "<li>-</li>"

    topo_json = json.dumps(topology, ensure_ascii=False)

    return f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SOC Assessment - {html_escape(inv.host.hostname)}</title>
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
    .hint {{ color:#374151; font-size: 13px; }}
    .topoWrap {{ border:1px solid #e5e7eb; border-radius: 12px; padding: 10px; overflow:auto; }}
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
      <div class="hint" style="margin-top:10px;"><b>Observação:</b> coleta “best effort”; ambientes com hardening/GPO/EDR podem reduzir visibilidade.</div>
    </div>
  </div>

  <h2 style="margin-top:18px;">Topologia (offline) — estilo PlantUML</h2>
  <div class="topoWrap">
    <div class="hint" style="margin-bottom:10px;">
      <button class="btn" onclick="downloadTopologyJson()">baixar topology.json</button>
    </div>
    <svg id="toposvg" width="1500" height="520" viewBox="0 0 1500 520" role="img" aria-label="Topologia">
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

  <div class="grid" style="margin-top:12px;">
    <div class="card">
      <h2>Recomendações para sizing</h2>
      <ul>{recs_html}</ul>
      <div class="hint"><b>Contagens:</b> conexões={inv.sizing_hints.get("connection_count_observed",0)}; listeners={inv.sizing_hints.get("listener_count_observed",0)}</div>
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
      const nodes = TOPO.nodes || [];
      const edges = TOPO.edges || [];

      // lanes fixas (colunas)
      const lanes = [
        {{ key: "endpoints", title: "Endpoints / Host", x: 40,  w: 220 }},
        {{ key: "identity",  title: "Identity (AD/DNS)", x: 280, w: 220 }},
        {{ key: "collectors",title: "Collectors / Forwarders", x: 520, w: 220 }},
        {{ key: "siem",      title: "SIEM / Index / Dashboard", x: 760, w: 220 }},
        {{ key: "network",   title: "Network (nmap / internal)", x: 1000, w: 220 }},
        {{ key: "internet",  title: "Cloud / Internet", x: 1240, w: 220 }},
      ];

      // agrupa por lane
      const byLane = {{}};
      for (const n of nodes) {{
        const k = n.lane || "endpoints";
        if (!byLane[k]) byLane[k] = [];
        byLane[k].push(n);
      }}

      // altura dinâmica: base + 1 linha por nó
      let maxCount = 1;
      for (const L of lanes) {{
        const c = (byLane[L.key] || []).length;
        if (c > maxCount) maxCount = c;
      }}
      const height = Math.max(520, 120 + maxCount * 90);
      svg.setAttribute("height", String(height));
      svg.setAttribute("viewBox", "0 0 1500 " + height);

      // limpa svg (mantém primeiro rect)
      while (svg.childNodes.length > 1) svg.removeChild(svg.lastChild);
      const bg = document.createElementNS("http://www.w3.org/2000/svg","rect");
      bg.setAttribute("x","0"); bg.setAttribute("y","0");
      bg.setAttribute("width","1500"); bg.setAttribute("height", String(height));
      bg.setAttribute("fill","#ffffff");
      svg.appendChild(bg);

      const laneMap = {{}};
      for (const L of lanes) laneMap[L.key] = L;

      // desenha lanes
      for (const L of lanes) {{
        const rect = document.createElementNS("http://www.w3.org/2000/svg","rect");
        rect.setAttribute("x", L.x);
        rect.setAttribute("y", 20);
        rect.setAttribute("width", L.w);
        rect.setAttribute("height", height - 40);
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

      // posições: poucas caixas por lane, empilhadas (PlantUML vibe)
      const pos = {{}};
      for (const key in byLane) {{
        const list = byLane[key];
        const L = laneMap[key] || laneMap["endpoints"];
        let y = 110;
        for (const n of list) {{
          pos[n.id] = {{ x: L.x + (L.w/2), y: y }};
          y += 90;
        }}
      }}

      function style(kind) {{
        const map = {{
          host:        {{ fill:"#111",   stroke:"#111",   text:"#fff" }},
          bucket:      {{ fill:"#e2e8f0", stroke:"#94a3b8", text:"#111" }},
          bucket_warn: {{ fill:"#fffbeb", stroke:"#f59e0b", text:"#111" }},
        }};
        return map[kind] || {{ fill:"#e5e7eb", stroke:"#cbd5e1", text:"#111" }};
      }}

      // edges (conectores)
      for (const e of edges) {{
        const a = pos[e.from], b = pos[e.to];
        if (!a || !b) continue;

        const line = document.createElementNS("http://www.w3.org/2000/svg","line");
        line.setAttribute("x1", a.x);
        line.setAttribute("y1", a.y);
        line.setAttribute("x2", b.x);
        line.setAttribute("y2", b.y);
        line.setAttribute("stroke", "#94a3b8");
        line.setAttribute("stroke-width", "2");
        svg.appendChild(line);

        if (e.label) {{
          const t = document.createElementNS("http://www.w3.org/2000/svg","text");
          t.setAttribute("x", (a.x + b.x)/2);
          t.setAttribute("y", (a.y + b.y)/2 - 8);
          t.setAttribute("font-size", "12");
          t.setAttribute("fill", "#334155");
          t.textContent = e.label;
          svg.appendChild(t);
        }}
      }}

      // nodes (caixinhas)
      for (const n of nodes) {{
        const p = pos[n.id];
        if (!p) continue;
        const s = style(n.kind);

        const g = document.createElementNS("http://www.w3.org/2000/svg","g");
        g.setAttribute("transform", "translate(" + p.x + "," + p.y + ")");
        svg.appendChild(g);

        const w = (n.kind === "host") ? 220 : 210;
        const h = 60;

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
        text.setAttribute("y", "-8");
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
# ZIP output (only)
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
            "- Abra report.html (topologia offline, estilo PlantUML)\n"
            "- inventory.json/evidence.json/topology.json para evidência e integração\n"
        )

    return zip_path


# =========================
# Main
# =========================

def main() -> int:
    ap = argparse.ArgumentParser(description="SOC Assessment (zip-only in Downloads) + HTML offline + PlantUML-style topology")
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