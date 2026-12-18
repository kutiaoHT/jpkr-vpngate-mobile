"""Publish VPN Gate's public TCP candidates with stable, retained identities."""
import base64
import concurrent.futures
import csv
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import socket
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def parse(raw):
    rows = csv.DictReader(io.StringIO("HostName" + raw.split("#HostName", 1)[1]))
    nodes = {}
    for row in rows:
        country = row.get("CountryShort")
        if country not in ("JP", "KR") or row["HostName"].startswith("public-vpn-"):
            continue
        try:
            address = ipaddress.IPv4Address(row["IP"])
            data = base64.b64decode(row["OpenVPN_ConfigData_Base64"], validate=True).decode("utf-8")
            remote = re.search(r"(?m)^remote[ \t]+(\S+)[ \t]+(\d+)", data)
            protocol = re.search(r"(?m)^proto[ \t]+tcp(?:-client)?\s*$", data)
            port = int(remote[2])
            if not address.is_global or remote[1] != str(address) or not protocol or not 1 <= port <= 65535:
                continue
            cipher = re.search(r"(?m)^cipher[ \t]+([\w-]+)", data)[1]
            auth = re.search(r"(?m)^auth[ \t]+([\w-]+)", data)[1]
            identity = f"{country}|{row['HostName']}|{address}|{port}"
            name = country + "-" + hashlib.sha256(identity.encode()).hexdigest()[:14]
            node = {
                "name": name, "type": "openvpn", "server": str(address), "port": port,
                "proto": "tcp", "username": "vpn", "password": "vpn",
                "cipher": cipher, "auth": auth, "data-ciphers": [cipher],
                "data-ciphers-fallback": cipher, "comp-lzo": "no",
            }
            # Use VPN Gate's public vpn/vpn authentication. Older Concord builds
            # reject the shared X.509 v1 client certificate. Keep server CA validation.
            for tag in ("ca",):
                block = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", data, re.S)
                if block:
                    node[tag] = block[1]
            if "ca" in node:
                nodes[name] = node
        except (TypeError, ValueError, UnicodeError, KeyError, IndexError):
            continue
    if not nodes:
        raise ValueError("no Japanese or Korean TCP candidates in source")
    return nodes


def reachable(item):
    name, node = item
    try:
        with socket.create_connection((node["server"], node["port"]), timeout=4):
            return name
    except OSError:
        return None


def write_json(path, content):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def publish(candidates, available):
    output = ROOT / "providers"
    output.mkdir(exist_ok=True)
    archive_path = output / "archive.json"
    archive = json.loads(archive_path.read_text(encoding="utf-8")) if archive_path.exists() else {}
    # A phone's manually selected endpoint must survive refreshes and source-list removal.
    for name in available:
        archive[name] = candidates[name]
    for node in archive.values():
        node.pop("cert", None)
        node.pop("key", None)
    for country in ("JP", "KR"):
        members = [node for name, node in archive.items() if name.startswith(country + "-")]
        if not members:
            raise ValueError("no retained candidates for " + country)
    write_json(archive_path, archive)
    for country in ("JP", "KR"):
        members = [node for name, node in archive.items() if name.startswith(country + "-")]
        # JSON is also valid YAML and avoids a dependency in the scheduled updater.
        write_json(output / (country.lower() + ".yaml"), {"proxies": members})
    write_json(output / "status.json", {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "source": "https://www.vpngate.net/api/iphone/",
        "check": "TCP reachability from the runner. Phone must test the complete airport chain.",
        "currently_reachable": sorted(available),
        "retained_count": {c: sum(n.startswith(c + "-") for n in archive) for c in ("JP", "KR")},
    })


def main():
    request = urllib.request.Request(
        "https://www.vpngate.net/api/iphone/",
        headers={"User-Agent": "vpngate-jpkr-public-updater/1.0"},
    )
    with urllib.request.urlopen(request, timeout=35) as response:
        raw = response.read(12_000_000).decode("utf-8-sig")
    candidates = parse(raw)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        available = [name for name in executor.map(reachable, candidates.items()) if name]
    if not available:
        raise RuntimeError("all TCP checks failed, retaining the previous publication")
    publish(candidates, available)
    print("Updated public candidates", {c: sum(n.startswith(c) for n in available) for c in ("JP", "KR")})


if __name__ == "__main__":
    main()
