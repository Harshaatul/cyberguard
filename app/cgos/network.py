"""
The pretend lab network 10.10.20.0/24.

Every answer (ping times, open ports, web pages, DNS records) comes from the machine's
network description in content/cgos/machines/<machine>.json. No packet ever leaves the
server: there is no socket code anywhere in the CyberGuard Terminal. Addresses outside the lab are
refused with a clear "offline" message, so learners cannot scan real systems from here.
"""

import hashlib
import ipaddress

OFFLINE_NOTE = "Network unreachable (CyberGuard Terminal is offline: lab hosts only, 10.10.20.0/24)"
LEGAL_NOTE = ("Only scan systems you own or have written permission to test. Unauthorised scanning "
              "can be a crime (in India, under the IT Act 2000).")


class Network:
    def __init__(self, data: dict, hostname: str):
        self.data = data
        self.subnet = ipaddress.ip_network(data["subnet"])
        self.interface = data["interface"]
        self.dns_server = data["dns_server"]
        self.hostname = hostname
        self.hosts = {h["ip"]: h for h in data["hosts"]}
        self.names: dict[str, str] = {}
        for host in data["hosts"]:
            for name in host.get("names", []):
                self.names[name.lower()] = host["ip"]
        self.names[hostname.lower()] = self.interface["ip"]
        self.names["localhost"] = "127.0.0.1"

    # ------------------------------------------------------------------ addresses

    @staticmethod
    def parse_ip(text: str):
        try:
            return ipaddress.ip_address(text)
        except ValueError:
            return None

    def resolve(self, name: str) -> str | None:
        """A name or an address -> an IP address string, or None if it cannot be resolved."""
        name = name.strip().rstrip(".").lower()
        if self.parse_ip(name):
            return name
        return self.names.get(name)

    def in_lab(self, ip: str) -> bool:
        address = self.parse_ip(ip)
        return address is not None and (address in self.subnet or address.is_loopback)

    def is_self(self, ip: str) -> bool:
        return ip == self.interface["ip"] or ip.startswith("127.")

    def host(self, ip: str) -> dict | None:
        if self.is_self(ip):
            return {"ip": ip, "names": [self.hostname], "ports": self.data.get("self_ports", []), "self": True}
        return self.hosts.get(ip)

    def name_for(self, ip: str) -> str | None:
        host = self.host(ip)
        return host["names"][0] if host and host.get("names") else None

    def label(self, ip: str) -> str:
        name = self.name_for(ip)
        return f"{name} ({ip})" if name else ip

    def latency_ms(self, ip: str, seq: int = 0) -> float:
        """A believable, repeatable round-trip time for this host."""
        base = 0.02 if self.is_self(ip) else float(self.host(ip).get("latency_ms", 0.4))
        jitter = int(hashlib.sha256(f"{ip}:{seq}".encode()).hexdigest()[:4], 16) / 65535
        return round(base * (0.85 + 0.3 * jitter), 3)

    def ports(self, ip: str) -> list[dict]:
        host = self.host(ip)
        return host.get("ports", []) if host else []

    def http_site(self, ip: str, port: int) -> dict | None:
        host = self.host(ip)
        return (host or {}).get("http", {}).get(str(port))

    def dns_records(self, name: str, kind: str) -> list[str]:
        name = name.rstrip(".").lower()
        if kind == "A":
            ip = self.names.get(name)
            return [ip] if ip and name != "localhost" else []
        return self.data.get("dns_extra", {}).get(name, {}).get(kind, [])
