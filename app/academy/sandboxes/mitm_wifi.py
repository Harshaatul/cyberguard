"""
Man-in-the-Middle sandbox: Rahul logs in to the staff portal from airport Wi-Fi.

The learner picks the Wi-Fi network and whether the address starts with http:// or https://.
The server works out what an attacker running the fake ("evil twin") hotspot would capture.
Everything is pretend: the "packets" are text built here, nothing is sent anywhere.

Safe mode = the portal uses HTTPS with HSTS (a rule that makes the browser always use HTTPS
for this site), so even typing http:// cannot be downgraded by the attacker (SSL stripping).
"""

NETWORKS = {
    "official": "Airport_WiFi (the airport's real network)",
    "twin": "Airport_Free_WiFi (an evil twin run by the attacker)",
}
DEMO_USER, DEMO_PASSWORD = "rahul", "Monsoon@2024"  # practice credentials, not real ones


def run(inputs: dict, mode: str, **_ctx) -> dict:
    network = inputs.get("network") if inputs.get("network") in NETWORKS else "twin"
    scheme = "http" if inputs.get("scheme") == "http" else "https"
    hsts = mode == "safe"
    used = "https" if hsts else scheme  # HSTS: the browser upgrades http:// to https:// by itself

    packets = []
    if network == "twin":
        packets.append({"kind": "dns", "text": "DNS query: portal.lab -> 10.10.20.12"})
        if used == "http":
            packets += [
                {"kind": "plain", "text": "GET http://portal.lab/login HTTP/1.1"},
                {"kind": "secret", "text": f"POST /login  user={DEMO_USER}&pass={DEMO_PASSWORD}"},
                {"kind": "secret", "text": "Set-Cookie: session=7f3a9c2e81d4 (the attacker can reuse it)"},
            ]
        else:
            if scheme == "http" and hsts:
                packets.append({"kind": "blocked", "text": "SSL strip attempt: attacker answers http://portal.lab "
                                                           "itself... ignored, the browser already switched to HTTPS (HSTS)"})
            packets += [
                {"kind": "plain", "text": "TLS 1.3 ClientHello  server name: portal.lab"},
                {"kind": "cipher", "text": "Application data (encrypted, 412 bytes): 8f 2a 61 d0 3b 9e c7 41 05 aa ..."},
                {"kind": "cipher", "text": "Application data (encrypted, 1,904 bytes): 1c 77 e2 09 b4 3f 58 ..."},
            ]

    captured = any(p["kind"] == "secret" for p in packets)
    achieved = []
    if not hsts and captured:
        achieved.append("credentials_captured")
    if hsts and network == "twin" and scheme == "http":
        achieved.append("strip_blocked")

    if network == "official":
        message = "On the real network the attacker is not in the middle, so they see nothing."
    elif captured:
        message = "Captured! Over plain HTTP the password crossed the attacker's hotspot as readable text."
    elif hsts and scheme == "http":
        message = "Protected. HSTS made the browser use HTTPS even though you typed http://, so the attacker only saw encrypted data."
    else:
        message = "The attacker sees which site you visit, but HTTPS encrypts the password and cookie."
    return {"network": network, "network_name": NETWORKS[network], "scheme": scheme, "used": used,
            "hsts": hsts, "packets": packets, "captured": captured, "message": message, "achieved": achieved}
