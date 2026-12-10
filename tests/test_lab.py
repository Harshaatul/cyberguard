"""
Attack Lab (report FR 3.2.2, 3.2.3): the practice site, the collector's behaviour windows,
real attack runs end to end, controls, limits, exports and the packet capture.

The end-to-end tests start the real practice site on a free local port and send real HTTP.
"""

import socket
import struct
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.config import get_settings
from app.lab import engine as engine_module
from app.lab.collector import Collector, Windows
from app.lab.pcap import build
from app.lab.target import ShopDatabase, create_target_app
from app.models.lab import AttackRun, Detection, NetworkData
from app.services import lab_service
from tests.conftest import complete_onboarding, csrf_headers, register


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module", autouse=True)
def lab_port():
    settings = get_settings()
    old = settings.lab_target_port
    settings.lab_target_port = free_port()
    yield settings.lab_target_port
    settings.lab_target_port = old


@pytest.fixture()
def lab(db_session_factory, tmp_path, monkeypatch):
    from app.routers.api.lab import launch_rate
    launch_rate.reset()
    monkeypatch.setattr(lab_service.lab, "session_factory", db_session_factory)
    monkeypatch.setattr(lab_service.lab.collector, "log_path", tmp_path / "access.log")
    lab_service.lab.shop.reset()
    yield lab_service.lab
    engine = lab_service.lab.engine
    if engine is not None and engine.is_alive():
        engine.stop()
        engine.join(timeout=10)
    lab_service.lab.flush()


@pytest.fixture()
def model(db_session_factory, tmp_path):
    """Register the tiny test model from test_ml so the detector has something to run."""
    import joblib
    from app.ml.predict import clear_cache
    from app.models.ml import MLDataset, ModelVersion
    from tests.test_ml import tiny_bundle
    path = tmp_path / "rf.joblib"
    joblib.dump(tiny_bundle(), path)
    with db_session_factory() as db:
        data = MLDataset(name="t", fingerprint="a" * 64, manifest_json={}, status="approved")
        db.add(data)
        db.flush()
        db.add(ModelVersion(version=1, dataset_id=data.id, params_json={}, metrics_json={},
                            feature_importance_json=[], file_path=str(path), file_sha256="0" * 64, is_active=True))
        db.commit()
    clear_cache()
    yield
    clear_cache()


def signed_in(client, name="defender_07", email="def@example.com"):
    register(client, username=name, email=email)
    complete_onboarding(client)
    return client


def launch(client, **body):
    return client.post("/api/lab/runs", json=body, headers=csrf_headers(client))


def wait_finished(client, run_id, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        run = client.get(f"/api/lab/runs/{run_id}").json()
        if run["status"] in ("completed", "terminated", "failed") and run["summary"]:
            return run
        time.sleep(0.5)
    raise AssertionError(f"run {run_id} did not finish: {run}")


# ---------------------------------------------------------------- the practice site itself

def test_shop_is_vulnerable_on_purpose_and_logs_every_request():
    records = []
    shop = ShopDatabase()
    site = TestClient(create_target_app(shop, records.append))
    leaked = site.get("/search", params={"q": "' UNION SELECT username, password FROM users--"}).text
    assert "sunshine1" in leaked                                   # SQL injection reads the users table
    assert site.post("/login", data={"username": "admin'--", "password": "x"}).status_code == 200  # login bypass
    assert site.post("/login", data={"username": "admin", "password": "wrong"}).status_code == 401
    assert site.get("/search", params={"q": "'"}).status_code == 500                         # SQL error shown
    site.post("/comments", data={"name": "x", "comment": "<script>alert(1)</script>"})
    assert "<script>alert(1)</script>" in site.get("/comments").text                        # stored XSS
    assert site.get("/search", params={"q": "1'; DROP TABLE products--"}).status_code == 500  # one statement only
    assert "USB-C cable" in site.get("/products").text
    site.get("/health")
    assert len(records) == 8  # /health is not visitor traffic
    login = records[1]
    assert login["method"] == "POST" and login["path"] == "/login" and login["username"] == "admin'--"
    assert login["payload"] == "admin'-- x" and "username=" in login["body"]
    shop.reset()
    assert "<script>" not in site.get("/comments").text


def test_behaviour_windows_measure_like_the_training_data():
    windows = Windows()
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    record = None
    for i in range(30):  # one IP guessing passwords, 3 per second, two usernames
        record = {"ts": start + timedelta(seconds=i / 3), "client_ip": "203.0.113.5", "method": "POST",
                  "path": "/login", "status": 401, "username": "admin" if i % 2 else "root"}
        windows.add(record)
    context = windows.context(record)
    assert context["source"]["failed_logins"] == 30 and context["source"]["distinct_usernames"] == 2
    assert context["source"]["error_share"] == 1.0 and context["source"]["rps"] == pytest.approx(3.0, abs=0.1)
    assert context["target"]["distinct_ips"] == 1 and context["target"]["rps"] == 3.0
    later = {**record, "ts": record["ts"] + timedelta(seconds=120), "client_ip": "100.64.0.1", "status": 200}
    windows.add(later)
    assert windows.context(later)["target"]["distinct_ips"] == 1  # the old requests left both windows


def test_access_log_is_plain_text_with_timestamps(tmp_path):
    collector = Collector(log_path=tmp_path / "access.log")
    collector.on_request({"ts": datetime(2026, 12, 10, 9, 30, tzinfo=timezone.utc), "client_ip": "198.18.0.7",
                          "method": "GET", "path": "/search", "payload": 'a"b', "status": 200, "bytes": 512,
                          "user_agent": "sqlmap", "duration_ms": 1.5})
    line = (tmp_path / "access.log").read_text()
    assert line.startswith('198.18.0.7 - - [10/Dec/2026:09:30:00 +0000] "GET /search HTTP/1.1" 200 512 "a%22b"')


# ---------------------------------------------------------------- real runs, end to end

def test_brute_force_run_end_to_end(client, lab, model, db_session_factory):
    signed_in(client)
    assert client.get("/api/lab/status").json()["target"]["running"] is True
    run = launch(client, attack_type="brute_force", intensity=20, duration=5, background=True)
    assert run.status_code == 201, run.text
    run_id = run.json()["id"]
    finished = wait_finished(client, run_id)
    summary = finished["summary"]
    assert finished["status"] == "completed"
    assert 80 <= summary["attack_requests"] <= 110 and summary["background_requests"] >= 5
    assert summary["judged"] == summary["requests"]  # the detector classified every request
    assert any(e["event"] == "login_success" for e in summary["events"])  # 'sunshine1' is guess 41
    with db_session_factory() as db:
        rows = db.scalar(select(func.count()).select_from(NetworkData).where(NetworkData.run_id == run_id))
        last = db.scalars(select(NetworkData).where(NetworkData.run_id == run_id, NetworkData.true_label == "brute_force")
                          .order_by(NetworkData.id.desc())).first()
        assert db.scalar(select(func.count()).select_from(Detection).where(Detection.run_id == run_id)) == rows
    assert last.context_json["source"]["failed_logins"] >= 40   # measured live, from the shop's log
    assert last.client_ip.startswith("203.0.113.")

    events = client.get(f"/api/lab/runs/{run_id}/events", params={"limit": 5}).json()
    assert len(events) == 5 and events[0]["detection"]["label"]
    timeline = client.get(f"/api/lab/runs/{run_id}/timeline").json()
    assert sum(sum(s["actual"].values()) for s in timeline["seconds"]) == summary["requests"]

    csv_text = client.get(f"/api/lab/runs/{run_id}/export.csv").text
    assert csv_text.splitlines()[0].startswith("id,time,client_ip") and len(csv_text.splitlines()) == rows + 1
    assert len(client.get(f"/api/lab/runs/{run_id}/export.json").json()) == rows
    pcap = client.get(f"/api/lab/runs/{run_id}/export.pcap").content
    assert struct.unpack("<I", pcap[:4])[0] == 0xA1B2C3D4 and struct.unpack("<I", pcap[20:24])[0] == 101


def test_pause_resume_stop_and_one_run_at_a_time(client, lab, db_session_factory):
    signed_in(client)
    run_id = launch(client, attack_type="ddos", intensity=10, duration=60, botnet=50).json()["id"]
    assert launch(client, attack_type="sqli").status_code == 409
    assert client.post(f"/api/lab/runs/{run_id}/pause", headers=csrf_headers(client)).json()["status"] == "paused"
    time.sleep(1)
    sent_while_paused = client.get(f"/api/lab/runs/{run_id}").json()["live"]["sent"]["attack"]
    time.sleep(1)
    assert client.get(f"/api/lab/runs/{run_id}").json()["live"]["sent"]["attack"] == sent_while_paused
    assert client.post(f"/api/lab/runs/{run_id}/resume", headers=csrf_headers(client)).json()["status"] == "running"
    time.sleep(1)
    client.post(f"/api/lab/runs/{run_id}/stop", headers=csrf_headers(client))
    finished = wait_finished(client, run_id)
    assert finished["status"] == "terminated"
    assert finished["summary"]["judged"] == 0 and finished["summary"]["requests"] > 0  # no model: logged, not judged
    with db_session_factory() as db:
        ips = set(db.scalars(select(NetworkData.client_ip).where(NetworkData.true_label == "ddos")))
    assert len(ips) > 5 and all(ip.startswith("198.18.") for ip in ips)  # the simulated botnet


def test_launch_validation_and_privacy(client, lab):
    signed_in(client)
    assert launch(client, attack_type="ransomware").status_code == 422
    assert launch(client, attack_type="sqli", target="comments").status_code == 422
    assert launch(client, attack_type="ddos", intensity=5000).status_code == 422
    assert launch(client, attack_type="sqli", duration=1).status_code == 422
    run_id = launch(client, attack_type="xss", intensity=5, duration=5,
                    custom_payload="<svg onload=alert(1)>").json()["id"]
    wait_finished(client, run_id)
    client.post("/api/auth/logout", headers=csrf_headers(client))
    client.cookies.clear()
    client.get("/login")
    signed_in(client, "someone_else", "else@example.com")
    assert client.get(f"/api/lab/runs/{run_id}").status_code == 404
    assert client.get(f"/api/lab/runs/{run_id}/export.csv").status_code == 404
    assert client.get("/api/lab/runs").json() == []


def test_engine_only_ever_targets_the_local_practice_site():
    engine = engine_module.AttackEngine(1, "sqli", {"target": "search", "host": "evil.example", "url": "http://x"}, 8080)
    assert engine.base_url == "http://127.0.0.1:8080"
    request = engine._attack_request()
    assert request["path"].startswith("/") and "://" not in request["path"]
    assert engine_module.clamp("intensity", 10_000) == 200 and engine_module.clamp("duration", 0) == 5


def test_pcap_packets_are_valid_ipv4():
    row = NetworkData(ts=datetime(2026, 12, 10, tzinfo=timezone.utc), client_ip="203.0.113.9", method="POST",
                      path="/login", query="", body="username=admin&password=x", status=401, bytes=120,
                      duration_ms=2.0, user_agent="Hydra")
    data = build([row], 8080)
    first_length = struct.unpack("<I", data[24 + 8:24 + 12])[0]
    packet = data[24 + 16:24 + 16 + first_length]
    assert packet[0] == 0x45 and packet[9] == 6                     # IPv4, TCP
    assert socket.inet_ntoa(packet[12:16]) == "203.0.113.9"
    total = sum(struct.unpack("!10H", packet[:20]))
    assert (total + (total >> 16)) & 0xFFFF == 0xFFFF                # header checksum is right
    assert b"POST /login HTTP/1.1" in data and b"username=admin" in data


def test_runs_left_running_by_a_server_stop_are_closed(db_session_factory):
    with db_session_factory() as db:
        db.add(AttackRun(attack_type="ddos", params_json={}, status="running"))
        db.commit()
        lab_service.stale_cleanup(db)
        run = db.scalar(select(AttackRun))
        assert run.status == "terminated" and "server stopped" in run.error
