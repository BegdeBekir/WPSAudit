import json
import os

import pytest

from wpsaudit import _wifi as wifi
from wpsaudit import _wificap as cap
from wpsaudit import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def frames(name="wifi_lab.pcap"):
    return [f for f in (cap.decode(*p) for p in cap.read_file(os.path.join(DATA, name))) if f]


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", LAB, "-q", "-o", str(out), "--format", "json"] + list(argv)) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def checks(report):
    return sorted({f["check"] for f in report["findings"]})


def test_lab_wps(tmp_path):
    r = run(tmp_path)
    assert len(r["results"]) == 1
    row = r["results"][0]
    assert row["ssid"] == "PRINTER-SETUP" and row["version"] == "2.0" and row["state"] == "configured" and row["locked"] == "no"
    assert "Keypad" in row["methods"] and "Label" in row["methods"] and row["device"].startswith("HP OfficeJet Pro")
    assert row["serial"] == "CN******78"
    assert checks(r) == ["wps-device-disclosure", "wps-enabled", "wps-pin-enabled"]


def test_show_secrets(tmp_path):
    r = run(tmp_path, "--show-secrets")
    assert r["results"][0]["serial"] == "CN12345678"


def fake(wps, security="WPA2-PSK"):
    return {"x": {"bssid": "00:11:22:33:44:55", "ssid": "AP", "channel": 1, "wps": wps,
                  "security": {"label": security, "open": security == "Open"}}}


def test_v1_unconfigured_registrar():
    got = sorted(f.check for f in cli.findings(fake({"version": "1.0", "state": 1, "methods": 0x0084, "selected_registrar": 1}), False))
    assert got == ["wps-enabled", "wps-pin-enabled", "wps-registrar-active", "wps-unconfigured", "wps-v1"]


def test_locked_push_button_only():
    got = sorted(f.check for f in cli.findings(fake({"version": "2.0", "state": 2, "methods": 0x0680, "locked": 1}), False))
    assert got == ["wps-enabled"]


def test_open_network_ignored():
    assert cli.findings(fake({"version": "2.0", "state": 2, "methods": 0x0008}, "Open"), False) == []
