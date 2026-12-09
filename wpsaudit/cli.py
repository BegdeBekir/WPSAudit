"""WPSAudit — Wi-Fi Protected Setup as the access points announce it.

WPS lets a device join with a PIN or a button press instead of the passphrase. Access points advertise it in a vendor
element of every beacon and probe response: its version, whether the device is configured, whether the PIN registrar
is locked, the configuration methods (label / display / keypad PIN, push button, NFC), whether a registrar is active
right now, and the manufacturer, model, serial number and device name. WPSAudit decodes them and reports the
networks whose passphrase can be obtained through WPS instead of guessed: an external-registrar PIN (online brute force
in at most 11 000 tries, offline Pixie-Dust against weak implementations), WPS 1.0 without lockout, unconfigured
devices, and an open push-button window. It only listens: no WPS exchange is attempted."""
from __future__ import annotations

import asyncio

from . import __version__
from . import _core as core
from . import _dot11 as d11
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("ssid", "SSID"), ("bssid", "BSSID"), ("channel", "CH"), ("version", "WPS"), ("state", "STATE"), ("locked", "LOCKED"),
           ("methods", "METHODS"), ("device", "DEVICE"), ("security", "SECURITY")]
STATE = {1: "unconfigured", 2: "configured"}


def row(b: dict, show: bool) -> dict:
    w = b["wps"]
    methods = d11.wps_methods(w.get("methods", 0))
    dev = " ".join(x for x in (w.get("manufacturer", ""), w.get("model", ""), w.get("model_number", "")) if x)
    return {"ssid": b["ssid"] or "<hidden>", "bssid": b["bssid"], "channel": b["channel"], "version": w.get("version", ""),
            "state": STATE.get(w.get("state"), w.get("state", "")), "locked": "yes" if w.get("locked") else "no",
            "methods": ", ".join(methods), "pin": bool(set(methods) & d11.PIN_METHODS) or not methods,
            "selected_registrar": bool(w.get("selected_registrar")), "device": dev, "device_name": w.get("device_name", ""),
            "serial": cap.mask(w.get("serial", ""), show), "uuid": w.get("uuid", ""), "security": b["security"]["label"]}


def findings(bss: dict, show: bool) -> list:
    out = []
    for b in bss.values():
        w = b["wps"]
        if not w:
            continue
        r = row(b, show)
        name = b["ssid"] or b["bssid"]
        ev = {k: r[k] for k in ("bssid", "ssid", "version", "state", "locked", "methods", "device")}
        host = wifi.label(b)

        def add(check, title, sev, detail, fix):
            out.append(core.Finding(host, None, check, title, sev, detail, ev, fix))

        if b["security"]["open"]:
            continue                                            # WPS on an open network only hands out nothing
        locked = bool(w.get("locked"))
        if w.get("state") == 1:
            add("wps-unconfigured", "'%s' is in WPS unconfigured state" % name, "high",
                "The access point says it has never been set up through WPS: an external registrar that knows the PIN "
                "(often printed on the label) can configure it — and with some firmware, replace its settings.",
                "Configure the device properly and disable WPS.")
        if r["pin"] and not locked:
            add("wps-pin-enabled", "WPS PIN accepted on '%s'" % name, "high",
                "The access point offers PIN configuration (%s) and the registrar is not locked. The 8-digit PIN is checked in "
                "two halves, so an online brute force needs at most 11 000 attempts, and many chipsets fall to the offline "
                "Pixie-Dust attack in seconds; either way the attacker receives the WPA passphrase." % (r["methods"] or "no methods listed"),
                "Disable WPS entirely (keeping only push button is not enough on many firmwares).")
        elif r["pin"] and locked:
            add("wps-pin-locked", "WPS PIN on '%s' is currently locked" % name, "low",
                "The access point reports 'AP setup locked' — usually after failed PIN attempts. The lock is temporary on most "
                "firmware, and Pixie-Dust needs no repeated attempts.", "Disable WPS.")
        if w.get("version", "1.0").startswith("1."):
            add("wps-v1", "'%s' runs WPS 1.0" % name, "medium",
                "WPS 1.0 predates the mandatory brute-force lockout and allows PIN methods that 2.0 forbids (WPS 2.0 also "
                "deprecates WEP and WPA-TKIP with WPS).", "Update the firmware or disable WPS.")
        if w.get("selected_registrar"):
            add("wps-registrar-active", "WPS registration window open on '%s'" % name, "medium",
                "A registrar is active right now (push button pressed or PIN entered on the device): any device in range that "
                "starts WPS during this window receives the network passphrase.",
                "Use WPS only when needed and confirm which device joined; better, disable it.")
        disclosed = [k for k in ("manufacturer", "model", "model_number", "serial", "device_name") if w.get(k)]
        if disclosed:
            add("wps-device-disclosure", "'%s' discloses its device over WPS: %s" % (name, r["device"] or r["device_name"]), "low",
                "Anyone in range reads %s from the WPS element — enough to look up default credentials, PIN generation "
                "algorithms tied to the serial / MAC, and firmware vulnerabilities." % ", ".join(disclosed),
                "Disable WPS; otherwise strip the device details where the firmware allows.")
        out.append(core.Finding(host, None, "wps-enabled", "WPS is enabled on '%s'" % name, "medium" if not r["pin"] else "info",
                                "WPS %s, methods: %s." % (r["version"] or "?", r["methods"] or "none listed"), ev,
                                "Disable WPS on business networks: it bypasses the passphrase and 802.1X."))
    return out


async def run(args) -> int:
    report = core.Report("wpsaudit", __version__, targets=1)
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "wpsaudit", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = {k: b for k, b in wifi.bss_table(frames).items() if wifi.selected(b, args.ssid)}
    wps = {k: b for k, b in bss.items() if b["wps"]}
    report.findings = findings(wps, args.show_secrets)
    report.results = [row(b, args.show_secrets) for b in sorted(wps.values(), key=lambda b: ((b["ssid"] or "~").lower(), b["bssid"]))]
    core.info("wpsaudit: %d of %d access point(s) announce WPS" % (len(wps), len(bss)), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wpsaudit", "List the access points that announce Wi-Fi Protected Setup and judge it: PIN methods, "
                         "lock state, WPS 1.0, unconfigured devices, open push-button windows and the device details WPS "
                         "discloses. Listens only — no WPS exchange is attempted.", __version__,
                         epilog="examples:\n  sudo wpsaudit --monitor wlan0 --duration 90\n  wpsaudit --pcap survey.pcap -o wps.json")
    cap.add_capture_args(p, duration=60)
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
