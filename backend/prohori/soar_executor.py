"""Real SOAR execution with guardrails.

Executes only allowlisted low-blast-radius actions, only when explicitly
enabled (PROHORI_AUTO_RESPONSE=1), never blocks private/loopback/tailscale
addresses, and schedules automatic rollback for temporary IP blocks.
Firewall command is configurable: SOAR_FIREWALL_CMD template with {ip},
default iptables via sudo. In tests/lab, set SOAR_FIREWALL_CMD to a harmless
command to prove the execution path without touching the real firewall.
"""
from __future__ import annotations

import ipaddress
import os
import subprocess
import threading

ALLOWLIST = {"block_ip_temporary", "notify_analyst", "create_case", "disable_honeytoken"}
NEVER_BLOCK = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")]


def _is_blockable(ip: str) -> tuple[bool, str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, "invalid IP"
    if any(addr in net for net in NEVER_BLOCK):
        return False, "private/loopback/tailscale address is never blocked"
    return True, "ok"


def _run(template: str, ip: str) -> dict:
    cmd = template.replace("{ip}", ip)
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
    return {"command": cmd, "returncode": proc.returncode,
            "stdout": proc.stdout[-500:], "stderr": proc.stderr[-500:]}


def execute_action(action: str, target_ip: str = "", approved_by: str | None = None,
                   ttl_seconds: int = 3600) -> dict:
    if action not in ALLOWLIST:
        return {"executed": False, "error": f"action {action} not in allowlist",
                "allowlist": sorted(ALLOWLIST)}
    if os.environ.get("PROHORI_AUTO_RESPONSE") != "1" and not approved_by:
        return {"executed": False,
                "error": "execution disabled: set PROHORI_AUTO_RESPONSE=1 or approve explicitly"}
    if action != "block_ip_temporary":
        return {"executed": True, "action": action, "mode": "bookkeeping",
                "note": "recorded; no system change for this action type"}
    ok, reason = _is_blockable(target_ip)
    if not ok:
        return {"executed": False, "action": action, "target_ip": target_ip, "error": reason}
    block_cmd = os.environ.get(
        "SOAR_FIREWALL_CMD", "sudo -n iptables -I INPUT -s {ip} -j DROP")
    unblock_cmd = os.environ.get(
        "SOAR_FIREWALL_UNBLOCK_CMD", "sudo -n iptables -D INPUT -s {ip} -j DROP")
    result = _run(block_cmd, target_ip)
    if result["returncode"] != 0:
        return {"executed": False, "action": action, "target_ip": target_ip, **result,
                "hint": "firewall command failed; check sudoers rule for iptables"}
    timer = threading.Timer(ttl_seconds, _run, args=(unblock_cmd, target_ip))
    timer.daemon = True
    timer.start()
    return {"executed": True, "action": action, "target_ip": target_ip,
            "ttl_seconds": ttl_seconds, "rollback_scheduled": True, **result}
