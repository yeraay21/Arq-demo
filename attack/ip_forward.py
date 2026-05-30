"""
ip_forward.py - Enable or disable kernel IP forwarding.

IP forwarding allows the attacker machine to relay packets between the victim
and the gateway instead of dropping them, making the MITM transparent.
The kernel flag lives at /proc/sys/net/ipv4/ip_forward (1=enabled, 0=disabled).
"""

import os
import sys

_PROC_PATH = "/proc/sys/net/ipv4/ip_forward"


def _require_root() -> None:
    """Raise SystemExit if the process is not running as root."""
    if os.geteuid() != 0:
        sys.exit("[ERROR] ip_forward.py must be run as root (sudo).")


def enable() -> None:
    """Enable IP forwarding by writing '1' to the proc entry."""
    _require_root()
    with open(_PROC_PATH, "w") as f:
        f.write("1")
    print("[✓] IP forwarding ENABLED")


def disable() -> None:
    """Disable IP forwarding by writing '0' to the proc entry."""
    _require_root()
    with open(_PROC_PATH, "w") as f:
        f.write("0")
    print("[✓] IP forwarding DISABLED")


def status() -> int:
    """Return the current IP forwarding state (1 = enabled, 0 = disabled)."""
    with open(_PROC_PATH, "r") as f:
        value = int(f.read().strip())
    return value


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Manage kernel IP forwarding (/proc/sys/net/ipv4/ip_forward)."
    )
    parser.add_argument(
        "action",
        choices=["enable", "disable", "status"],
        help="Action to perform.",
    )
    args = parser.parse_args()

    if args.action == "enable":
        enable()
    elif args.action == "disable":
        disable()
    else:
        current = status()
        state = "ENABLED" if current == 1 else "DISABLED"
        print(f"[*] IP forwarding is currently {state} ({current})")
