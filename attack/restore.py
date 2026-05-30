"""
restore.py - Restore ARP tables after an ARP Spoofing attack.

Sends correct ARP Replies (with the real MACs) to both the victim and the
gateway so their caches converge back to the legitimate state.
Sends each packet REPEAT times to make sure it takes effect.
"""

import argparse
import sys

from scapy.all import ARP, Ether, srp, sendp


REPEAT = 5  # Number of times to send each corrective packet


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def get_mac(ip: str, interface: str) -> str:
    """Resolve the real MAC address of *ip* via a broadcast ARP Request."""
    arp_req = ARP(pdst=ip)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    answered, _ = srp(broadcast / arp_req, iface=interface, timeout=2, verbose=False)
    if not answered:
        sys.exit(f"[ERROR] Could not resolve MAC for {ip}.")
    return answered[0][1].hwsrc


def build_correct_packet(target_ip: str, target_mac: str,
                         real_src_ip: str, real_src_mac: str) -> Ether:
    """
    Build a legitimate ARP Reply that reassociates *real_src_ip* with
    *real_src_mac* in the cache of *target*.
    """
    arp_reply = ARP(
        op=2,
        pdst=target_ip,
        hwdst=target_mac,
        psrc=real_src_ip,
        hwsrc=real_src_mac,
    )
    return Ether(dst=target_mac) / arp_reply


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def restore(target_ip: str, gateway_ip: str, interface: str) -> None:
    """
    Send corrective ARP Replies to victim and gateway REPEAT times each.

    Args:
        target_ip:  IP of the victim.
        gateway_ip: IP of the gateway.
        interface:  Network interface to send packets on.
    """
    print(f"[*] Resolving real MACs for {target_ip} and {gateway_ip}…")
    target_mac  = get_mac(target_ip,  interface)
    gateway_mac = get_mac(gateway_ip, interface)

    # Correct the victim's cache: gateway IP → real gateway MAC
    pkt_victim  = build_correct_packet(target_ip,  target_mac,  gateway_ip, gateway_mac)
    # Correct the gateway's cache: victim IP → real victim MAC
    pkt_gateway = build_correct_packet(gateway_ip, gateway_mac, target_ip,  target_mac)

    print(f"[*] Sending {REPEAT} corrective ARP packets to each side…")
    sendp(pkt_victim,  iface=interface, count=REPEAT, verbose=False)
    sendp(pkt_gateway, iface=interface, count=REPEAT, verbose=False)

    print(f"[✓] ARP tables restored:")
    print(f"    {target_ip}  → {target_mac}  (victim)")
    print(f"    {gateway_ip} → {gateway_mac} (gateway)")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import os

    if os.geteuid() != 0:
        sys.exit("[ERROR] This script must be run as root (sudo).")

    parser = argparse.ArgumentParser(
        description="Restore ARP tables after an ARP Spoofing attack."
    )
    parser.add_argument("--target",    default="10.0.0.1",   help="Victim IP (default: 10.0.0.1)")
    parser.add_argument("--gateway",   default="10.0.0.254", help="Gateway IP (default: 10.0.0.254)")
    parser.add_argument("--interface", default="h2-eth0",    help="Network interface (default: h2-eth0)")
    args = parser.parse_args()

    restore(args.target, args.gateway, args.interface)
