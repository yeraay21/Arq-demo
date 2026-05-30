"""
topology.py - Mininet network topology for the ARP Spoofing demo.

Nodes:
  h1 (victim)   10.0.0.1  / 00:00:00:00:00:01
  h2 (attacker) 10.0.0.2  / 00:00:00:00:00:02
  h3 (server)   10.0.0.3  / 00:00:00:00:00:03
  s1            OVSSwitch
  r1 (gateway)  10.0.0.254
"""

import sys
from mininet.net import Mininet
from mininet.node import OVSSwitch, Controller
from mininet.cli import CLI
from mininet.log import setLogLevel, info


def build_topology():
    """Create and return a Mininet instance with the hotel-WiFi topology."""
    net = Mininet(switch=OVSSwitch, controller=Controller)

    info("*** Adding controller\n")
    net.addController("c0")

    info("*** Adding switch\n")
    s1 = net.addSwitch("s1")

    info("*** Adding hosts\n")
    h1 = net.addHost("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")
    h2 = net.addHost("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
    h3 = net.addHost("h3", ip="10.0.0.3/24", mac="00:00:00:00:00:03")
    # r1 acts as the default gateway for all hosts
    r1 = net.addHost("r1", ip="10.0.0.254/24", mac="00:00:00:00:00:FE")

    info("*** Creating links\n")
    net.addLink(h1, s1)
    net.addLink(h2, s1)
    net.addLink(h3, s1)
    net.addLink(r1, s1)

    return net


def print_node_info(net):
    """Print IP and MAC address for every host in the network."""
    info("\n=== Node Information ===\n")
    for host in net.hosts:
        intf = host.defaultIntf()
        info(f"  {host.name:5s}  IP: {host.IP():15s}  MAC: {host.MAC()}  Interface: {intf}\n")
    info("========================\n\n")


def print_arp_tables(net):
    """Run 'arp -n' on each host and display the result."""
    info("\n=== ARP Tables ===\n")
    for host in net.hosts:
        info(f"--- {host.name} ---\n")
        result = host.cmd("arp -n")
        info(result if result.strip() else "  (empty)\n")
    info("==================\n\n")


def run():
    """Start the topology, print node info, and open the Mininet CLI."""
    setLogLevel("info")

    info("*** Building topology\n")
    net = build_topology()

    info("*** Starting network\n")
    net.start()

    # Give each host a default route pointing to r1
    for host in [net.get("h1"), net.get("h2"), net.get("h3")]:
        host.cmd("ip route add default via 10.0.0.254")

    # Enable IP forwarding on r1 so it can route between subnets
    net.get("r1").cmd("sysctl -w net.ipv4.ip_forward=1")

    print_node_info(net)
    print_arp_tables(net)

    info("*** Running CLI (type 'exit' or press Ctrl-D to quit)\n")
    CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == "__main__":
    run()
