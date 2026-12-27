"""Generate the README's three-packet lesson without capturing network traffic."""

import argparse

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", help="path to the example PCAP")
    args = parser.parse_args()

    endpoints = (("192.0.2.1", 12345), ("192.0.2.2", 9000))
    macs = ("02:00:00:00:00:01", "02:00:00:00:00:02")
    packets = []
    for seconds, source in ((0, 0), (1, 0), (3, 1)):
        destination = 1 - source
        src_ip, src_port = endpoints[source]
        dst_ip, dst_port = endpoints[destination]
        packet = (
            Ether(src=macs[source], dst=macs[destination])
            / IP(src=src_ip, dst=dst_ip)
            / UDP(sport=src_port, dport=dst_port)
            / b"demo"
        )
        packet.time = 1_700_000_000 + seconds
        packets.append(packet)
    wrpcap(args.output, packets)


if __name__ == "__main__":
    main()
