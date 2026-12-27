from enum import Enum, auto

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet


class PacketDirection(Enum):
    """Packet Direction creates constants for the direction of the packets.

    There are two given directions that the packets can Feature along
    the line. PacketDirection is an enumeration with the values
    forward (1) and reverse (2).
    """

    FORWARD = auto()
    REVERSE = auto()

    @property
    def opposite(self) -> "PacketDirection":
        return PacketDirection.REVERSE if self is PacketDirection.FORWARD else PacketDirection.FORWARD


def get_packet_flow_key(
    packet: Packet, direction: PacketDirection
) -> tuple[str, str, int, int, int]:
    """Return IPv4 endpoints, ports, and the IP protocol number in flow order."""
    ip = packet.getlayer(IP)
    if ip is None or not isinstance(ip.payload, (TCP, UDP)):
        raise ValueError("Only IPv4 TCP and UDP packets are supported.")

    transport = ip.payload
    if direction == PacketDirection.FORWARD:
        return ip.src, ip.dst, transport.sport, transport.dport, ip.proto
    return ip.dst, ip.src, transport.dport, transport.sport, ip.proto
