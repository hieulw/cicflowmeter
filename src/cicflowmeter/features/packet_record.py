from dataclasses import dataclass

from scapy.layers.inet import IP, TCP
from scapy.packet import Packet, Padding

from .context import PacketDirection

DEFAULT_IP_HEADER_SIZE = 20


def _payload_length(transport: Packet) -> int:
    # Scapy attaches link-layer padding of short frames after the last decoded layer.
    padding = transport.getlayer(Padding)
    return len(transport.payload) - (len(padding) if padding is not None else 0)


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """The measurements a flow keeps, so decoded packets need not stay in memory."""

    time: float
    direction: PacketDirection
    length: int
    header_length: int
    payload_length: int
    tcp_flags: int = 0
    tcp_window: int | None = None

    @classmethod
    def from_packet(cls, packet: Packet, direction: PacketDirection) -> "PacketRecord":
        """Measure an IPv4 TCP or UDP packet accepted by get_packet_flow_key."""
        ip = packet[IP]
        transport = ip.payload
        is_tcp = isinstance(transport, TCP)
        return cls(
            time=packet.time,
            direction=direction,
            length=len(packet),
            # Packets built in memory have no IHL until they are serialized.
            header_length=DEFAULT_IP_HEADER_SIZE if ip.ihl is None else ip.ihl * 4,
            payload_length=_payload_length(transport),
            tcp_flags=int(transport.flags) if is_tcp else 0,
            tcp_window=transport.window if is_tcp else None,
        )
