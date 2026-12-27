from .context import PacketDirection


class PacketCount:
    """Count packets and derive packet rates."""

    def __init__(self, flow):
        self.flow = flow

    def get_total(self, packet_direction=None) -> int:
        return len(self.flow.packets_in(packet_direction))

    def get_rate(self, packet_direction=None) -> float:
        """Return packets per second, or zero for a zero-duration flow."""
        duration = float(self.flow.duration)
        return self.get_total(packet_direction) / duration if duration else 0

    def get_down_up_ratio(self) -> float:
        """Return the backward packet count divided by the forward packet count."""
        forward = self.get_total(PacketDirection.FORWARD)
        return self.get_total(PacketDirection.REVERSE) / forward if forward else 0

    def has_payload(self, packet_direction=None) -> int:
        """Count packets with a nonempty transport payload."""
        return sum(1 for packet in self.flow.packets_in(packet_direction) if packet.payload_length)
