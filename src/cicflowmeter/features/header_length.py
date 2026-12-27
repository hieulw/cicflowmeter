class HeaderLength:
    """Measure IPv4 header bytes, excluding transport headers."""

    def __init__(self, flow):
        self.flow = flow

    def get_total(self, packet_direction=None) -> int:
        return sum(packet.header_length for packet in self.flow.packets_in(packet_direction))

    def get_min(self, packet_direction=None) -> int:
        return min(
            (packet.header_length for packet in self.flow.packets_in(packet_direction)), default=0
        )
