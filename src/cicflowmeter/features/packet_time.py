from datetime import datetime
from itertools import pairwise


class PacketTime:
    """Measure when packets were seen."""

    def __init__(self, flow):
        self.flow = flow

    def get_packet_iat(self, packet_direction=None) -> list[float]:
        """Return seconds between consecutive packets in the given direction."""
        return [
            float(current.time - previous.time)
            for previous, current in pairwise(self.flow.packets_in(packet_direction))
        ]

    def get_timestamp(self) -> str:
        """Return the first packet time in the local timezone."""
        return datetime.fromtimestamp(float(self.flow.start_timestamp)).strftime("%Y-%m-%d %H:%M:%S")

    def get_duration(self) -> float:
        return float(self.flow.duration)
