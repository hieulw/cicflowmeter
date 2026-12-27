import numpy


class PacketLength:
    """Summarize captured packet sizes, including link-layer headers."""

    def __init__(self, flow):
        self.flow = flow
        self._lengths = {}

    def _get_lengths(self, packet_direction) -> list[int]:
        if packet_direction not in self._lengths:
            self._lengths[packet_direction] = [
                packet.length for packet in self.flow.packets_in(packet_direction)
            ]
        return self._lengths[packet_direction]

    def get_max(self, packet_direction=None) -> int:
        return max(self._get_lengths(packet_direction), default=0)

    def get_min(self, packet_direction=None) -> int:
        return min(self._get_lengths(packet_direction), default=0)

    def get_total(self, packet_direction=None) -> int:
        return sum(self._get_lengths(packet_direction))

    def get_mean(self, packet_direction=None) -> float:
        lengths = self._get_lengths(packet_direction)
        return sum(lengths) / len(lengths) if lengths else 0

    def get_var(self, packet_direction=None) -> float:
        """Return the population variance."""
        lengths = self._get_lengths(packet_direction)
        return numpy.var(lengths) if lengths else 0

    def get_std(self, packet_direction=None) -> float:
        """Return the population standard deviation."""
        return numpy.sqrt(self.get_var(packet_direction))
