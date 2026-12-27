from functools import cached_property

import numpy
from scipy import stats as stat


class _LengthSummary:
    def __init__(self, lengths: list[int]):
        self.lengths = lengths

    @cached_property
    def total(self) -> int:
        return sum(self.lengths)

    @cached_property
    def variance(self) -> float:
        return numpy.var(self.lengths) if self.lengths else 0


class PacketLength:
    """Measure packet sizes once while building a flow record."""

    def __init__(self, flow):
        self.flow = flow
        self._summaries = {}

    def _summary(self, packet_direction) -> _LengthSummary:
        if summary := self._summaries.get(packet_direction):
            return summary

        packets = self.flow.packets
        if packet_direction is None and self._summaries:
            # Directional columns may have been requested before the overall ones.
            measured = {
                direction: iter(summary.lengths) for direction, summary in self._summaries.items()
            }
            lengths = [
                next(measured[direction]) if direction in measured else len(packet)
                for packet, direction in packets
            ]
        elif packet_direction is None:
            lengths = [len(packet) for packet, _ in packets]
        elif None in self._summaries:
            lengths = [
                length for (_, direction), length in zip(packets, self._summaries[None].lengths)
                if direction == packet_direction
            ]
        else:
            lengths = [len(packet) for packet, direction in packets if direction == packet_direction]

        summary = self._summaries[packet_direction] = _LengthSummary(lengths)
        return summary

    def get_packet_length(self, packet_direction=None) -> list:
        """Return a copy of the measured packet sizes in capture order."""
        return self._summary(packet_direction).lengths.copy()

    def get_header_length(self, packet_direction=None) -> list:
        """Creates a list of packet lengths.

        Returns:
            packet_lengths (List[int]):

        """
        if packet_direction is not None:
            return (
                packet["IP"].ihl * 4
                for packet, direction in self.flow.packets
                if direction == packet_direction
            )
        return (packet["IP"].ihl * 4 for packet, _ in self.flow.packets)

    def get_total_header(self, packet_direction=None) -> int:
        """Calculates the summary header lengths.

        Returns:
            packet_lengths (List[int]):

        """
        return sum(self.get_header_length(packet_direction))

    def get_min_header(self, packet_direction=None) -> int:
        """Min the summary header lengths.

        Returns:
            packet_lengths (List[int]):

        """
        return min(self.get_header_length(packet_direction))

    def get_max(self, packet_direction=None) -> int:
        """Max packet lengths in flow direction.

        Returns:
            packet_lengths (int):

        """
        return max(self._summary(packet_direction).lengths, default=0)

    def get_min(self, packet_direction=None) -> int:
        """Min packet lengths in forward direction.

        Returns:
            packet_lengths (int):

        """
        return min(self._summary(packet_direction).lengths, default=0)

    def get_total(self, packet_direction=None) -> int:
        """Total packet lengths by direction.

        Returns:
            packet_lengths (int):

        """
        return self._summary(packet_direction).total

    def get_avg(self, packet_direction=None) -> int:
        """Total packet lengths by direction.

        Returns:
            packet_lengths (int):

        """
        summary = self._summary(packet_direction)
        return summary.total / len(summary.lengths) if summary.lengths else 0

    def first_fifty(self) -> list:
        """Returns first 50 packet sizes

        Return:
            List of Packet Sizes

        """
        return self._summary(None).lengths[:50]

    def get_var(self, packet_direction=None) -> float:
        """The variation of packet lengths in a network Feature.

        Returns:
            float: The variation of packet lengths.

        """
        return self._summary(packet_direction).variance

    def get_std(self, packet_direction=None) -> float:
        """The standard deviation of packet lengths in a network flow.

        Rens:
            float: The standard deviation of packet lengths.

        """
        return numpy.sqrt(self.get_var(packet_direction))

    def get_mean(self, packet_direction=None) -> float:
        """The mean of packet lengths in a network flow.

        Returns:
            float: The mean of packet lengths.

        """
        return self.get_avg(packet_direction)

    def get_median(self) -> float:
        """The median of packet lengths in a network flow.

        Returns:
            float: The median of packet lengths.

        """
        return numpy.median(self.get_packet_length())

    def get_mode(self) -> float:
        """The mode of packet lengths in a network flow.

        Returns:
            float: The mode of packet lengths.

        """
        mode = -1
        if len(self.get_packet_length()) != 0:
            mode = int(stat.mode(self.get_packet_length())[0])

        return mode

    def get_skew(self) -> float:
        """The skew of packet lengths in a network flow using the median.

        Returns:
            float: The skew of packet lengths.

        """
        mean = self.get_mean()
        median = self.get_median()
        dif = 3 * (mean - median)
        std = self.get_std()
        skew = -10

        if std != 0:
            skew = dif / std

        return skew

    def get_skew2(self) -> float:
        """The skew of the packet lengths ina network flow using the mode.

        Returns:
            float: The skew of the packet lengths.

        """
        mean = self.get_mean()
        mode = self.get_mode()
        dif = mean - mode
        std = self.get_std()
        skew2 = -10

        if std != 0:
            skew2 = dif / std

        return skew2

    def get_cov(self) -> float:
        """The coefficient of variance of packet lengths in a network flow.

        Returns:
            float: The coefficient of variance of a packet lengths list.

        """
        cov = -1
        if self.get_mean() != 0:
            cov = self.get_std() / self.get_mean()

        return cov
