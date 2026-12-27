from ..constants import BULK_BOUND, CLUMP_TIMEOUT
from .packet_record import PacketRecord


class BulkTracker:
    """Accumulate runs of payload-bearing packets sent in one direction."""

    def __init__(self):
        self.count = 0
        self.packet_count = 0
        self.size = 0
        self.duration = 0

        self.last_timestamp = None
        self._run_start = None
        self._run_count = 0
        self._run_size = 0

    def add(self, packet: PacketRecord, opposite: "BulkTracker") -> None:
        """Add a payload-bearing packet, given the tracker for the other direction."""
        interrupted = (
            self._run_start is None
            or (opposite.last_timestamp is not None and opposite.last_timestamp > self._run_start)
            or packet.time - self.last_timestamp > CLUMP_TIMEOUT
        )
        if interrupted:
            self._run_start = packet.time
            self._run_count = 1
            self._run_size = packet.payload_length
        else:
            self._run_count += 1
            self._run_size += packet.payload_length
            if self._run_count == BULK_BOUND:
                # The run now qualifies, so include the packets that led up to it.
                self.count += 1
                self.packet_count += self._run_count
                self.size += self._run_size
                self.duration += packet.time - self._run_start
            elif self._run_count > BULK_BOUND:
                self.packet_count += 1
                self.size += packet.payload_length
                self.duration += packet.time - self.last_timestamp
        self.last_timestamp = packet.time

    @property
    def bytes_per_bulk(self) -> float:
        return self.size / self.count if self.count else 0

    @property
    def packets_per_bulk(self) -> float:
        return self.packet_count / self.count if self.count else 0

    @property
    def rate(self) -> float:
        """Payload bytes per second of bulk duration."""
        return self.size / float(self.duration) if self.duration else 0
