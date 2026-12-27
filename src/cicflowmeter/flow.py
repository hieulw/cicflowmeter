from scapy.packet import Packet

from . import constants
from .features.bulk import BulkTracker
from .features.context import PacketDirection, get_packet_flow_key
from .features.flag_count import TCPFlag
from .features.packet_record import PacketRecord
from .features.record import flow_record


class Flow:
    """Accumulate the measurements of one bidirectional flow."""

    def __init__(self, packet: Packet, direction: PacketDirection):
        """Start a flow from its first packet and that packet's direction."""
        (
            self.src_ip,
            self.dest_ip,
            self.src_port,
            self.dest_port,
            self.protocol,
        ) = get_packet_flow_key(packet, direction)

        self.packets: list[PacketRecord] = []
        self.flow_interarrival_time = []
        self.start_timestamp = packet.time
        self.latest_timestamp = packet.time
        self.init_window_size: dict[PacketDirection, int | None] = dict.fromkeys(PacketDirection)
        self._fin_direction = None
        self.tcp_terminated = False
        self.start_active = packet.time
        self.active = []
        self.idle = []
        self.bulk = {direction: BulkTracker() for direction in PacketDirection}
        self.add_packet(packet, direction)

    def get_data(self, include_fields=None) -> dict:
        """Return the selected measurements in export column order."""
        return flow_record(self, include_fields)

    def packets_in(self, direction: PacketDirection | None = None) -> list[PacketRecord]:
        """Return the packets sent in one direction, or all of them, in capture order."""
        if direction is None:
            return self.packets
        return [packet for packet in self.packets if packet.direction is direction]

    def add_packet(self, packet: Packet, direction: PacketDirection) -> None:
        """Record the packet and update flow statistics once."""
        record = PacketRecord.from_packet(packet, direction)
        if self.packets:
            self._update_activity(record)
        self.packets.append(record)
        self.latest_timestamp = max(record.time, self.latest_timestamp)
        if record.payload_length:
            self.bulk[direction].add(record, opposite=self.bulk[direction.opposite])
        self._update_tcp_state(record)

    def _update_activity(self, packet: PacketRecord) -> None:
        gap = packet.time - self.latest_timestamp
        self.flow_interarrival_time.append(gap)
        if gap > constants.ACTIVE_TIMEOUT:
            active_duration = self.latest_timestamp - self.start_active
            if active_duration > 0:
                self.active.append(active_duration)
            self.idle.append(gap)
            self.start_active = packet.time

    def _update_tcp_state(self, packet: PacketRecord) -> None:
        if self.init_window_size[packet.direction] is None:
            self.init_window_size[packet.direction] = packet.tcp_window
        if packet.tcp_flags & TCPFlag.RST:
            self.tcp_terminated = True
        elif packet.tcp_flags & TCPFlag.FIN:
            if self._fin_direction is None:
                self._fin_direction = packet.direction
            elif self._fin_direction is not packet.direction:
                self.tcp_terminated = True

    @property
    def duration(self):
        return self.latest_timestamp - self.start_timestamp
