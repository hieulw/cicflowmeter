import threading

from scapy.packet import Packet

from .constants import EXPIRED_UPDATE, MAX_FLOW_DURATION, PACKETS_PER_GC
from .features.context import PacketDirection, get_packet_flow_key
from .flow import Flow
from .utils import get_logger
from .writer import OutputWriter


class FlowSession:
    """Track one active flow per bidirectional conversation and write completed flows."""

    def __init__(self, writer: OutputWriter, fields=None, verbose=False):
        self.flows: dict[tuple, Flow] = {}
        self.fields = fields
        self.logger = get_logger(verbose)
        self.packets_count = 0
        self.output_writer = writer
        # The capture callback and the live timer share both the flows and the writer.
        self._lock = threading.Lock()

    def process(self, pkt: Packet) -> None:
        try:
            forward_key = get_packet_flow_key(pkt, PacketDirection.FORWARD)
        except ValueError:
            return  # Unsupported packet; returning None also keeps Scapy quiet.

        with self._lock:
            self.logger.debug("Packet %d: %s", self.packets_count, pkt)
            self.packets_count += 1

            key = forward_key
            direction = PacketDirection.FORWARD
            flow = self.flows.get(key)
            if flow is None:
                src, dst, sport, dport, protocol = forward_key
                key = (dst, src, dport, sport, protocol)
                direction = PacketDirection.REVERSE
                flow = self.flows.get(key)

            if flow is not None and pkt.time - flow.latest_timestamp >= EXPIRED_UPDATE:
                self._emit(key)
                flow = None

            if flow is None:
                # A new flow takes its orientation from its own first packet.
                key = forward_key
                flow = self.flows[key] = Flow(pkt, PacketDirection.FORWARD)
            else:
                flow.add_packet(pkt, direction)

            if flow.tcp_terminated or flow.duration >= MAX_FLOW_DURATION:
                self._emit(key)

            if self.packets_count % PACKETS_PER_GC == 0:
                self._collect_expired(pkt.time)

    def get_flows(self):
        return self.flows.values()

    def _emit(self, key: tuple) -> None:
        flow = self.flows.pop(key)
        self.output_writer.write(flow.get_data(self.fields))

    def _collect_expired(self, latest_time) -> None:
        expired_keys = [
            key for key, flow in self.flows.items()
            if latest_time - flow.latest_timestamp >= EXPIRED_UPDATE
        ]
        for key in expired_keys:
            self._emit(key)

    def garbage_collect(self, latest_time) -> None:
        with self._lock:
            self._collect_expired(latest_time)

    def flush_flows(self) -> None:
        with self._lock:
            try:
                for flow in self.flows.values():
                    self.output_writer.write(flow.get_data(self.fields))
            finally:
                self.flows.clear()
