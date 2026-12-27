"""Output field names, order, and feature calculations."""

from __future__ import annotations

from collections.abc import Callable, Collection
from functools import cached_property
from itertools import chain
from typing import TYPE_CHECKING, cast

from .context import PacketDirection
from .flag_count import FlagCount, TCPFlag
from .header_length import HeaderLength
from .packet_count import PacketCount
from .packet_length import PacketLength
from .packet_time import PacketTime
from ..utils import get_statistics

if TYPE_CHECKING:
    from ..flow import Flow


class _Features:
    def __init__(self, flow: Flow):
        self.flow = flow

    @cached_property
    def flags(self):
        return FlagCount(self.flow)

    @cached_property
    def lengths(self):
        return PacketLength(self.flow)

    @cached_property
    def headers(self):
        return HeaderLength(self.flow)

    @cached_property
    def counts(self):
        return PacketCount(self.flow)

    @cached_property
    def times(self):
        return PacketTime(self.flow)

    @cached_property
    def flow_iat(self):
        return get_statistics(self.flow.flow_interarrival_time)

    @cached_property
    def fwd_iat(self):
        return get_statistics(self.times.get_packet_iat(FWD))

    @cached_property
    def bwd_iat(self):
        return get_statistics(self.times.get_packet_iat(BWD))

    @cached_property
    def active(self):
        final_active = self.flow.latest_timestamp - self.flow.start_active
        periods = self.flow.active
        return get_statistics(chain(periods, (final_active,)) if final_active > 0 else periods)

    @cached_property
    def idle(self):
        return get_statistics(self.flow.idle)

    def byte_rate(self):
        duration = self.times.get_duration()
        return self.lengths.get_total() / duration if duration else 0


FWD, BWD = PacketDirection.FORWARD, PacketDirection.REVERSE
_FeatureValue = str | int | float
_Getter = Callable[[_Features], _FeatureValue]

# A string entry aliases an earlier column without adding another measurement.
_FEATURES: dict[str, _Getter | str] = {
    "src_ip": lambda f: f.flow.src_ip,
    "dst_ip": lambda f: f.flow.dest_ip,
    "src_port": lambda f: f.flow.src_port,
    "dst_port": lambda f: f.flow.dest_port,
    "protocol": lambda f: f.flow.protocol,
    "timestamp": lambda f: f.times.get_timestamp(),
    "flow_duration": lambda f: f.times.get_duration(),
    "flow_byts_s": lambda f: f.byte_rate(),
    "flow_pkts_s": lambda f: f.counts.get_rate(),
    "fwd_pkts_s": lambda f: f.counts.get_rate(FWD),
    "bwd_pkts_s": lambda f: f.counts.get_rate(BWD),
    "tot_fwd_pkts": lambda f: f.counts.get_total(FWD),
    "tot_bwd_pkts": lambda f: f.counts.get_total(BWD),
    "totlen_fwd_pkts": lambda f: f.lengths.get_total(FWD),
    "totlen_bwd_pkts": lambda f: f.lengths.get_total(BWD),
    "fwd_pkt_len_max": lambda f: f.lengths.get_max(FWD),
    "fwd_pkt_len_min": lambda f: f.lengths.get_min(FWD),
    "fwd_pkt_len_mean": lambda f: f.lengths.get_mean(FWD),
    "fwd_pkt_len_std": lambda f: f.lengths.get_std(FWD),
    "bwd_pkt_len_max": lambda f: f.lengths.get_max(BWD),
    "bwd_pkt_len_min": lambda f: f.lengths.get_min(BWD),
    "bwd_pkt_len_mean": lambda f: f.lengths.get_mean(BWD),
    "bwd_pkt_len_std": lambda f: f.lengths.get_std(BWD),
    "pkt_len_max": lambda f: f.lengths.get_max(),
    "pkt_len_min": lambda f: f.lengths.get_min(),
    "pkt_len_mean": lambda f: f.lengths.get_mean(),
    "pkt_len_std": lambda f: f.lengths.get_std(),
    "pkt_len_var": lambda f: f.lengths.get_var(),
    "fwd_header_len": lambda f: f.headers.get_total(FWD),
    "bwd_header_len": lambda f: f.headers.get_total(BWD),
    "fwd_seg_size_min": lambda f: f.headers.get_min(FWD),
    "fwd_act_data_pkts": lambda f: f.counts.has_payload(FWD),
    "flow_iat_mean": lambda f: f.flow_iat["mean"],
    "flow_iat_max": lambda f: f.flow_iat["max"],
    "flow_iat_min": lambda f: f.flow_iat["min"],
    "flow_iat_std": lambda f: f.flow_iat["std"],
    "fwd_iat_tot": lambda f: f.fwd_iat["total"],
    "fwd_iat_max": lambda f: f.fwd_iat["max"],
    "fwd_iat_min": lambda f: f.fwd_iat["min"],
    "fwd_iat_mean": lambda f: f.fwd_iat["mean"],
    "fwd_iat_std": lambda f: f.fwd_iat["std"],
    "bwd_iat_tot": lambda f: f.bwd_iat["total"],
    "bwd_iat_max": lambda f: f.bwd_iat["max"],
    "bwd_iat_min": lambda f: f.bwd_iat["min"],
    "bwd_iat_mean": lambda f: f.bwd_iat["mean"],
    "bwd_iat_std": lambda f: f.bwd_iat["std"],
    "fwd_psh_flags": lambda f: f.flags.count(TCPFlag.PSH, FWD),
    "bwd_psh_flags": lambda f: f.flags.count(TCPFlag.PSH, BWD),
    "fwd_urg_flags": lambda f: f.flags.count(TCPFlag.URG, FWD),
    "bwd_urg_flags": lambda f: f.flags.count(TCPFlag.URG, BWD),
    "fin_flag_cnt": lambda f: f.flags.count(TCPFlag.FIN),
    "syn_flag_cnt": lambda f: f.flags.count(TCPFlag.SYN),
    "rst_flag_cnt": lambda f: f.flags.count(TCPFlag.RST),
    "psh_flag_cnt": lambda f: f.flags.count(TCPFlag.PSH),
    "ack_flag_cnt": lambda f: f.flags.count(TCPFlag.ACK),
    "urg_flag_cnt": lambda f: f.flags.count(TCPFlag.URG),
    "ece_flag_cnt": lambda f: f.flags.count(TCPFlag.ECE),
    "down_up_ratio": lambda f: f.counts.get_down_up_ratio(),
    "pkt_size_avg": lambda f: f.lengths.get_mean(),
    "init_fwd_win_byts": lambda f: f.flow.init_window_size[FWD] or 0,
    "init_bwd_win_byts": lambda f: f.flow.init_window_size[BWD] or 0,
    "active_max": lambda f: f.active["max"],
    "active_min": lambda f: f.active["min"],
    "active_mean": lambda f: f.active["mean"],
    "active_std": lambda f: f.active["std"],
    "idle_max": lambda f: f.idle["max"],
    "idle_min": lambda f: f.idle["min"],
    "idle_mean": lambda f: f.idle["mean"],
    "idle_std": lambda f: f.idle["std"],
    "fwd_byts_b_avg": lambda f: f.flow.bulk[FWD].bytes_per_bulk,
    "fwd_pkts_b_avg": lambda f: f.flow.bulk[FWD].packets_per_bulk,
    "bwd_byts_b_avg": lambda f: f.flow.bulk[BWD].bytes_per_bulk,
    "bwd_pkts_b_avg": lambda f: f.flow.bulk[BWD].packets_per_bulk,
    "fwd_blk_rate_avg": lambda f: f.flow.bulk[FWD].rate,
    "bwd_blk_rate_avg": lambda f: f.flow.bulk[BWD].rate,
    "fwd_seg_size_avg": "fwd_pkt_len_mean",
    "bwd_seg_size_avg": "bwd_pkt_len_mean",
    "cwr_flag_count": lambda f: f.flags.count(TCPFlag.CWR),
    "subflow_fwd_pkts": "tot_fwd_pkts",
    "subflow_bwd_pkts": "tot_bwd_pkts",
    "subflow_fwd_byts": "totlen_fwd_pkts",
    "subflow_bwd_byts": "totlen_bwd_pkts",
}
FLOW_FIELDS = frozenset(_FEATURES)


def flow_record(flow: Flow, include_fields: Collection[str] | None = None) -> dict:
    features = _Features(flow)
    data = {}
    for name, getter in _FEATURES.items():
        if include_fields is not None and name not in include_fields:
            continue
        if isinstance(getter, str):
            data[name] = data[getter] if getter in data else cast(_Getter, _FEATURES[getter])(features)
        else:
            data[name] = getter(features)
    return data
