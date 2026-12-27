# Reading a flow record

A record describes the packets seen for one IPv4 TCP or UDP flow, not necessarily an entire connection. `fwd` is the direction of the first observed packet; `bwd` is its reverse. The [feature schema](../src/cicflowmeter/features/record.py) lists the exact export keys in CSV column order.

| Fields | Definition and units |
| --- | --- |
| `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol` | Endpoints in forward order. The IP protocol number is `6` for TCP or `17` for UDP. |
| `timestamp` | First observed packet time, formatted in the exporter's local timezone with second precision and no timezone offset. |
| `flow_duration` | Observed time span in seconds, from the first packet to the latest captured timestamp. |
| `tot_fwd_pkts`, `tot_bwd_pkts` | Observed packet counts per direction, including retransmissions if present in the capture. |
| `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`, `flow_byts_s` | Packet counts or total captured packet bytes divided by the whole flow duration in seconds. Rates are zero for a zero-duration flow. |
| `totlen_*_pkts`, `*_pkt_len_*`, `pkt_len_*`, `pkt_size_avg` | Total or summary statistics of the entire Scapy packet's length, including any captured link-layer headers. Lengths and standard deviations are in bytes; variance is in bytes squared. These are not payload sizes. |
| `fwd_header_len`, `bwd_header_len` | Total IPv4 header bytes per direction. TCP and UDP headers are not included. |
| `fwd_act_data_pkts` | Number of forward packets with a nonempty transport payload. Link-layer padding of short frames is not payload. |
| `flow_iat_*`, `fwd_iat_*`, `bwd_iat_*` | Interarrival-time statistics in seconds. Directional IAT uses consecutive packets in that direction only. |
| `active_*`, `idle_*` | Seconds per active period and idle gap. A gap greater than five seconds ends an active period; active duration is its last timestamp minus its first. Zero-length active periods are not counted. |
| `*_flag_cnt`, `cwr_flag_count`, `*_psh_flags`, `*_urg_flags` | Counts of TCP packets carrying the named flag. A packet can count for multiple flags. |
| `init_fwd_win_byts`, `init_bwd_win_byts` | Raw, unscaled TCP window field on the first packet seen in each direction. A valid initial zero is preserved; UDP and unseen directions also export zero. |
| `down_up_ratio` | Backward packet count divided by forward packet count; not a byte ratio. |
| `*_byts_b_avg`, `*_pkts_b_avg`, `*_blk_rate_avg` | Bytes per bulk, packets per bulk, and payload bytes per second of bulk duration. A bulk is a run of at least four payload-bearing packets in one direction, with at most one second between packets. Opposite-direction payload starts a new run. |

Empty statistic groups export zero. Standard deviation and variance use population formulas; one observation has zero variance and standard deviation.

## Compatibility names

These names are retained for existing consumers. They are not separately measured quantities:

| Field | Actual value |
| --- | --- |
| `fwd_seg_size_avg`, `bwd_seg_size_avg` | Aliases of `fwd_pkt_len_mean`, `bwd_pkt_len_mean`, respectively. |
| `fwd_seg_size_min` | Minimum forward IPv4 header length, not a minimum TCP segment length. |
| `subflow_fwd_pkts`, `subflow_bwd_pkts` | Aliases of whole-flow forward and backward packet counts. |
| `subflow_fwd_byts`, `subflow_bwd_byts` | Aliases of whole-flow forward and backward captured byte totals. |

Compare the definitions, time units, and flow boundaries before using these columns with models trained on output from another CICFlowMeter implementation.
