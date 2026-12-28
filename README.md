# Python CICFlowMeter

Convert a packet capture into one row of measurements per bidirectional flow. A flow groups IPv4 TCP or UDP packets by protocol, addresses, and ports. It summarizes the traffic rather than exporting each packet. This tool is inspired by [UNB CICFlowMeter](https://www.unb.ca/cic/research/applications.html#CICFlowMeter); it is not Cisco NetFlow or a drop-in match for the [Java implementation](https://github.com/ahlashkari/CICFlowMeter).

## Try it with three packets

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/getting-started/installation/). From a checkout:

```sh
uv sync
uv run python examples/make_example.py example.pcap
uv run cicflowmeter -f example.pcap -c flows.csv \
  --fields protocol,flow_duration,flow_pkts_s,tot_fwd_pkts,tot_bwd_pkts,fwd_iat_mean
cat flows.csv
```

This example creates an offline capture. It sends no packets and needs no capture permissions.

| Time (s) | Source | Destination |
| ---: | --- | --- |
| 0 | `192.0.2.1:12345` | `192.0.2.2:9000` |
| 1 | `192.0.2.1:12345` | `192.0.2.2:9000` |
| 3 | `192.0.2.2:9000` | `192.0.2.1:12345` |

```csv
protocol,flow_duration,flow_pkts_s,tot_fwd_pkts,tot_bwd_pkts,fwd_iat_mean
17,3.0,1.0,2,1,1.0
```

`17` is UDP. The first observed packet defines *forward*, so two packets are forward and one is backward. Three packets over three seconds gives one packet per second. The two forward packets are one second apart, so the forward interarrival-time (IAT) mean is one second.

See the [feature guide](docs/features.md) for units, byte-counting conventions, and fields that are aliases rather than independent measurements.

## Use your own capture

```sh
uv run cicflowmeter -f capture.pcap -c flows.csv
uv run cicflowmeter -d captures/ -c results/
uv run cicflowmeter -d captures/ -c results/ --merge
uv run cicflowmeter --help
```

Directory mode only supports CSV. It reads PCAP and PCAPNG files in filename order. Without `--merge`, capture basenames must be unique (ignoring case). With `--merge`, each capture is still processed independently; only the output rows are combined in `results/merged_output.csv`. If a capture fails, processing continues with the other files and exits nonzero. Output may be partial.

Use `--fields` to select exact column names. Spaces around commas are allowed, unknown names are errors, and selected columns retain the standard export order.

### When a flow ends

A row is emitted after 240 seconds of inactivity, once its observed packet span reaches 90 seconds, or at the end of a capture. Offline expiration uses capture time. TCP RST ends a flow immediately; a FIN half-closes one direction, and a FIN from the other direction ends the flow. The closing packet is included. This is a packet-based rule, not TCP connection reconstruction: a later packet, including a trailing ACK, may start a new flow.

### Live capture and HTTP output

Live capture needs the applicable capture permissions on your system. Capture only traffic you are authorized to inspect. To POST one JSON record per flow to a server you control:

```sh
uv run cicflowmeter -i eth0 -u http://localhost:8080/flows
```

Replace `eth0` with your interface. HTTP delivery failures are logged without retrying. The tool continues sending other flows and exits nonzero when the capture ends if any delivery failed.

## Contribute

```mermaid
flowchart LR
    capture[Scapy: file or live input] --> tracker[FlowSession: grouping and expiry]
    tracker --> record[Feature record: names and values]
    record --> writer[CSV or HTTP writer]
```

The CLI owns capture, flushing, and writer cleanup. Start with `tests/test_pipeline.py` for examples that exercise the packet-to-row path, or `tests/test_features.py` for feature-level checks.

```sh
uv run pytest tests/test_pipeline.py tests/test_features.py
```

## Flow reports (visualization)

Generate a self-contained, interactive HTML report from one or more flow CSVs:
top talkers by volume, a clients → servers → services Sankey, a protocol → port
treemap, feature distributions, and a Spearman correlation heatmap.

```sh
uv run --group viz python tools/flow_report.py flows.csv      # single CSV
uv run --group viz python tools/flow_report.py csv_out/*.csv  # multiple CSVs
make report CSV=flows.csv                                     # shortcut
```

Output defaults to `<name>_report.html` next to the first input
(`flows_report.html` for multiple inputs). The report is fully offline —
plotly.js is inlined.

## References:

1. https://www.unb.ca/cic/research/applications.html#CICFlowMeter
2. https://github.com/ahlashkari/CICFlowMeter
