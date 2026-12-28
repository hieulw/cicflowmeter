import csv
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier, BrokenBarrierError

import pytest
import requests
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Padding
from scapy.plist import PacketList
from scapy.sendrecv import AsyncSniffer
from scapy.supersocket import IterSocket
from scapy.utils import PcapNgWriter, wrpcap

from cicflowmeter import sniffer
from cicflowmeter.flow import Flow
from cicflowmeter.flow_session import FlowSession
from cicflowmeter.writer import CSVWriter


CAPTURE_START = 1_700_000_000


def packet(elapsed, *, reverse=False, udp=False, flags="A", source_port=12345, window=8192):
    source, destination = "192.0.2.1", "192.0.2.2"
    destination_port = 443
    if reverse:
        source, destination = destination, source
        source_port, destination_port = destination_port, source_port
    ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    if udp:
        transport = UDP(sport=source_port, dport=destination_port)
    else:
        transport = TCP(sport=source_port, dport=destination_port, flags=flags, window=window)
    result = ethernet / IP(src=source, dst=destination) / transport
    result.time = CAPTURE_START + elapsed
    return result


def run_cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["cicflowmeter", *map(str, args)])
    sniffer.main()


def csv_rows(path):
    with path.open(newline="") as csv_file:
        return list(csv.DictReader(csv_file))


def convert(monkeypatch, tmp_path, packets, *, fields=None):
    capture = tmp_path / "example.pcap"
    output = tmp_path / "flows.csv"
    wrpcap(str(capture), packets)
    selection = ["--fields", fields] if fields is not None else []
    run_cli(monkeypatch, "-f", capture, "-c", output, *selection)
    return csv_rows(output)


def directory_capture_args(tmp_path, mode, packets):
    capture_dir = tmp_path / "captures"
    capture_dir.mkdir()
    capture = capture_dir / "historical.pcap"
    wrpcap(str(capture), packets)
    output = tmp_path / "output"
    if mode == "single":
        return ["-f", capture, "-c", output], output
    if mode == "merged":
        return ["-d", capture_dir, "-c", output, "--merge"], output / "merged_output.csv"
    return ["-d", capture_dir, "-c", output], output / "historical.csv"


def test_one_packet_is_counted_once(monkeypatch, tmp_path):
    first = packet(0, flags="S")
    row, = convert(monkeypatch, tmp_path, [first])

    assert row["tot_fwd_pkts"] == "1"
    assert row["tot_bwd_pkts"] == "0"
    assert int(row["totlen_fwd_pkts"]) == len(first)
    assert float(row["bwd_pkt_len_mean"]) == 0
    assert float(row["bwd_pkt_len_std"]) == 0
    assert row["syn_flag_cnt"] == "1"


def test_worked_example_has_exact_directional_features(monkeypatch, tmp_path):
    row, = convert(monkeypatch, tmp_path, [packet(0), packet(1), packet(3, reverse=True)])

    assert (row["tot_fwd_pkts"], row["tot_bwd_pkts"]) == ("2", "1")
    assert float(row["flow_duration"]) == 3
    assert float(row["flow_pkts_s"]) == 1
    for statistic in ("tot", "min", "max", "mean"):
        assert float(row[f"fwd_iat_{statistic}"]) == 1
    assert float(row["fwd_iat_std"]) == 0


@pytest.mark.parametrize("projected", [False, True])
def test_directional_and_overall_packet_length_statistics(monkeypatch, tmp_path, projected):
    packets = [packet(0) / b"a", packet(1, reverse=True) / b"bbb", packet(3) / b"ccccccccc"]
    expected = {
        "totlen_fwd_pkts": 118,
        "totlen_bwd_pkts": 57,
        "fwd_pkt_len_min": 55,
        "fwd_pkt_len_mean": 59,
        "fwd_pkt_len_std": 4,
        "bwd_pkt_len_mean": 57,
        "bwd_pkt_len_std": 0,
        "pkt_len_mean": 175 / 3,
        "pkt_len_var": 104 / 9,
        "pkt_size_avg": 175 / 3,
    }
    fields = ",".join(expected) if projected else None
    if not projected:
        expected["flow_byts_s"] = 175 / 3

    row, = convert(monkeypatch, tmp_path, packets, fields=fields)

    assert {name: float(row[name]) for name in expected} == pytest.approx(expected)


def test_same_endpoints_and_ports_keep_tcp_and_udp_separate(monkeypatch, tmp_path):
    rows = convert(
        monkeypatch,
        tmp_path,
        [packet(0), packet(1, udp=True), packet(2, reverse=True), packet(3, reverse=True, udp=True)],
    )

    assert sorted((r["protocol"], r["tot_fwd_pkts"], r["tot_bwd_pkts"]) for r in rows) == [
        ("17", "1", "1"),
        ("6", "1", "1"),
    ]


def test_every_idle_timeout_starts_a_new_flow(monkeypatch, tmp_path):
    rows = convert(monkeypatch, tmp_path, [packet(0), packet(250), packet(500)])

    assert len(rows) == 3
    assert [r["tot_fwd_pkts"] for r in rows] == ["1", "1", "1"]


@pytest.mark.parametrize("mode", ["single", "directory", "merged"])
def test_offline_replay_is_not_expired_by_wall_clock(monkeypatch, tmp_path, mode):
    args, output = directory_capture_args(tmp_path, mode, [packet(0), packet(1, reverse=True)])

    def simulate_timer_tick(session, interval):
        process = session.process

        def process_with_tick(pkt):
            process(pkt)
            session.garbage_collect(CAPTURE_START + 3600)

        session.process = process_with_tick

    monkeypatch.setattr(sniffer, "_start_periodic_gc", simulate_timer_tick)
    run_cli(monkeypatch, *args)
    row, = csv_rows(output)
    assert (row["tot_fwd_pkts"], row["tot_bwd_pkts"]) == ("1", "1")


def test_active_idle_and_tcp_flags_are_independent(monkeypatch, tmp_path):
    row, = convert(
        monkeypatch,
        tmp_path,
        [packet(0, flags="U"), packet(2, flags="U"), packet(10, reverse=True, flags="C"), packet(14)],
    )

    assert float(row["active_min"]) == 2
    assert float(row["active_max"]) == 4
    assert float(row["active_mean"]) == 3
    assert float(row["idle_min"]) == 8
    assert float(row["idle_max"]) == 8
    assert row["fwd_urg_flags"] == "2"
    assert row["cwr_flag_count"] == "1"


def test_directory_rejects_output_collision_before_writing(monkeypatch, tmp_path):
    capture_dir = tmp_path / "captures"
    capture_dir.mkdir()
    for extension in ("pcap", "pcapng"):
        (capture_dir / f"sample.{extension}").touch()
    output = tmp_path / "output"
    output.mkdir()
    existing_result = output / "sample.csv"
    existing_result.write_text("previous result\n")

    with pytest.raises(SystemExit, match=r"sample\.csv"):
        run_cli(monkeypatch, "-d", capture_dir, "-c", output)

    assert existing_result.read_text() == "previous result\n"


def test_competing_collectors_write_a_flow_once(monkeypatch, tmp_path):
    output = tmp_path / "flows.csv"
    writer = CSVWriter(output)
    session = FlowSession(writer)
    in_snapshot = Barrier(2)
    get_data = Flow.get_data

    def synchronize_snapshot(flow, *args):
        try:
            in_snapshot.wait(timeout=1)
        except BrokenBarrierError:
            pass  # A second collector cannot take a snapshot once the flow is claimed.
        return get_data(flow, *args)

    with closing(writer):
        session.process(packet(0))
        monkeypatch.setattr(Flow, "get_data", synchronize_snapshot)
        with ThreadPoolExecutor(max_workers=2) as executor:
            collectors = [
                executor.submit(session.garbage_collect, CAPTURE_START + 250) for _ in range(2)
            ]
            for collector in collectors:
                collector.result()
        session.flush_flows()

    assert len(csv_rows(output)) == 1


def test_http_flush_reports_failure_and_attempts_remaining_flows(monkeypatch, tmp_path):
    capture = tmp_path / "example.pcap"
    payload_packets = [packet(i / 4) / b"data" for i in range(4)]
    wrpcap(str(capture), [*payload_packets, packet(1, source_port=12346)])
    attempted_ports = []

    def send(session, request, **kwargs):
        attempted_ports.append(json.loads(request.body)["src_port"])
        response = requests.Response()
        response.url = request.url
        response.status_code = 503 if len(attempted_ports) == 1 else 200
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    with pytest.raises(requests.HTTPError, match="503"):
        run_cli(monkeypatch, "-f", capture, "-u", "http://127.0.0.1/flows")

    assert attempted_ports == [12345, 12346]


def test_only_a_fin_from_each_direction_terminates_a_flow(monkeypatch, tmp_path):
    rows = convert(
        monkeypatch,
        tmp_path,
        [
            packet(0, flags="S"),
            packet(1, flags="FA"),
            packet(2, flags="FA"),
            packet(3, reverse=True),
            packet(4, reverse=True, flags="FA"),
            packet(5, flags="S"),
        ],
    )
    assert [(r["tot_fwd_pkts"], r["tot_bwd_pkts"], r["fin_flag_cnt"]) for r in rows] == [
        ("3", "2", "3"),
        ("1", "0", "0"),
    ]


def test_reset_as_the_first_packet_terminates_a_flow(monkeypatch, tmp_path):
    rows = convert(monkeypatch, tmp_path, [packet(0, flags="R"), packet(1, reverse=True)])

    assert [(r["src_ip"], r["tot_fwd_pkts"], r["rst_flag_cnt"]) for r in rows] == [
        ("192.0.2.1", "1", "1"),
        ("192.0.2.2", "1", "0"),
    ]


def test_initial_zero_tcp_windows_are_not_overwritten(monkeypatch, tmp_path):
    row, = convert(
        monkeypatch,
        tmp_path,
        [
            packet(0, window=0),
            packet(1, reverse=True, window=0),
            packet(2, window=1024),
            packet(3, reverse=True, window=2048),
        ],
    )
    assert (row["init_fwd_win_byts"], row["init_bwd_win_byts"]) == ("0", "0")


@pytest.mark.parametrize("mode", ["single", "directory", "merged"])
def test_fields_are_trimmed_and_matched_exactly_in_all_modes(monkeypatch, tmp_path, mode):
    args, output = directory_capture_args(tmp_path, mode, [packet(0)])

    run_cli(monkeypatch, *args, "--fields", " subflow_fwd_pkts , fwd_pkt_len_mean ")
    row, = csv_rows(output)

    assert list(row) == ["fwd_pkt_len_mean", "subflow_fwd_pkts"]
    assert int(row["subflow_fwd_pkts"]) == 1
    assert float(row["fwd_pkt_len_mean"]) == len(packet(0))


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ("pkt_len", "unknown --fields: pkt_len"),
        ("tot_fwd_pkts,", "requires comma-separated nonempty field names"),
    ],
)
def test_invalid_field_selection_is_a_usage_error(monkeypatch, tmp_path, capsys, fields, message):
    output = tmp_path / "flows.csv"
    with pytest.raises(SystemExit) as error:
        run_cli(monkeypatch, "-f", tmp_path / "missing.pcap", "-c", output, "--fields", fields)

    assert error.value.code == 2
    assert message in capsys.readouterr().err
    assert not output.exists()


def test_directory_cannot_be_used_with_http_output(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as error:
        run_cli(monkeypatch, "-d", tmp_path, "-u", "http://127.0.0.1/flows")

    assert error.value.code == 2
    assert "-d/--directory requires -c/--csv" in capsys.readouterr().err


def test_merge_keeps_capture_boundaries_and_uses_filename_order(monkeypatch, tmp_path):
    output = tmp_path / "output"
    wrpcap(str(tmp_path / "z-earlier.pcap"), [packet(0, reverse=True)])
    with PcapNgWriter(str(tmp_path / "a-later.pcapng")) as capture:
        capture.write([packet(10), packet(11, reverse=True)])

    run_cli(monkeypatch, "-d", tmp_path, "-c", output, "--merge")

    rows = csv_rows(output / "merged_output.csv")
    assert [(r["src_ip"], r["tot_fwd_pkts"], r["tot_bwd_pkts"]) for r in rows] == [
        ("192.0.2.1", "1", "1"),
        ("192.0.2.2", "1", "0"),
    ]


@pytest.mark.parametrize("merge", [False, True])
def test_directory_continues_after_bad_capture_but_reports_failure(
    monkeypatch, tmp_path, capsys, merge
):
    wrpcap(str(tmp_path / "a.pcap"), [packet(0)])
    (tmp_path / "b-broken.pcap").write_bytes(b"not a capture")
    wrpcap(str(tmp_path / "c.pcap"), [packet(5, source_port=23456)])
    output = tmp_path / "output"

    with pytest.raises(SystemExit, match="1 of 3 captures failed"):
        run_cli(monkeypatch, "-d", tmp_path, "-c", output, *(["--merge"] if merge else []))

    assert "b-broken.pcap" in capsys.readouterr().err
    if merge:
        rows = csv_rows(output / "merged_output.csv")
    else:
        rows = csv_rows(output / "a.csv") + csv_rows(output / "c.csv")
    assert [row["src_port"] for row in rows] == ["12345", "23456"]


@pytest.mark.parametrize("mode", ["single", "directory"])
@pytest.mark.parametrize("contents", [None, b"", b"not a capture"])
def test_unreadable_capture_preserves_previous_output(
    monkeypatch, tmp_path, capsys, mode, contents
):
    args, output = directory_capture_args(tmp_path, mode, [packet(0)])
    capture = tmp_path / "captures" / "historical.pcap"
    if contents is None:
        if mode == "directory":
            pytest.skip("directory mode only lists captures that exist")
        capture.unlink()
    else:
        capture.write_bytes(contents)
    output.parent.mkdir(exist_ok=True)
    output.write_text("previous result\n")

    with pytest.raises(SystemExit) as error:
        run_cli(monkeypatch, *args)

    assert "historical.pcap" in f"{error.value}{capsys.readouterr().err}"
    assert output.read_text() == "previous result\n"


def test_output_cannot_overwrite_the_input_capture(monkeypatch, tmp_path):
    capture = tmp_path / "example.pcap"
    wrpcap(str(capture), [packet(0)])
    original = capture.read_bytes()

    with pytest.raises(SystemExit, match="is the input capture"):
        run_cli(monkeypatch, "-f", capture, "-c", capture)

    assert capture.read_bytes() == original


def test_offline_write_failure_is_reported(monkeypatch, tmp_path):
    def fail(writer, data):
        raise OSError("disk full")

    monkeypatch.setattr(CSVWriter, "write", fail)
    # The reset completes a flow while packets are still being read.
    with pytest.raises(SystemExit, match="disk full"):
        convert(monkeypatch, tmp_path, [packet(0, flags="R")])


def use_live_packets(monkeypatch, packets):
    """Run Scapy's real sniff loop on prepared packets, which then run out."""

    def live(iface, **kwargs):
        return AsyncSniffer(opened_socket=IterSocket(PacketList(packets)), **kwargs)

    monkeypatch.setattr(sniffer, "AsyncSniffer", live)


def test_live_capture_that_stops_is_reported_after_flushing(monkeypatch, tmp_path):
    output = tmp_path / "flows.csv"
    use_live_packets(monkeypatch, [packet(0), packet(1, reverse=True)])

    with pytest.raises(SystemExit, match="stopped unexpectedly"):
        run_cli(monkeypatch, "-i", "test0", "-c", output)

    row, = csv_rows(output)
    assert (row["tot_fwd_pkts"], row["tot_bwd_pkts"]) == ("1", "1")


def test_live_write_failure_is_not_swallowed_by_scapy(monkeypatch, tmp_path):
    def fail(writer, data):
        raise OSError("disk full")

    monkeypatch.setattr(CSVWriter, "write", fail)
    use_live_packets(monkeypatch, [packet(0, flags="R")])

    with pytest.raises(OSError, match="disk full"):
        run_cli(monkeypatch, "-i", "test0", "-c", tmp_path / "flows.csv")


@pytest.mark.parametrize("udp", [False, True])
@pytest.mark.parametrize(("payload", "data_packets"), [(b"", 0), (b"abc", 4)])
def test_ethernet_padding_is_not_payload(monkeypatch, tmp_path, udp, payload, data_packets):
    packets = [packet(i / 4, udp=udp) / payload / Padding(b"\0" * 6) for i in range(4)]

    row, = convert(monkeypatch, tmp_path, packets)

    assert int(row["fwd_act_data_pkts"]) == data_packets
    assert float(row["fwd_byts_b_avg"]) == data_packets * len(payload)
    # Captured frame sizes still include the padding.
    assert int(row["totlen_fwd_pkts"]) == sum(map(len, packets))


def test_unavailable_interface_preserves_previous_output(monkeypatch, tmp_path):
    output = tmp_path / "flows.csv"
    output.write_text("previous result\n")

    with pytest.raises(SystemExit, match="Cannot capture on 'no-such-interface'"):
        run_cli(monkeypatch, "-i", "no-such-interface", "-c", output)

    assert output.read_text() == "previous result\n"


def test_interrupted_live_capture_flushes_and_replaces_output(monkeypatch, tmp_path):
    output = tmp_path / "flows.csv"
    output.write_text("previous result\n")
    use_live_packets(monkeypatch, [packet(0), packet(1, reverse=True)])
    join = AsyncSniffer.join

    def interrupted_join(self):
        join(self)
        raise KeyboardInterrupt

    monkeypatch.setattr(AsyncSniffer, "join", interrupted_join)
    run_cli(monkeypatch, "-i", "test0", "-c", output)

    row, = csv_rows(output)
    assert (row["tot_fwd_pkts"], row["tot_bwd_pkts"]) == ("1", "1")
