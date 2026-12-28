import argparse
import os
import sys
import threading
import time
import zlib
from contextlib import closing, nullcontext, suppress
from pathlib import Path

from scapy.error import Scapy_Exception
from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapReader

from .features.record import FLOW_FIELDS
from .flow_session import FlowSession
from .writer import CSVWriter, output_writer_factory

GC_INTERVAL = 1.0
CAPTURE_ERRORS = (OSError, EOFError, zlib.error, Scapy_Exception)


def _start_periodic_gc(session, interval):
    stop = threading.Event()

    def collect():
        while not stop.wait(interval):
            try:
                session.garbage_collect(time.time())
            except Exception:
                # Losing this thread would let idle flows accumulate until exit.
                session.logger.exception("Periodic flow collection failed")

    thread = threading.Thread(target=collect, name="flow-gc", daemon=True)
    thread.start()
    return stop, thread


def _run_offline(reader, writer, fields, verbose):
    session = FlowSession(writer, fields, verbose)
    try:
        for packet in reader:
            session.process(packet)
    finally:
        session.flush_flows()


def _run_live(interface, mode, output, fields, verbose):
    started = threading.Event()
    session = timer = None
    failures = []

    def start_session():
        # Runs once the interface is open: creating a CSV discards any previous contents.
        nonlocal session, timer
        started.set()
        session = FlowSession(output_writer_factory(mode, output), fields, verbose)
        timer = _start_periodic_gc(session, GC_INTERVAL)

    def process(packet):
        # Scapy only warns when a callback raises, so keep the error to report it.
        try:
            session.process(packet)
        except Exception as error:
            failures.append(error)
            raise

    sniffer = AsyncSniffer(
        iface=interface, filter="ip and (tcp or udp)", prn=process, store=False,
        started_callback=start_session,
    )
    try:
        sniffer.start()
        sniffer.join()
    except KeyboardInterrupt:
        if sniffer.running:
            sniffer.stop()
        if failures:
            raise failures[0] from None
        raise
    except (OSError, ValueError, Scapy_Exception) as error:
        if started.is_set():
            raise
        raise SystemExit(f"Cannot capture on '{interface}': {error}") from None
    finally:
        if timer is not None:
            stop, thread = timer
            stop.set()
            thread.join()
        if session is not None:
            with closing(session.output_writer):
                session.flush_flows()

    if failures:
        raise failures[0]
    # Nothing but an interrupt ends a healthy live capture.
    raise SystemExit(f"Capture on '{interface}' stopped unexpectedly; output may be partial.")


def _process_file(capture, mode, output, fields, verbose):
    try:
        # Open the capture first: creating a CSV discards any previous contents.
        with PcapReader(str(capture)) as reader:
            if mode == "csv" and os.path.exists(output) and os.path.samefile(capture, output):
                raise SystemExit(f"Output '{output}' is the input capture; choose another path.")
            writer = output_writer_factory(mode, output)
            try:
                _run_offline(reader, writer, fields, verbose)
            except BaseException:
                with suppress(OSError):
                    writer.close()
                raise
    except CAPTURE_ERRORS as error:
        raise SystemExit(f"Failed to process '{capture}': {error}") from None
    writer.close()  # Reports any failed HTTP deliveries.


def _process_directory(input_dir, output_dir, fields, verbose, merge):
    captures = sorted(
        path for path in input_dir.iterdir()
        if path.suffix.lower() in {".pcap", ".pcapng"} and path.is_file()
    )
    if not captures:
        raise SystemExit(f"No PCAP or PCAPNG files found in '{input_dir}'.")

    if not merge:
        output_names = set()
        for capture in captures:
            name = f"{capture.stem}.csv"
            if name.casefold() in output_names:
                raise SystemExit(f"Multiple captures map to '{name}'; rename one of the inputs.")
            output_names.add(name.casefold())

    output_dir.mkdir(parents=True, exist_ok=True)
    merged_path = output_dir / "merged_output.csv"
    merged_output = closing(CSVWriter(merged_path)) if merge else nullcontext()
    failures = 0
    with merged_output as shared_writer:
        for capture in captures:
            try:
                with PcapReader(str(capture)) as reader:
                    output = (
                        nullcontext(shared_writer) if shared_writer is not None
                        else closing(CSVWriter(output_dir / f"{capture.stem}.csv"))
                    )
                    with output as writer:
                        _run_offline(reader, writer, fields, verbose)
            except CAPTURE_ERRORS as error:
                failures += 1
                print(f"Failed to process '{capture}': {error}", file=sys.stderr)

    if failures:
        raise SystemExit(f"{failures} of {len(captures)} captures failed; CSV output may be partial.")
    destination = merged_path if merge else output_dir
    print(f"Processed {len(captures)} capture(s); CSV output: {destination}")


def _parse_fields(parser, value):
    if value is None:
        return None
    fields = frozenset(field.strip() for field in value.split(","))
    if "" in fields:
        parser.error("--fields requires comma-separated nonempty field names")
    if unknown := fields - FLOW_FIELDS:
        parser.error(f"unknown --fields: {', '.join(sorted(unknown))}")
    return fields


def main():
    parser = argparse.ArgumentParser()
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("-i", "--interface", help="capture live traffic from this interface")
    inputs.add_argument("-f", "--file", type=Path, help="read one PCAP or PCAPNG file")
    inputs.add_argument("-d", "--directory", type=Path, help="read all captures in this directory")

    outputs = parser.add_mutually_exclusive_group(required=True)
    outputs.add_argument("-c", "--csv", action="store_const", dest="mode", const="csv",
                         help="write flow rows as CSV")
    outputs.add_argument("-u", "--url", action="store_const", dest="mode", const="url",
                         help="send flow rows as HTTP POST requests")
    parser.add_argument("output", help="output file, HTTP URL, or CSV directory (with -d)")
    parser.add_argument("--fields", help="comma-separated field names (default: all)")
    parser.add_argument("--merge", action="store_true",
                        help="write rows from all captures to one CSV (requires -d)")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")

    args = parser.parse_args()
    if args.merge and args.directory is None:
        parser.error("--merge can only be used with -d/--directory mode")
    if args.directory is not None and args.mode != "csv":
        parser.error("-d/--directory requires -c/--csv")
    fields = _parse_fields(parser, args.fields)

    try:
        if args.directory is not None:
            try:
                _process_directory(args.directory, Path(args.output), fields, args.verbose, args.merge)
            except OSError as error:
                raise SystemExit(str(error)) from None
        elif args.file is not None:
            _process_file(args.file, args.mode, args.output, fields, args.verbose)
        else:
            _run_live(args.interface, args.mode, args.output, fields, args.verbose)
    except KeyboardInterrupt:
        if args.interface is None:
            raise SystemExit(130) from None


if __name__ == "__main__":
    main()
