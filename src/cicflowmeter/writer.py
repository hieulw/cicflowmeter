import csv
import logging
from typing import Protocol

import requests


class OutputWriter(Protocol):
    def write(self, data: dict) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


class CSVWriter(OutputWriter):
    def __init__(self, output_file) -> None:
        self.file = open(output_file, "w", newline="")
        self.line = 0
        self.writer = csv.writer(self.file)

    def write(self, data: dict) -> None:
        if self.line == 0:
            self.writer.writerow(data.keys())

        self.writer.writerow(data.values())
        self.file.flush()
        self.line += 1

    def close(self) -> None:
        self.file.close()


class HttpWriter(OutputWriter):
    def __init__(self, output_url) -> None:
        self.url = output_url
        self.session = requests.Session()
        self.failure: requests.RequestException | None = None

    def write(self, data: dict) -> None:
        try:
            response = self.session.post(self.url, json=data, timeout=5)
            response.raise_for_status()
        except requests.RequestException as error:
            # Keep delivering other flows, but make the capture fail on close.
            logging.getLogger("cicflowmeter").error("HTTP flow delivery failed: %s", error)
            if self.failure is None:
                self.failure = error.with_traceback(None)

    def close(self) -> None:
        self.session.close()
        if self.failure is not None:
            failure, self.failure = self.failure, None
            raise failure


def output_writer_factory(output_mode, output) -> OutputWriter:
    match output_mode:
        case "url":
            return HttpWriter(output)
        case "csv":
            return CSVWriter(output)
        case _:
            raise RuntimeError("no output_mode provided")
