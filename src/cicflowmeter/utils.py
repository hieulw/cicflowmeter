import logging
from collections.abc import Iterable

import numpy


def get_logger(debug=False):
    logger = logging.getLogger("cicflowmeter")
    if not logger.hasHandlers():
        logging.basicConfig()
    logger.setLevel(logging.DEBUG if debug else logging.WARNING)
    return logger


def get_statistics(values: Iterable) -> dict[str, float]:
    """Return population statistics, or zeros when there are no values."""
    values = [float(value) for value in values]
    if not values:
        return dict.fromkeys(("total", "max", "min", "mean", "std"), 0)
    return {
        "total": sum(values),
        "max": max(values),
        "min": min(values),
        "mean": numpy.mean(values),
        "std": numpy.sqrt(numpy.var(values)),
    }
