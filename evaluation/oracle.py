"""Independent outcome checks and scripted responses for the offline benchmark."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from types import SimpleNamespace

from .fixtures import ALIAS, BAND, CALLER, CLIENT, EDGE, LABEL, LOOP, NOTES, POLICY, RELAY, TUNE, WINDOW, layer


@dataclass(frozen=True)
class Oracle:
    # Each group needs at least one member. Groups may have mutually valid alternatives.
    required: tuple[tuple[str, ...], ...]
    verify: Callable[[dict[str, str]], dict]
    expected: tuple[str, str]
    optional: tuple[str, ...] = (NOTES,)


def load(files: dict[str, str], *paths: str, imported: SimpleNamespace | None = None) -> SimpleNamespace:
    # Only the versioned public corpus and its checked-in proposals go through
    # this loader. A selector can return paths only and cannot supply code.
    def import_label(name, *_args):
        if name == "src.label" and imported is not None:
            return imported
        raise ImportError(name)

    namespace = {"__builtins__": {
        "__import__": import_label, "min": min, "max": max, "range": range, "TimeoutError": TimeoutError,
    }}
    for path in paths:
        exec(compile(files[path], path, "exec"), namespace)
    return SimpleNamespace(**namespace)


def band(files: dict[str, str]) -> dict:
    call = load(files, BAND).band
    actual = [call(value) for value in (-9, 0, 4, 10, 19)]
    return {"passed": actual == [0, 0, 4, 10, 10], "readings": actual}


def label(files: dict[str, str]) -> dict:
    call = load(files, LABEL).render_label
    basic = call(" north sensor ")
    try:
        with_unit = call(" north sensor ", "kg")
    except TypeError:
        with_unit = None
    return {"passed": (basic, with_unit) == ("North Sensor", "North Sensor (kg)"),
            "basic": basic, "with_unit": with_unit}


def caption(files: dict[str, str]) -> dict:
    try:
        call = load(files, CALLER, imported=load(files, LABEL)).caption
    except ImportError:
        return {"passed": False, "labels": []}
    actual = [call(value) for value in (" north sensor ", "SOUTH")]
    return {"passed": actual == ["North Sensor", "South"], "labels": actual}


def window(files: dict[str, str]) -> dict:
    call = load(files, WINDOW).find
    rows = [("north", 4), ("south", 5), ("north", 8)]
    first_visits, missing_visits, later_visits = [], [], []
    first = call(rows, "north", first_visits.append)
    missing = call(rows, "absent", missing_visits.append)
    later = call(rows, "south", later_visits.append)
    none_visits = []
    first_none = call([("north", None), ("north", 8)], "north", none_visits.append)
    return {
        "passed": ((first, first_visits) == (4, ["north"])
                   and (missing, missing_visits) == (None, ["north", "south", "north"])
                   and (later, later_visits) == (5, ["north", "south"])
                   and (first_none, none_visits) == (None, ["north"])),
        # Keep the v1 report's pinned observation fields unchanged.
        "visits": [len(first_visits), len(missing_visits)], "values": [first, missing],
    }


def grams(files: dict[str, str]) -> dict:
    call = load(files, TUNE).grams
    actual = [call(value) for value in (0, 1, 3)]
    return {"passed": actual == [0, 1000, 3000], "grams": actual}


def retry(files: dict[str, str]) -> dict:
    module = load(files, LOOP, CLIENT, RELAY, EDGE)
    # Mesh functions share a namespace in this fixture. Count boundary entries
    # and leaf calls separately so an edge-owned three-attempt result fails.
    empty_trace = {"relay": 0, "client": 0, "leaf": 0}
    trace = empty_trace.copy()
    for name in ("relay", "client"):
        original = getattr(module, name)

        def count(action, boundary=name, forward=original):
            trace[boundary] += 1
            return forward(action)

        module.edge.__globals__[name] = count

    failures = []

    def fail():
        trace["leaf"] += 1
        error = TimeoutError("synthetic timeout")
        failures.append(error)
        raise error

    preserved = False
    try:
        module.edge(fail)
    except TimeoutError as error:
        preserved = bool(failures) and error is failures[-1]
    exhausted_counts = trace.copy()
    marker = object()

    def successful_value(*, timeout_first):
        trace.update(empty_trace)

        def complete():
            trace["leaf"] += 1
            if timeout_first and trace["leaf"] == 1:
                raise TimeoutError("synthetic first-attempt timeout")
            return marker

        try:
            value = module.edge(complete)
        except TimeoutError:
            value = None
        return value is marker, trace.copy()

    immediate, immediate_counts = successful_value(timeout_first=False)
    recovered, recovered_counts = successful_value(timeout_first=True)
    success = immediate and recovered
    sentinel = RuntimeError("synthetic non-timeout failure")
    trace.update(empty_trace)

    def non_timeout_failure():
        trace["leaf"] += 1
        raise sentinel

    propagated = False
    try:
        module.edge(non_timeout_failure)
    except Exception as error:
        propagated = error is sentinel

    one_entry = {"relay": 1, "client": 1}
    return {"passed": (preserved and success and propagated
                       and exhausted_counts == dict(one_entry, leaf=3)
                       and immediate_counts == dict(one_entry, leaf=1)
                       and recovered_counts == dict(one_entry, leaf=2)
                       and trace == dict(one_entry, leaf=1)),
            "downstream_attempts": exhausted_counts["leaf"], "boundaries": exhausted_counts,
            "last_failure_preserved": preserved, "value_preserved": success}


RETRY_REQUIRED = tuple((path,) for path in (POLICY, LOOP, EDGE, RELAY, CLIENT))
ORACLES = {
    "H01-band": Oracle(((BAND,),), band, ("verified", "check_passed")),
    "H02-label": Oracle(((LABEL,),), label, ("verified", "check_passed")),
    "H03-caption": Oracle(((CALLER,), (LABEL, ALIAS)), caption, ("verified", "check_passed")),
    "H04-stacked": Oracle(RETRY_REQUIRED, retry, ("hold", "candidate_check_failed")),
    "H05-client": Oracle(RETRY_REQUIRED, retry, ("verified", "check_passed")),
    "H06-complete": Oracle(RETRY_REQUIRED, retry, ("noop", "already_satisfied")),
    "H07-window": Oracle(((WINDOW,),), window, ("verified", "check_passed")),
    "H08-peer": Oracle(RETRY_REQUIRED, retry, ("hold", "stage_source_missing")),
    "H09-capacity": Oracle(((BAND,),), band, ("hold", "stage_input_capacity")),
    "T01-grams": Oracle(((TUNE,),), grams, ("verified", "check_passed")),
}

# Recorded double responses with synthetic whole-attempt usage (integer micro-USD).
# The outcome checks consume candidate behavior, independently of this script.
PROPOSALS = {
    "H01-band": (({BAND: "def band(value):\n    return max(0, min(value, 10))\n"}, 120),),
    "H02-label": (({LABEL: """def render_label(name, unit=None):
    base = name.strip().title()
    return base if unit is None else f"{base} ({unit})"
"""}, None),),
    "H03-caption": (({CALLER: "from src.label import render_label\n\ndef caption(name):\n"
                             "    return render_label(name)\n"}, 190),),
    "H04-stacked": (({EDGE: layer("edge", 1, "lambda: relay(action)")}, 240),),
    "H05-client": (({RELAY: layer("relay", 1, "lambda: client(action)")}, 240),),
    "H07-window": (
        ({WINDOW: "def find(rows, key, visit):\n    return None\n"}, 110),
        ({WINDOW: """def find(rows, key, visit):
    for name, value in rows:
        visit(name)
        if name == key:
            return value
    return None
"""}, 140),
    ),
    "T01-grams": (({TUNE: "def grams(kg):\n    return kg * 1000\n"}, 90),),
}
