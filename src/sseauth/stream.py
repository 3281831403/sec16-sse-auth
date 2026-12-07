"""Server-Sent Events authorization and replay.

Six ordered stages: config, auth, cursor, replay, deliver, close. The feed is
always validated from sequence one, so a resumed client can still notice that
the source lost or repeated an event.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid event stream"
STAGES = ("config", "auth", "cursor", "replay", "deliver", "close")
TOPICS = ("alerts", "metrics", "audit", "jobs")
TOPIC = re.compile(r"^[a-z0-9-]+$")
TOKEN = re.compile(r"^sse_[0-9a-f]{24}$")
MAX_TOPICS = 3
MAX_SEQ = 99999
MAX_EVENTS = 32
MIN_BATCH = 1
MAX_BATCH = 5
MIN_TTL = 60
MAX_TTL = 3600
MIN_RETRY = 500
MAX_RETRY = 15000


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the stage order, topic registry and numeric bounds."""
    return {
        "stages": list(STAGES),
        "topics": list(TOPICS),
        "batch": [MIN_BATCH, MAX_BATCH],
        "retry": [MIN_RETRY, MAX_RETRY],
        "ttl": [MIN_TTL, MAX_TTL],
        "seq": [1, MAX_SEQ],
    }


def compile_stream(document):
    """Validate one stream policy and freeze its tables."""
    raw = _exact(document, ("topics", "max_batch", "retry_ms", "ttl", "allow_resume"))
    topics = []
    for item in _items(raw["topics"], 1, MAX_TOPICS):
        if item not in TOPICS:
            _fail()
        if item in topics:
            _fail()
        topics.append(item)
    batch = _int(raw["max_batch"], MIN_BATCH, MAX_BATCH)
    retry = _int(raw["retry_ms"], MIN_RETRY, MAX_RETRY)
    ttl = _int(raw["ttl"], MIN_TTL, MAX_TTL)
    if not isinstance(raw["allow_resume"], bool):
        _fail()
    return {
        "state": "compiled",
        "stage": "config",
        "stages": list(STAGES[:1]),
        "topics": topics,
        "max_batch": batch,
        "retry_ms": retry,
        "ttl": ttl,
        "allow_resume": raw["allow_resume"],
    }


def authorize(compiled, request):
    """Check the topic allow-list and the token that is bound to it."""
    if compiled.get("state") != "compiled":
        return compiled
    body = _exact(request, ("topic", "token", "last_id", "events", "batch"))
    topic = _text(body["topic"], 16)
    if TOPIC.match(topic) is None:
        _fail()
    if topic not in compiled["topics"]:
        return _skip("auth", "topic")
    token = _text(body["token"], 64)
    if TOKEN.match(token) is None:
        return _skip("auth", "token")
    expected = "sse_" + hashlib.sha256(
        (topic + "|" + str(compiled["ttl"])).encode("ascii")
    ).hexdigest()[:24]
    if token != expected:
        return _skip("auth", "binding")
    state = dict(compiled)
    state.update(
        {
            "state": "authorized",
            "stage": "auth",
            "stages": list(STAGES[:2]),
            "topic": topic,
            "token": token,
        }
    )
    return state


def parse_cursor(authorized, request):
    """Read the last event id and turn it into a cursor."""
    if authorized.get("state") != "authorized":
        return authorized
    body = _exact(request, ("topic", "token", "last_id", "events", "batch"))
    raw = body["last_id"]
    if raw is None:
        value = 0
    else:
        if not authorized["allow_resume"]:
            return _skip("cursor", "unexpected")
        if not isinstance(raw, str) or not raw.isascii() or not raw.isdigit():
            _fail()
        value = int(raw)
        if value < 0 or value > MAX_SEQ:
            _fail()
    state = dict(authorized)
    state.update(
        {
            "state": "cursored",
            "stage": "cursor",
            "stages": list(STAGES[:3]),
            "cursor": value,
        }
    )
    return state


def replay_events(cursored, request):
    """Validate the feed order from the first event, then filter by topic."""
    if cursored.get("state") != "cursored":
        return cursored
    body = _exact(request, ("topic", "token", "last_id", "events", "batch"))
    events = _items(body["events"], 1, MAX_EVENTS)
    previous = 0
    history = []
    for item in events:
        entry = _exact(item, ("seq", "topic", "size"))
        seq = _int(entry["seq"], 1, MAX_SEQ)
        _text(entry["topic"], 16)
        _int(entry["size"], 0, 4096)
        if seq != previous + 1:
            return _skip("replay", "gap")
        previous = seq
        if entry["topic"] == cursored["topic"]:
            history.append(seq)
    pending = [item for item in history if item > cursored["cursor"]]
    state = dict(cursored)
    state.update(
        {
            "state": "replayed",
            "stage": "replay",
            "stages": list(STAGES[:4]),
            "feed": history,
            "pending": pending,
        }
    )
    return state


def deliver_batch(replayed, request):
    """Cut one batch and report the cursor a client should resume from."""
    if replayed.get("state") != "replayed":
        return replayed
    body = _exact(request, ("topic", "token", "last_id", "events", "batch"))
    batch = _int(body["batch"], MIN_BATCH, MAX_BATCH)
    if batch > replayed["max_batch"]:
        return _skip("deliver", "batch")
    pending = replayed["pending"]
    delivered = list(pending[:batch])
    cursor = delivered[-1] if delivered else replayed["cursor"]
    state = dict(replayed)
    state.update(
        {
            "state": "delivered",
            "stage": "deliver",
            "stages": list(STAGES[:5]),
            "delivered": delivered,
            "next_cursor": cursor,
            "retry_ms": replayed["retry_ms"],
        }
    )
    return state


def close_stream(delivered, now):
    """Seal the batch with a digest and a stable stream handle."""
    if delivered.get("state") != "delivered":
        return delivered
    stamp = _int(now, 0, 10 ** 9)
    material = "|".join([
        delivered["topic"],
        str(delivered["next_cursor"]),
        ",".join(str(x) for x in delivered["delivered"]),
    ])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:16]
    return {
        "state": "closed",
        "stage": "close",
        "stages": list(STAGES),
        "allowed": True,
        "handle": "evt_" + digest,
        "digest": digest,
        "topic": delivered["topic"],
        "delivered": list(delivered["delivered"]),
        "next_cursor": delivered["next_cursor"],
        "retry_ms": delivered["retry_ms"],
        "closed_at": stamp,
    }


def run_stream(document, request, now):
    """Drive config, auth, cursor, replay, deliver and close."""
    try:
        compiled = compile_stream(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("config", "malformed_policy")
    try:
        authorized = authorize(compiled, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("auth", "malformed_request")
    if authorized["state"] != "authorized":
        return authorized
    try:
        cursored = parse_cursor(authorized, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("cursor", "malformed_cursor")
    if cursored["state"] != "cursored":
        return cursored
    try:
        replayed = replay_events(cursored, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("replay", "malformed_feed")
    if replayed["state"] != "replayed":
        return replayed
    try:
        delivered = deliver_batch(replayed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("deliver", "malformed_batch")
    if delivered["state"] != "delivered":
        return delivered
    try:
        return close_stream(delivered, now)
    except (ValueError, TypeError):
        return _rejected("close", "malformed_clock")