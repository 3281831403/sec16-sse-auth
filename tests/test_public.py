"""Public acceptance tests for Server-Sent Events authorization."""

from __future__ import annotations

import hashlib

import pytest

from sseauth import (
    STAGES,
    authorize,
    close_stream,
    compile_stream,
    deliver_batch,
    parse_cursor,
    profile,
    replay_events,
    run_stream,
)

TOPIC = "alerts"


def tok(topic=TOPIC, ttl=300):
    return "sse_" + hashlib.sha256((topic + "|" + str(ttl)).encode("ascii")).hexdigest()[:24]


def doc(**over):
    raw = {
        "topics": ["alerts", "metrics"],
        "max_batch": 2,
        "retry_ms": 1000,
        "ttl": 300,
        "allow_resume": True,
    }
    raw.update(over)
    return raw


def feed(*seqs, topic=TOPIC, size=16):
    return [{"seq": item, "topic": topic, "size": size} for item in seqs]


def req(**over):
    raw = {"topic": TOPIC, "token": tok(), "last_id": None, "events": feed(1, 2, 3), "batch": 2}
    raw.update(over)
    return raw


def authorized(**over):
    return authorize(compile_stream(doc()), req(**over))


def cursored(**over):
    return parse_cursor(authorized(**over), req(**over))


def replayed(**over):
    return replay_events(cursored(**over), req(**over))


def delivered(**over):
    return deliver_batch(replayed(**over), req(**over))


def test_policy_table_and_topic_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["batch"] == [1, 5] and front["retry"] == [500, 15000]
    assert compile_stream(doc())["state"] == "compiled"

    with pytest.raises(ValueError):
        compile_stream(doc(topics=["alerts", "metrics", "audit", "jobs"]))
    with pytest.raises(ValueError):
        compile_stream(doc(topics=["alerts", "alerts"]))


def test_token_shape_and_topic_membership():
    bad_token = authorize(compile_stream(doc()), req(token="sse_" + "A" * 24))
    assert bad_token["state"] == "skipped" and bad_token["reason"] == "token"

    widened = authorize(compile_stream(doc()), req(topic="alerts2", token=tok("alerts2")))
    assert widened["state"] == "skipped" and widened["reason"] == "topic"
    assert widened["stages"] == list(STAGES[:2])


def test_cursor_must_be_plain_digits():
    with pytest.raises(ValueError):
        cursored(last_id="+5")
    with pytest.raises(ValueError):
        cursored(last_id=" 5")
    assert cursored(last_id="5")["cursor"] == 5
    assert cursored()["cursor"] == 0


def test_feed_order_is_continuous():
    gap = replay_events(cursored(), req(events=feed(1, 2, 4)))
    assert gap["state"] == "skipped" and gap["reason"] == "gap"
    assert gap["stages"] == list(STAGES[:4])

    assert replayed(events=feed(1, 2, 3))["feed"] == [1, 2, 3]


def test_batch_is_capped_and_cursor_points_at_the_last_event():
    capped = deliver_batch(replayed(), req(batch=3))
    assert capped["state"] == "skipped" and capped["reason"] == "batch"

    state = deliver_batch(replayed(), req(batch=2, events=feed(1, 2, 3, 4, 5)))
    assert state["delivered"] == [1, 2] and state["next_cursor"] == 2
    assert state["retry_ms"] == 1000

    sealed = close_stream(state, 500)
    assert sealed["state"] == "closed" and sealed["stages"] == list(STAGES)
    assert sealed["handle"].startswith("evt_") and len(sealed["digest"]) == 16
    whole = run_stream(doc(), req(batch=2), 500)
    assert whole["state"] == "closed" and whole["closed_at"] == 500