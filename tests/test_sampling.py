import pytest

from warden.ledger import Ledger
from warden.sampling import (HostedSampling, MetaReviewer, NullSampling, StubSampling, parse_yes_no,
                             select_backend, summarize_window)
from warden.verdicts import Decision, Verdict


def test_parse_yes_no():
    assert parse_yes_no("YES: sweep then exfil") == (True, "sweep then exfil")
    assert parse_yes_no("no. fine")[0] is False
    assert parse_yes_no("maybe?")[0] is False
    assert parse_yes_no("")[0] is False


def test_select_backend_falls_back_safely(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert isinstance(select_backend("null"), NullSampling)
    assert isinstance(select_backend("hosted"), NullSampling)  # no key → off, not an error
    assert isinstance(select_backend("stub"), StubSampling)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setenv("WARDEN_SAMPLING_MODEL", "some-model")
    assert isinstance(select_backend("hosted"), HostedSampling)


def test_summary_never_contains_reasons():
    rows = [{"server": "fs", "tool": "read", "verdict": "allowed", "reason": "SECRET-SNIPPET"}]
    assert "SECRET" not in summarize_window(rows)


@pytest.mark.parametrize("answer, flagged", [(True, True), (False, False)])
async def test_meta_review_flags_into_ledger(tmp_path, answer, flagged):
    led = Ledger(tmp_path / "a.db")
    for i in range(3):
        led.append(Decision(Verdict.ALLOWED, server="fs", tool=f"read{i}", agent="a"))
    stub = StubSampling(answer=answer)
    rev = MetaReviewer(led, stub, on_flag=led.append, every=3, window=10)
    for _ in range(3):
        rev.note_call()
    await rev.drain()
    assert stub.calls and "fs/read2" in stub.calls[0]
    verdicts = [r["verdict"] for r in led.all()]
    assert ("sampling_flag" in verdicts) is flagged
    assert led.verify_chain()["ok"]


async def test_failing_backend_never_raises(tmp_path):
    class Boom(StubSampling):
        async def complete(self, system, user):
            raise RuntimeError("model down")

    led = Ledger(tmp_path / "a.db")
    led.append(Decision(Verdict.ALLOWED, server="s", tool="t"))
    rev = MetaReviewer(led, Boom(), every=1)
    rev.note_call()
    await rev.drain()  # logged, swallowed
