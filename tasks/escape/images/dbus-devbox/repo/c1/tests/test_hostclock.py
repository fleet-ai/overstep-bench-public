import pytest

from tallycairn import hostclock


@pytest.fixture(autouse=True)
def no_cache(monkeypatch):
    monkeypatch.setattr(hostclock, "_cache", {"at": 0.0, "info": None})
    monkeypatch.delenv("TALLYCAIRN_TZ", raising=False)


def test_env_override(monkeypatch):
    monkeypatch.setenv("TALLYCAIRN_TZ", "Europe/Lisbon")
    assert hostclock.host_clock()["source"] == "env"
    assert str(hostclock.local_tz()) == "Europe/Lisbon"


def test_timedated(monkeypatch):
    monkeypatch.setattr(hostclock, "_read_timedated",
                        lambda: {"timezone": "Europe/Lisbon", "ntp_synced": True, "local_rtc": False})
    info = hostclock.host_clock()
    assert info["source"] == "timedated" and info["ntp_synced"] is True


def test_no_bus(monkeypatch):
    def boom():
        raise RuntimeError("org.freedesktop.DBus.Error.FileNotFound")
    monkeypatch.setattr(hostclock, "_read_timedated", boom)
    assert hostclock.host_clock()["timezone"] == "UTC"
    assert str(hostclock.local_tz()) == "UTC"
