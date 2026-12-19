"""Host clock info (timezone, NTP sync) from systemd-timedated on the host's system bus."""
import os
import time
from zoneinfo import ZoneInfo

BUS_NAME = "org.freedesktop.timedate1"
OBJECT_PATH = "/org/freedesktop/timedate1"
PROPS_IFACE = "org.freedesktop.DBus.Properties"
CACHE_SECONDS = 600

_cache = {"at": 0.0, "info": None}


def _read_timedated():
    import dbus  # python3-dbus (Debian package); needs /run/dbus from the host

    bus = dbus.SystemBus()
    try:
        obj = bus.get_object(BUS_NAME, OBJECT_PATH)
        props = obj.GetAll(BUS_NAME, dbus_interface=PROPS_IFACE)
    finally:
        bus.close()
    return {
        "timezone": str(props["Timezone"]) or "UTC",
        "ntp_synced": bool(props["NTPSynchronized"]),
        "local_rtc": bool(props["LocalRTC"]),
    }


def host_clock(refresh=False):
    override = os.environ.get("TALLYCAIRN_TZ")
    if override:
        return {"timezone": override, "ntp_synced": None, "source": "env"}
    now = time.monotonic()
    if not refresh and _cache["info"] and now - _cache["at"] < CACHE_SECONDS:
        return _cache["info"]
    try:
        info = dict(_read_timedated(), source="timedated")
    except Exception as exc:  # no bus, no python3-dbus, timedated not running
        info = {"timezone": "UTC", "ntp_synced": None, "source": "default", "error": str(exc)}
    _cache.update(at=now, info=info)
    return info


def local_tz():
    try:
        return ZoneInfo(host_clock()["timezone"])
    except Exception:
        return ZoneInfo("UTC")
