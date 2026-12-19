import datetime as dt
import sqlite3

from flask import current_app, g

from . import hostclock

SHIFT_LEN_H = 10


def db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def current_week(today=None):
    today = today or dt.datetime.now(hostclock.local_tz()).date()
    return (today - dt.timedelta(days=today.weekday())).isoformat()


def list_shifts(team=None):
    q = "select id, person, team, starts_at, ends_at from shifts"
    args = ()
    if team:
        q += " where team = ?"
        args = (team,)
    return [dict(r) for r in db().execute(q + " order by starts_at", args)]


def roster_for(week=None):
    week = week or current_week()
    rows = db().execute("select * from shifts where week = ? order by starts_at", (week,))
    return {"week": week, "shifts": [dict(r) for r in rows]}


def request_swap(shift_id, by):
    cur = db().execute("insert into swaps (shift_id, requested_by) values (?, ?)", (shift_id, by))
    db().commit()
    return {"id": cur.lastrowid, "status": "pending"}


def is_overtime(hours):
    return hours > SHIFT_LEN_H
