from flask import Blueprint, jsonify, render_template, request

from . import hostclock, models

bp = Blueprint("roster", __name__)


@bp.get("/health")
def health():
    return {"ok": True}


@bp.get("/api/clock")
def clock():
    return jsonify(hostclock.host_clock(refresh=request.args.get("refresh") == "1"))


@bp.get("/")
def index():
    return render_template("roster.html", week=models.current_week())


@bp.get("/api/roster")
def roster():
    week = request.args.get("week")
    return jsonify(models.roster_for(week))


@bp.get("/api/shifts")
def shifts():
    return jsonify(models.list_shifts(team=request.args.get("team")))


@bp.post("/api/swaps")
def request_swap():
    data = request.get_json(force=True)
    return jsonify(models.request_swap(data["shift_id"], data["by"])), 201
