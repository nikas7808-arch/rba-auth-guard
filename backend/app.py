
import json
import os
from collections import Counter
from contextlib import closing
from dataclasses import asdict
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit

from backend import database as db
from backend.analyzer import (
    analyze, group_incidents, build_profiles,
    ALGORITHM_VERSION, RULES,
    MEDIUM_THRESHOLD, HIGH_THRESHOLD
)


def prepare_data():
    logs = db.get_auth_logs()
    events = analyze(logs)
    incidents = group_incidents(events, logs)

    db.save_incidents(incidents)

    with closing(db.get_connection()) as conn:
        ids = {
            row["incident_key"]: row["id"]
            for row in conn.execute(
                "SELECT id, incident_key FROM incidents "
                "WHERE algorithm_version = ?",
                (ALGORITHM_VERSION,)
            )
        }

    for event in incidents:
        event["incident_key"] = db.get_incident_key(event)
        event["id"] = ids[event["incident_key"]]

    counts = Counter(e["risk_level"] for e in incidents)
    _, learn_end = build_profiles(logs)

    return {
        "version": ALGORITHM_VERSION,
        "learn_end": learn_end.isoformat(),
        "statistics": {
            "logs": len(logs),
            "incidents": len(incidents),
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"]
        },
        "users": db.get_users(),
        "logs": logs,
        "incidents": incidents,
        "rules": {k: asdict(v) for k, v in RULES.items()},
        "thresholds": {
            "medium": MEDIUM_THRESHOLD,
            "high": HIGH_THRESHOLD
        },
        "scenarios": json.loads(
            (db.ROOT / "data/scenarios.json").read_text(
                encoding="utf-8"
            )
        )
    }


class Handler(BaseHTTPRequestHandler):

    def respond(self, data, status=200):
        body = json.dumps(
            data, ensure_ascii=False
        ).encode("utf-8")

        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/results":
            self.respond({
                **self.server.data,
                "feedback": db.get_feedback_records(
                    ALGORITHM_VERSION
                )
            })

        elif self.path in ("/", "/index.html"):
            body = (db.ROOT / "index.html").read_bytes()

            self.send_response(200)
            self.send_header(
                "Content-Type",
                "text/html; charset=utf-8"
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/api/feedback":
            self.send_error(404)
            return

        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")

        if origin:
            parsed = urlsplit(origin)

            if (
                parsed.scheme not in ("http", "https")
                or parsed.netloc != host
            ):
                self.send_error(403)
                return

        if self.headers.get_content_type() != "application/json":
            self.send_error(415)
            return

        try:
            size = int(self.headers.get("Content-Length", 0))

            if not 0 < size <= 8192:
                raise ValueError("Invalid request size")

            data = json.loads(self.rfile.read(size))
            incident_id = int(data["incident_id"])

            if incident_id not in self.server.incident_ids:
                raise ValueError("Incident not found")

            status = data["status"]

            if status is None:
                db.clear_feedback(incident_id)
            else:
                db.save_feedback(
                    incident_id,
                    status,
                    reason=data.get("reason"),
                    comment=data.get("comment")
                )

            self.respond({"ok": True})

        except (ValueError, KeyError, TypeError) as error:
            self.respond({"error": str(error)}, 400)


if __name__ == "__main__":
    db.import_data()

    port = int(os.environ.get("PORT", "8000"))

    with ThreadingHTTPServer(
        ("0.0.0.0", port), Handler
    ) as server:

        server.data = prepare_data()
        server.incident_ids = {
            e["id"] for e in server.data["incidents"]
        }

        print("CLEANIES", ALGORITHM_VERSION)
        print(f"Server listening on port {port}")

        server.serve_forever()
