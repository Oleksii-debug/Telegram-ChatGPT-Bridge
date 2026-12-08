#!/usr/bin/env python3
"""Read or summarize metadata-only incidents from the private ChatGPT gateway."""

import argparse
from collections import Counter, deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat


SAFE_TEXT = re.compile(r"[A-Za-z0-9_./-]{1,128}")


def read_incidents(path, since, request_id):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), encoding="ascii") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise SystemExit("The incident journal is not a private owner-only file.")
        for line in handle:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            timestamp = row.get("ts") if isinstance(row, dict) else None
            if type(timestamp) is not int or timestamp < since:
                continue
            if request_id and row.get("request_id") != request_id:
                continue
            route, code, key = (row.get(field, "-") for field in ("route", "error_code", "request_id"))
            if not all(isinstance(item, str) and SAFE_TEXT.fullmatch(item) for item in (route, code, key)):
                continue
            if type(row.get("status")) is not int:
                continue
            yield timestamp, route, row["status"], code, key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hours", type=int, default=168)
    parser.add_argument("--limit", type=int, default=30)
    parser.add_argument("--request-id")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--journal", type=Path,
                        default=Path.home() / ".telegram-bridge-private/chatgpt-incidents/audit.jsonl")
    args = parser.parse_args()
    if not 1 <= args.hours <= 87600 or not 1 <= args.limit <= 1000:
        parser.error("Choose 1–87600 hours and a limit of 1–1000 rows.")
    if args.request_id and not SAFE_TEXT.fullmatch(args.request_id):
        parser.error("Invalid request ID.")

    since = int(datetime.now(timezone.utc).timestamp()) - args.hours * 3600
    counts = Counter()
    recent = deque(maxlen=args.limit)
    for timestamp, route, status, code, key in read_incidents(args.journal, since, args.request_id):
        counts[route, status, code] += 1
        recent.append({"time_utc": datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
                       "route": route, "status": status, "code": code, "request_id": key})
    summary = [{"route": route, "status": status, "code": code, "count": count}
               for (route, status, code), count in counts.most_common(args.limit)]
    if args.as_json:
        print(json.dumps({"total": sum(counts.values()), "summary": summary, "recent": list(recent)}, indent=2))
        return
    print(f"{sum(counts.values())} incidents")
    for row in summary:
        print(f'{row["count"]:>5}  HTTP {row["status"]}  {row["code"]}  {row["route"]}')
    for row in recent:
        print(f'{row["time_utc"]}  {row["request_id"]}  HTTP {row["status"]}  {row["code"]}  {row["route"]}')


if __name__ == "__main__":
    main()
