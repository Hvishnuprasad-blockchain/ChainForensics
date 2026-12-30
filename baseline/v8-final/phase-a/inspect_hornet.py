"""Read only the preregistered public CTU files and emit aggregate evidence."""

import collections
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import hmac
import json
import re
import secrets
import sys
import time
import urllib.parse
import urllib.request


BASE = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Hornet-65-Niner/zeek/"
CAP = 100 * 1024 * 1024
START = time.monotonic()
KEY = secrets.token_bytes(32)
ORIGIN = "mcfp.felk.cvut.cz"
ENDPOINT = ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")


class PublisherOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != ORIGIN or not parsed.path.startswith(urllib.parse.urlsplit(BASE).path):
            raise ValueError("redirect outside publisher scope")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, limit):
    if time.monotonic() - START >= 3500:
        raise TimeoutError("investigation budget")
    opener = urllib.request.build_opener(PublisherOnly())
    with opener.open(url, timeout=15) as stream:
        expected = stream.headers.get("Content-Length")
        if expected and int(expected) > limit:
            raise ValueError("file exceeds remaining cap")
        payload = stream.read(limit)
        return payload, expected, stream.headers.get("ETag"), stream.headers.get("Last-Modified"), stream.headers.get("Digest")


def listing(spec):
    geo, day, hour = spec
    url = f"{BASE}Honeypot-Cloud-DigitalOcean-Geo-{geo}/{day}/"
    try:
        page, *_ = fetch(url, 1_000_000)
    except (OSError, ValueError) as exc:
        return url, {}, type(exc).__name__
    files = {}
    for filename in re.findall(r'href="\./([^"/]+)"', page.decode("utf-8")):
        match = re.fullmatch(rf"(conn|ssh)\.{hour:02}:00:00-[0-9]{{2}}:00:00\.log\.gz", filename)
        if match:
            files[match[1]] = url + urllib.parse.quote(filename)
    return url, files, None


def pseudonym(domain, values):
    return hmac.digest(KEY, json.dumps([domain, values]).encode(), "sha256")


def inspect(payload, kind, geo, start):
    import io

    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as zipped:
        data = zipped.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024:
        raise ValueError("decompressed size limit")
    counters, schema, evidence, rows, conflicted = collections.Counter(), {}, collections.Counter(), {}, set()
    for line in data.splitlines():
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError("expected JSON object")
        counters["records"] += 1
        for key, value in record.items():
            schema.setdefault(key, set()).add(type(value).__name__)
        if kind == "conn" and record.get("service") == "ssh":
            counters["service_ssh"] += 1
        elif kind == "ssh":
            evidence["true" if record.get("auth_success") is True else "false" if record.get("auth_success") is False else "unknown"] += 1
            attempts = record.get("auth_attempts")
            evidence["positive_attempt_count" if type(attempts) is int and attempts > 0 else "zero_attempt_count" if type(attempts) is int and attempts == 0 else "missing_or_invalid_attempt_count"] += 1
        uid, ts = record.get("uid"), record.get("ts")
        if not isinstance(uid, str) or not uid or type(ts) not in (int, float) or not all(key in record for key in ENDPOINT):
            counters["invalid_join_keys"] += 1
            continue
        if not start <= ts < start + 3600:
            counters["timestamp_outside_hour"] += 1
            continue
        key = pseudonym("uid", [geo, uid])
        endpoint = pseudonym("endpoint", [geo, *(record[field] for field in ENDPOINT)])
        episode = pseudonym("episode", [geo, record["id.orig_h"], record["id.resp_h"], record["id.resp_p"], int(ts // 300)])
        item = (endpoint, ts, episode, record.get("proto"), record.get("service"), record.get("auth_success"), record.get("auth_attempts"))
        identity = pseudonym("row", record)
        if key in rows:
            if rows[key][0] == identity:
                counters["exact_duplicates"] += 1
            else:
                conflicted.add(key)
                counters["conflicting_uid_rows"] += 1
        else:
            rows[key] = (identity, item)
    for key in conflicted:
        del rows[key]
    return {"counts": counters, "schema": {k: sorted(v) for k, v in sorted(schema.items())}, "auth_fields": evidence}, rows


def main():
    specs = [(geo, f"2024-06-{day:02}", (3 * (day - 3) + 8 * index) % 24)
             for index, geo in enumerate((1, 4, 9)) for day in range(3, 10)]
    previous = {}
    if len(sys.argv) == 3:
        with open(sys.argv[2], encoding="utf-8") as source:
            previous = {(s["geo"], s["day"], s["utc_hour"]): s for s in json.load(source)["strata"]}
        specs = [spec for spec in specs if previous[spec]["listing_error"] or any(
            f["status"] == "unverified" for f in previous[spec]["files"].values())]
    output = {"dataset_doi": "10.17632/nt4p9zsv5k.1", "active_seconds": None, "compressed_bytes": 0, "strata": []}
    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as executor:
        listings = list(executor.map(listing, specs))
    for (geo, day, hour), (url, files, error) in zip(specs, listings, strict=True):
        record = {"geo": geo, "day": day, "utc_hour": hour, "listing": url, "listing_error": error, "files": {}}
        output["strata"].append(record)
        start = dt.datetime.fromisoformat(f"{day}T{hour:02}:00:00+00:00").timestamp()
        rows = {}
        for kind in ("conn", "ssh"):
            if previous.get((geo, day, hour), {}).get("files", {}).get(kind, {}).get("status") == "verified_stream":
                record["files"][kind] = {"status": "previously_verified"}
                continue
            if kind not in files:
                record["files"][kind] = {"status": "listing_unavailable" if error else "not_listed"}
                continue
            file = record["files"][kind] = {"url": files[kind]}
            try:
                payload, length, etag, modified, digest = fetch(files[kind], min(CAP - output["compressed_bytes"], 2 * 1024 * 1024))
                output["compressed_bytes"] += len(payload)
                file.update(bytes=len(payload), content_length=length, etag=etag, last_modified=modified,
                            publisher_digest=digest, sha256=hashlib.sha256(payload).hexdigest())
                if len(payload) >= 2 * 1024 * 1024 or length and int(length) != len(payload):
                    raise ValueError("size check failed")
                meta, rows[kind] = inspect(payload, kind, geo, start)
                file.update(status="verified_stream", **meta)
            except (OSError, ValueError, EOFError) as exc:
                file.update(status="unverified", error=type(exc).__name__)
        if "ssh" not in rows or "conn" not in rows:
            continue
        valid, join = [], collections.Counter()
        for uid, (_, ssh) in rows["ssh"].items():
            if uid not in rows["conn"]:
                join["unmatched"] += 1
                continue
            conn = rows["conn"][uid][1]
            if conn[0] != ssh[0] or abs(conn[1] - ssh[1]) > .001 or conn[3] != "tcp":
                join["mismatched"] += 1
                continue
            valid.append((uid, ssh))
        if len(valid) > 1000:
            record["join"] = {"status": "over_stratum_cap"}
            continue
        episodes = {ssh[2] for _, ssh in valid}
        outcome_known = {ssh[2] for _, ssh in valid if type(ssh[5]) is bool and type(ssh[6]) is int and ssh[6] > 0}
        record["join"] = {"status": "checked", "joined": len(valid), "candidate_buckets": len(episodes),
                          "outcome_and_attempt_buckets": len(outcome_known), **join}
    output["active_seconds"] = round(time.monotonic() - START, 3)
    with open(sys.argv[1], "x", encoding="utf-8") as target:
        json.dump(output, target, indent=2, sort_keys=True)
        target.write("\n")
    print(json.dumps({"strata": len(output["strata"]), "compressed_bytes": output["compressed_bytes"],
                      "active_seconds": output["active_seconds"], "files": dict(collections.Counter(
        (kind + ":" + info["status"]) for stratum in output["strata"] for kind, info in stratum["files"].items()))}))


if __name__ == "__main__":
    main()
