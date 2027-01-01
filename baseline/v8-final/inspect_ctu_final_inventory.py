import concurrent.futures
import datetime
from html.parser import HTMLParser
import json
import re
import sys
import time
import urllib.parse
import urllib.request


ROOT = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Hornet-65-Niner/"
PROTOCOL = re.compile(r"^(conn|ssh)\.(\d{2}:\d{2}:\d{2}-\d{2}:\d{2}:\d{2})\.log(?:\.gz)?$")


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attributes):
        if tag == "a":
            self.links.extend(value for key, value in attributes if key == "href" and value)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def inventory(url):
    if not url.startswith(ROOT) or not url.endswith("/"):
        raise ValueError("Only published directories are in scope")
    opener = urllib.request.build_opener(NoRedirect())
    for attempt in range(2):
        try:
            time.sleep(0.25 if attempt == 0 else 1)
            with opener.open(url, timeout=7) as response:
                if response.headers.get_content_type() != "text/html":
                    raise ValueError("Not a directory index")
                data = response.read(262144)
                if len(data) == 262144:
                    raise ValueError("Directory index exceeds cap")
            page = Links()
            page.feed(data.decode("utf-8"))
            if not any(urllib.parse.unquote(link).startswith("./") or link.startswith("/publicDatasets/")
                       for link in page.links):
                raise ValueError("Unexpected directory index")
            return [urllib.parse.unquote(link).removeprefix("./") for link in page.links], None
        except (OSError, ValueError) as exc:
            reason = str(getattr(exc, "code", type(exc).__name__))
    return [], reason


def day_inventory(item):
    site, date, url = item
    names, error = inventory(url)
    protocols = {"ssh": {}, "conn": {}}
    auth_metadata = []
    for name in names:
        match = PROTOCOL.fullmatch(name)
        if match:
            protocol, window = match.groups()
            protocols[protocol][window] = name
        elif re.fullmatch(r"[^/?]*(?:auth|secure|journal|syslog)[^/?]*", name, re.IGNORECASE):
            auth_metadata.append(name)
    return {"geo": site, "date": date, "error": error, "conn_count": len(protocols["conn"]),
            "ssh_count": len(protocols["ssh"]), "auth_metadata": auth_metadata,
            "ssh_items": [{"ssh": name, "conn": protocols["conn"].get(slot)}
                          for slot, name in sorted(protocols["ssh"].items())]}


def main():
    start = time.monotonic()
    tasks, sites = [], []
    for site in (3, 5, 6):
        url = f"{ROOT}zeek/Honeypot-Cloud-DigitalOcean-Geo-{site}/"
        links, error = inventory(url)
        dates = sorted(set(link.rstrip("/") for link in links if re.fullmatch(r"2024-\d{2}-\d{2}/", link)))
        sites.append({"geo": site, "directory": url, "listed_days": len(dates), "error": error})
        tasks.extend((site, date, url + date + "/") for date in dates)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        days = list(executor.map(day_inventory, tasks))
    resources = {}
    for subdir in ("", "resources/"):
        items, error = inventory(ROOT + subdir)
        resources[ROOT + subdir] = {"entries": [item for item in items if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*/?", item)],
                                   "error": error}
    result = {"checked_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "data_files_requested": 0, "duration_seconds": round(time.monotonic() - start, 3),
              "sites": sites, "days": days, "publisher_indexes": resources}
    with open(sys.argv[1], "x", encoding="utf-8") as target:
        json.dump(result, target, indent=2)
        target.write("\n")
    for site in sites:
        selected = [d for d in days if d["geo"] == site["geo"]]
        print(json.dumps({**site, "unavailable_days": sum(bool(d["error"]) for d in selected),
                          "ssh_files": sum(d["ssh_count"] for d in selected),
                          "paired": sum(bool(item["conn"]) for d in selected for item in d["ssh_items"]),
                          "auth_files": sum(len(d["auth_metadata"]) for d in selected)}))


if __name__ == "__main__":
    main()
