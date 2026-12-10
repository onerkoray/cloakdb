#!/usr/bin/env python3
"""Deposits a release's files on Zenodo as a new version of one record.

The project's releases are of two kinds: data releases (a snapshot, a
database) and software releases (`v*` tags). Each kind has one Zenodo
record, found by its exact title, and every release becomes a new version
of it: a dataset for the data, a software record (`--upload-type software`)
for the source archive. Zenodo's own GitHub integration is not used,
because it archives every GitHub release as software, data releases
included.

    ZENODO_TOKEN=… scripts/zenodo_deposit.py --title "…" --version 2026-12-09 \\
        --description-file notes.md --license cc-by-4.0 --keyword dns \\
        --related https://github.com/onerkoray/blastmap --file snapshot.tar.gz [--publish]

Without --publish the new version is left as a draft for review on Zenodo.
Without ZENODO_TOKEN it prints why and exits 0, so workflows can call it
unconditionally. Standard library only.
"""

import argparse
import datetime as dt
import html
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CREATOR = {"name": "Öner, Koray", "orcid": "0009-0005-8730-3577"}


class Zenodo:
    def __init__(self, base, token):
        self.base = base.rstrip("/")
        self.token = token

    def call(self, method, url, body=None, data=None, ctype="application/json"):
        if not url.startswith("http"):
            url = f"{self.base}{url}"
        headers = {"Authorization": f"Bearer {self.token}"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = ctype
        elif data is not None:
            payload = data
            headers["Content-Type"] = "application/octet-stream"
            if hasattr(data, "read"):
                # Stream a file in blocks rather than as one write: a
                # several-hundred-megabyte write can outlast the timeout.
                headers["Content-Length"] = str(os.fstat(data.fileno()).st_size)
        req = urllib.request.Request(url, data=payload, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                text = r.read().decode() or "null"
                return json.loads(text)
        except urllib.error.HTTPError as e:
            raise SystemExit(f"Zenodo {method} {url}: HTTP {e.code}: {e.read().decode()[:500]}")


def find(z, title):
    q = urllib.parse.urlencode({"q": f'title:"{title}"', "sort": "mostrecent", "size": 50})
    hits = z.call("GET", f"/api/deposit/depositions?{q}") or []
    same = [d for d in hits if (d.get("title") or d.get("metadata", {}).get("title")) == title]
    return same[0] if same else None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--title", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--description-file", required=True)
    ap.add_argument("--license", required=True)
    ap.add_argument("--keyword", action="append", default=[])
    ap.add_argument("--related", action="append", default=[], help="URL this dataset supplements")
    ap.add_argument("--derived-from", action="append", default=[], help="URL this dataset is derived from")
    ap.add_argument("--file", action="append", required=True)
    ap.add_argument("--upload-type", choices=["dataset", "software"], default="dataset")
    ap.add_argument("--publish", action="store_true")
    a = ap.parse_args()

    token = os.environ.get("ZENODO_TOKEN", "")
    if not token:
        print("ZENODO_TOKEN is not set; no Zenodo deposit made.")
        return
    z = Zenodo(os.environ.get("ZENODO_URL", "https://zenodo.org"), token)

    existing = find(z, a.title)
    if existing is None:
        draft = z.call("POST", "/api/deposit/depositions", body={})
        print(f"creating the {a.upload_type} record")
    elif existing.get("submitted"):
        newv = z.call("POST", f"/api/deposit/depositions/{existing['id']}/actions/newversion")
        draft = z.call("GET", newv["links"]["latest_draft"])
        print(f"new version of record {existing['id']}")
    else:
        draft = existing
        print(f"reusing unpublished draft {draft['id']}")
    # A new version starts with the previous version's files: replace them.
    for f in draft.get("files", []):
        z.call("DELETE", f"/api/deposit/depositions/{draft['id']}/files/{f['id']}")

    for path in a.file:
        p = pathlib.Path(path)
        for attempt in (1, 2, 3):
            try:
                with p.open("rb") as fh:
                    z.call("PUT", f"{draft['links']['bucket']}/{urllib.parse.quote(p.name)}", data=fh)
                break
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt == 3:
                    raise
                print(f"upload of {p.name} failed ({e}); retrying", flush=True)
                time.sleep(30 * attempt)
        print(f"uploaded {p.name} ({p.stat().st_size} bytes)", flush=True)

    notes = pathlib.Path(a.description_file).read_text(encoding="utf-8")
    related = [{"identifier": u, "relation": "isSupplementTo", "scheme": "url"} for u in a.related]
    related += [{"identifier": u, "relation": "isDerivedFrom", "scheme": "url"} for u in a.derived_from]
    meta = {
        "metadata": {
            "upload_type": a.upload_type,
            "title": a.title,
            "creators": [CREATOR],
            "description": f"<pre>{html.escape(notes)}</pre>",
            "version": a.version,
            "license": a.license,
            "keywords": a.keyword,
            "related_identifiers": related,
            "publication_date": dt.date.today().isoformat(),
            "access_right": "open",
        }
    }
    z.call("PUT", f"/api/deposit/depositions/{draft['id']}", body=meta)
    if a.publish:
        done = z.call("POST", f"/api/deposit/depositions/{draft['id']}/actions/publish")
        print(f"published: https://doi.org/{done.get('doi')}")
    else:
        print(f"draft ready for review: {draft['links'].get('html', '')}")


if __name__ == "__main__":
    sys.exit(main())
