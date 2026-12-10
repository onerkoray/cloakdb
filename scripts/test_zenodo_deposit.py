"""Exercises zenodo_deposit.py against a small fake of Zenodo's deposit API."""

import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading

HERE = pathlib.Path(__file__).resolve().parent
STATE = {"deps": {}, "next": 1, "log": []}


class Fake(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def dep(self, d):
        base = f"http://127.0.0.1:{self.server.server_port}"
        return {**d, "links": {"bucket": f"{base}/bucket/{d['id']}", "latest_draft": f"{base}/api/deposit/depositions/{d.get('draft', d['id'])}", "html": f"{base}/deposit/{d['id']}"}}

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def new(self, **kw):
        i = STATE["next"]; STATE["next"] += 1
        d = {"id": i, "submitted": False, "files": [], "title": "", **kw}
        STATE["deps"][i] = d
        return d

    def do_GET(self):
        assert self.headers["Authorization"] == "Bearer t"
        if self.path.startswith("/api/deposit/depositions?"):
            return self.reply(200, [self.dep(d) for d in STATE["deps"].values()][::-1])
        i = int(self.path.rsplit("/", 1)[1])
        return self.reply(200, self.dep(STATE["deps"][i]))

    def do_POST(self):
        self.body()
        STATE["log"].append(("POST", self.path))
        if self.path == "/api/deposit/depositions":
            return self.reply(201, self.dep(self.new()))
        parts = self.path.split("/")
        i = int(parts[4])
        if self.path.endswith("/newversion"):
            old = STATE["deps"][i]
            d = self.new(files=list(old["files"]), title=old["title"])
            old["draft"] = d["id"]
            return self.reply(201, self.dep(old))
        if self.path.endswith("/publish"):
            STATE["deps"][i]["submitted"] = True
            return self.reply(202, {"doi": f"10.5281/zenodo.{1000 + i}"})

    def do_PUT(self):
        data = self.body()
        STATE["log"].append(("PUT", self.path))
        if self.path.startswith("/bucket/"):
            _, _, i, name = self.path.split("/")
            STATE["deps"][int(i)]["files"].append({"id": f"f{len(data)}", "filename": name})
            return self.reply(201, {})
        i = int(self.path.rsplit("/", 1)[1])
        meta = json.loads(data)["metadata"]
        STATE["deps"][i]["title"] = meta["title"]
        STATE["deps"][i]["metadata"] = meta
        return self.reply(200, self.dep(STATE["deps"][i]))

    def do_DELETE(self):
        STATE["log"].append(("DELETE", self.path))
        parts = self.path.split("/")
        d = STATE["deps"][int(parts[4])]
        d["files"] = [f for f in d["files"] if f["id"] != parts[6]]
        self.send_response(204)
        self.end_headers()


def run(server, *args, token="t"):
    env = {**os.environ, "ZENODO_TOKEN": token, "ZENODO_URL": f"http://127.0.0.1:{server.server_port}"}
    out = subprocess.run([sys.executable, str(HERE / "zenodo_deposit.py"), *args], env=env, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return out.stdout


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as tmp:
        notes = pathlib.Path(tmp, "notes.md"); notes.write_text("hello <world>")
        data = pathlib.Path(tmp, "snap.tar.gz"); data.write_bytes(b"x" * 10)
        common = ["--title", "blastmap snapshots", "--description-file", str(notes), "--license", "cc-by-4.0",
                  "--related", "https://github.com/onerkoray/blastmap", "--file", str(data)]
        assert "no Zenodo deposit" in run(server, *common, "--version", "1", token="")
        out = run(server, *common, "--version", "2026-12-09", "--publish")
        assert "creating the dataset record" in out and "10.5281/zenodo.1001" in out, out
        d1 = STATE["deps"][1]
        assert d1["metadata"]["creators"][0]["orcid"] == "0009-0005-8730-3577"
        assert d1["metadata"]["description"] == "<pre>hello &lt;world&gt;</pre>"
        assert [f["filename"] for f in d1["files"]] == ["snap.tar.gz"]
        # The next release is a new version, with the old file replaced.
        data.write_bytes(b"y" * 12)
        out = run(server, *common, "--version", "2026-12-16")
        assert "new version of record 1" in out and "draft ready" in out, out
        d2 = STATE["deps"][2]
        assert [f["filename"] for f in d2["files"]] == ["snap.tar.gz"] and d2["files"][0]["id"] == "f12"
        assert not d2["submitted"]
        # Source code goes to a software record of its own.
        src = pathlib.Path(tmp, "blastmap-v0.2.0.zip"); src.write_bytes(b"z" * 5)
        out = run(server, "--title", "blastmap source", "--description-file", str(notes), "--license", "apache-2.0",
                  "--upload-type", "software", "--file", str(src), "--version", "v0.2.0")
        assert "creating the software record" in out, out
        d3 = STATE["deps"][max(STATE["deps"])]
        assert d3["metadata"]["upload_type"] == "software" and d3["metadata"]["title"] == "blastmap source"
        # An unpublished draft is reused, not duplicated.
        out = run(server, *common, "--version", "2026-12-16", "--publish")
        assert "reusing unpublished draft 2" in out and "10.5281/zenodo.1002" in out, out
    server.shutdown()
    print("zenodo_deposit: ok")


if __name__ == "__main__":
    main()
