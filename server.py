#!/usr/bin/env python3
"""The dashboard. Runs on your own computer and opens in your browser.

  python server.py                 start it (settings are kept in ./data)
  python server.py --data <folder> --port <number> --no-browser

Only this computer can open it: it listens on 127.0.0.1 and asks for the secret that is part of the
address it opens. Needs Python 3.10 or newer and ssh, and nothing else."""
import argparse, http.cookies, http.server, json, os, re, secrets, socket, subprocess, sys, threading, time, urllib.parse, webbrowser
import installer as I

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET = secrets.token_urlsafe(24)
jobs, busy = {}, threading.Lock()
seen = {"t": 0, "people": []}
tunnel = {"p": None, "port": 0}


def start(make):
    """One job at a time: two installations at once could write over each other."""
    if not busy.acquire(blocking=False):
        raise I.Problem("Something else is still running. Wait until it is done.")
    try:
        job = make()
    except BaseException:
        busy.release()
        raise
    jobs[job.id] = job

    def go():
        try:
            job.run()
        finally:
            seen["t"] = 0
            busy.release()
    threading.Thread(target=go, daemon=True).start()
    return {"job": job.id}


def folks():
    if time.time() - seen["t"] > 60:
        seen["people"], seen["t"] = I.people(setup), time.time()
    return [{"name": c["email"].replace("_", " "), "used": (c.get("traffic") or {}).get("up", 0) + (c.get("traffic") or {}).get("down", 0),
             "limit": c.get("totalGB") or 0, "last": (c.get("traffic") or {}).get("lastOnline") or 0, "on": bool(c.get("enable"))} for c in seen["people"]]


def state(_):
    d = setup.d
    routes = [{"id": "phone-direct-" + x["id"], "via": None, "x": x["id"], "k": "direct"} for x in setup.exits]
    for x in setup.exits:
        if x.get("domain"):
            routes += [{"id": "phone-%s-%s" % (k, x["id"]), "via": None, "x": x["id"], "k": k, "own": True, "untested": not d["tests"].get("phone-%s-%s" % (k, x["id"]))} for k in ("asym", "dns")]
    routes += [{"id": "%s-%s" % (e["id"], tag), "via": e["id"], "x": x["id"], "k": kind} for e in setup.entries for tag, kind, x, _, _ in I.entry_routes(setup)]
    for r in routes:
        r["test"] = d["tests"].get(r["id"])
    return {"servers": [{k: s.get(k) for k in ("id", "name", "kind", "ip", "port", "domain", "main", "ready")} for s in d["servers"]], "routes": routes, "off": d["off"], "running": next((j.id for j in jobs.values() if j.state in ("running", "undoing")), None), "log": d["log"][:60]}


def person_links(b):
    name = str(b.get("name", ""))
    c = next((c for c in I.people(setup) if c["email"] == name.replace(" ", "_")), None)
    if not c:
        raise I.Problem("There is no account with that name.")
    return {"links": I.links(setup, name, c["uuid"])}


def add_person(b):
    if not busy.acquire(blocking=False):
        raise I.Problem("Something else is still running. Wait until it is done.")
    try:
        uid, seen["t"] = I.add_person(setup, b.get("name", ""), b.get("gb")), 0
    finally:
        busy.release()
    return {"links": I.links(setup, " ".join(b["name"].split()), uid)}


def open_xui(_):
    """3x-ui listens only inside its own server, so it is reached through SSH."""
    m = setup.main
    if not m:
        raise I.Problem("Add an exit server first.")
    _, out = I.ssh(setup, m, '. /etc/x-ui/install-result.env; echo "$XUI_WEB_BASE_PATH"; echo "$XUI_USERNAME"; echo "$XUI_PASSWORD"')
    base, user, word = (out.splitlines() + ["", "", ""])[:3]
    if not tunnel["p"] or tunnel["p"].poll() is not None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            tunnel["port"] = s.getsockname()[1]
        tunnel["p"] = subprocess.Popen(["ssh", "-N", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15",
            "-o", "UserKnownHostsFile=" + os.path.join(setup.dir, "known_hosts").replace("\\", "/"), "-i", setup.key, "-p", str(m.get("port", 22)),
            "-L", "127.0.0.1:%d:127.0.0.1:%d" % (tunnel["port"], I.PANEL), "root@" + m["ip"]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
    return {"url": "http://127.0.0.1:%d/%s/" % (tunnel["port"], base.strip("/")), "user": user, "password": word}


def repair(b):
    s = setup.get(b.get("id"))
    return start(lambda: I.install_job(setup, s))


GET = {"/api/state": state, "/api/people": lambda _: {"people": folks()},
       "/api/key": lambda _: {"command": "mkdir -p ~/.ssh && echo '%s' >> ~/.ssh/authorized_keys && chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys" % setup.public_key()}}
POST = {"/api/check": lambda b: start(lambda: I.check_job(setup, b)), "/api/install": lambda b: start(lambda: I.install_job(setup, b)), "/api/repair": repair,
        "/api/test": lambda _: start(lambda: I.test_job(setup)), "/api/switch": lambda b: start(lambda: I.switch_job(setup, str(b.get("route")), bool(b.get("on")))),
        "/api/person": add_person, "/api/links": person_links, "/api/xui": open_xui}


class Page(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "dashboard", ""

    def log_message(self, *a):
        pass

    def send(self, code, body, kind="application/json", **head):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        for k, v in {"Content-Type": kind, "Content-Length": len(body), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", **head}.items():
            self.send_header(k.replace("_", "-"), str(v))
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        """The right computer, the right address and the right secret: another website open in the same browser has none of them."""
        host = self.headers.get("Host", "")
        if host != "127.0.0.1:%d" % self.server.server_port:
            return False
        if self.headers.get("Origin", "http://" + host) != "http://" + host:
            return False
        c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return "room" in c and secrets.compare_digest(c["room"].value, SECRET)

    def answer(self, fn, body):
        try:
            self.send(200, fn(body))
        except I.Problem as e:
            self.send(400, {"error": str(e)})
        except Exception as e:
            self.send(500, {"error": "Something unexpected went wrong: %s: %s" % (type(e).__name__, e)})

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/" and "key" in q and secrets.compare_digest(q["key"][0], SECRET):
            return self.send(303, b"", "text/plain", Location="/", Set_Cookie="room=%s; HttpOnly; SameSite=Strict; Path=/" % SECRET)
        if not self.allowed():
            return self.send(403, "Open the address that the dashboard printed when it started.".encode(), "text/plain")
        if u.path == "/":
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                page = f.read().replace(b"<body>", b"<body data-live>", 1)
            page = re.sub(rb'<link href="https://fonts[^>]*>', b"", page)          # nothing is loaded from outside
            return self.send(200, page, "text/html; charset=utf-8", Content_Security_Policy="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
        if u.path.startswith("/api/job/"):
            j = jobs.get(u.path[9:])
            return self.send(200, j.view()) if j else self.send(404, {"error": "That job is gone."})
        if u.path in GET:
            return self.answer(GET[u.path], None)
        self.send(404, {"error": "Not found"})

    def do_POST(self):
        if not self.allowed() or self.headers.get("Content-Type") != "application/json":
            return self.send(403, {"error": "Not allowed"})
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 65536)) or b"{}")
            assert isinstance(body, dict)
        except (ValueError, AssertionError):
            return self.send(400, {"error": "Bad request"})
        if self.path in POST:
            return self.answer(POST[self.path], body)
        self.send(404, {"error": "Not found"})


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--data", default=os.path.join(HERE, "data"))
    a.add_argument("--port", type=int, default=8790)
    a.add_argument("--no-browser", action="store_true")
    o = a.parse_args()
    setup = I.Setup(o.data)
    try:
        web = http.server.ThreadingHTTPServer(("127.0.0.1", o.port), Page)
    except OSError:
        sys.exit("Port %d is in use. Is the dashboard already running? Otherwise add --port <number>." % o.port)
    url = "http://127.0.0.1:%d/?key=%s" % (o.port, SECRET)
    print("The dashboard is open at\n  %s\nKeep this window open. Press Ctrl+C to stop." % url, flush=True)
    if not o.no_browser:
        webbrowser.open(url)
    try:
        web.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if tunnel["p"]:
            tunnel["p"].terminate()
