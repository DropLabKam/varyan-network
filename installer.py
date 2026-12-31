"""Installs and connects servers. Used by server.py; nothing here talks to a browser.

A setup is one or more servers where traffic goes out to the internet ("exit") and, optionally, relay servers
in front of them ("entry"), for example in the country the people are in. Exits alone are a complete setup.
  exit    3x-ui (accounts), the entrance for the relay servers, and with a domain also the DNS tunnel
          and the asymmetric route. The first exit's 3x-ui is the main one; later exits join it as nodes.
  entry   passes connections on to the exits over every route they have and picks the best by itself.
          It holds no accounts.
Everything goes in /opt/room, with services named room-*. A server that was empty before is put back if
the installation fails; on a server that is already part of the setup each change is tested and put back alone."""
import base64, gzip, hashlib, io, ipaddress, json, os, random, re, secrets, socket, struct, subprocess, tarfile, threading, time, uuid, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(HERE, "files")
DNS_WAYS = all(os.path.exists(os.path.join(FILES, n)) for n in ("asym.gz", "dns-client.gz", "dns-server.gz", "resolvers.txt"))
XUI = "v3.13.0"
PANEL, ACCOUNTS, ASYM = 20530, 2443, 5200
ROUTES = ("direct", "asym", "dns")
ONLY = {"direct": 8441, "asym": 8443, "dns": 8444}          # entrances for one kind of route, besides 443
COVER = ["www.samsung.com", "www.nvidia.com", "www.amd.com", "www.lenovo.com", "www.asus.com"]
PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
           "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/127", "fc00::/7", "fe80::/10", "ff00::/8"]
TESTER = "dashboard-test"


class Problem(Exception):
    """Something the person can act on; the text is shown as it is."""


def read(name):
    with open(os.path.join(FILES, name), encoding="utf-8") as f:
        return f.read()


class Setup:
    """setup.json: the servers and the keys they share. It is a secret, like the SSH key beside it."""

    def __init__(self, folder):
        self.dir, self.path, self.lock = folder, os.path.join(folder, "setup.json"), threading.RLock()
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self.key = os.path.join(folder, "id_ed25519")
        if not os.path.exists(self.key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "route-dashboard", "-f", self.key], check=True)
        try:
            with open(self.path, encoding="utf-8") as f:
                self.d = json.load(f)
        except FileNotFoundError:
            self.d = {"servers": [], "off": [], "log": [], "tests": {}, "keys": {}}
        k = self.d["keys"]
        k.setdefault("tunnel_id", str(uuid.uuid4()))
        k.setdefault("sid", secrets.token_hex(4))
        k.setdefault("dns", secrets.token_hex(16))
        k.setdefault("socks", secrets.token_hex(12))
        k.setdefault("split", secrets.token_hex(24))

    def save(self):
        with self.lock:
            tmp = self.path + ".new"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.d, f, indent=1)
            os.replace(tmp, self.path)

    def log(self, text):
        self.d["log"].insert(0, {"t": time.strftime("%Y-%m-%d %H:%M"), "m": text})
        del self.d["log"][200:]
        self.save()

    def public_key(self):
        with open(self.key + ".pub") as f:
            return f.read().strip()

    exits = property(lambda s: [x for x in s.d["servers"] if x["kind"] == "exit"])
    entries = property(lambda s: [x for x in s.d["servers"] if x["kind"] == "entry"])
    main = property(lambda s: next((x for x in s.exits if x.get("main")), None))

    def get(self, sid):
        s = next((x for x in self.d["servers"] if x["id"] == sid), None)
        if not s:
            raise Problem("That server is not part of this setup any more.")
        return s


def ssh(setup, srv, script, stdin=None, check=True, timeout=300, py=False):
    """Run a script as root on a server. Values from people never go into scripts unchecked: see clean()."""
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=12", "-o", "ServerAliveInterval=15",
           "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + os.path.join(setup.dir, "known_hosts").replace("\\", "/"),
           "-i", setup.key, "-p", str(srv.get("port", 22)), "root@" + srv["ip"]]
    if stdin is None:
        cmd, data = cmd + ["python3 -I -" if py else "bash"], (script if py else "set -e\n" + script).replace("\r\n", "\n").encode()
    else:
        cmd, data = cmd + [script], stdin
    try:
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Problem("%s did not finish in time. Try again; if it happens again, look at the server in your provider's console." % srv["name"])
    out, err = p.stdout.decode(errors="replace").strip(), p.stderr.decode(errors="replace").strip()
    if p.returncode == 255:
        if "HOST IDENTIFICATION HAS CHANGED" in err:
            raise Problem("The server at %s is not the same machine as before. If you didn't reinstall it, don't continue: someone may be in between." % srv["ip"])
        if "Permission denied" in err:
            raise Problem("%s does not accept this dashboard's key yet. Paste the command into the server's console, then check again." % srv["ip"])
        raise Problem("No answer from %s on port %s. Is the address right and the server on?" % (srv["ip"], srv.get("port", 22)))
    if check and p.returncode:
        raise Problem("\n".join(out.splitlines()[-2:] + err.splitlines()[-3:]) or "A command failed on %s." % srv["name"])
    return p.returncode, out


def forget(setup, srv):
    """An address that isn't in the setup may be a freshly installed machine, so what was known about it doesn't count."""
    known = os.path.join(setup.dir, "known_hosts")
    if os.path.exists(known):
        for h in (srv["ip"], "[%s]:%d" % (srv["ip"], srv["port"])):
            subprocess.run(["ssh-keygen", "-R", h, "-f", known], capture_output=True)


def clean(srv):
    """Everything a person types is checked here, because it ends up in scripts and settings."""
    out = {"kind": srv.get("kind"), "name": " ".join(str(srv.get("name", "")).split())[:24], "domain": str(srv.get("domain") or "").strip().lower().rstrip(".")}
    if out["kind"] not in ("exit", "entry"):
        raise Problem("Choose where the server is.")
    if not re.fullmatch(r"[\w .\-]{1,24}", out["name"]):
        raise Problem("Use only letters, digits, spaces, dots and dashes in the name.")
    try:
        out["ip"] = str(ipaddress.IPv4Address(str(srv.get("ip", "")).strip()))
        out["port"] = int(srv.get("port") or 22)
        assert 0 < out["port"] < 65536
    except (ValueError, AssertionError):
        raise Problem("That isn't a full address. It looks like 198.51.100.42.")
    if out["kind"] == "entry":
        out["domain"] = ""
    if out["domain"] and not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", out["domain"]):
        raise Problem("That isn't a domain name. It looks like east.example.com.")
    if out["domain"] and not DNS_WAYS:
        raise Problem("This copy comes without the files for the DNS and asymmetric routes. Leave the domain empty, or see the README for how to get them.")
    if len(out["domain"]) > 40:
        raise Problem("That domain is too long for the DNS tunnel. Pick one of at most 40 characters.")
    return out


# --- looking at a server ---

LOOK = r"""
import glob, json, os, platform, re, shutil, subprocess
def sh(c): return subprocess.run(c, shell=True, capture_output=True, text=True).stdout.strip()
rel = dict(l.rstrip().split("=", 1) for l in open("/etc/os-release") if "=" in l)
ports = []
for l in sh("ss -H -lntup").splitlines():
    p = l.split()
    host, _, port = p[4].rpartition(":")
    who = re.search(r'\(\("([^"]+)"', l)
    if not host.startswith(("127.", "[::1]")) and "%" not in host:
        ports.append([p[0], int(port), who.group(1) if who else "?"])
print(json.dumps({"os": rel.get("PRETTY_NAME", "?").strip('"'), "id": rel.get("ID", "").strip('"'), "like": rel.get("ID_LIKE", "").strip('"'),
  "arch": platform.machine(), "systemd": os.path.isdir("/run/systemd/system"), "cpus": os.cpu_count(),
  "mem": int(re.search(r"MemTotal:\s+(\d+)", open("/proc/meminfo").read()).group(1)) // 1024, "disk": shutil.disk_usage("/").free >> 20,
  "ips": sh("ip -o -4 addr show scope global | awk '{print $4}' | cut -d/ -f1").split(), "ports": ports,
  "room": os.path.exists("/opt/room/installed"), "xui": os.path.exists("/usr/local/x-ui/x-ui"),
  "ours_xui": os.path.exists("/opt/room/installed-xui"), "ssh": int((os.environ.get("SSH_CONNECTION") or "0 0 0 22").split()[3])}))
"""


def look(setup, srv):
    """What is on the server, and what stands in the way. Changes nothing (except python3, if it is missing)."""
    code, _ = ssh(setup, srv, "command -v python3 >/dev/null", check=False)
    if code:
        ssh(setup, srv, "export DEBIAN_FRONTEND=noninteractive; command -v apt-get >/dev/null || { echo 'Only Ubuntu and Debian are supported.' >&2; exit 1; }; apt-get update -qq >/dev/null; apt-get install -y -qq python3 >/dev/null")
    _, out = ssh(setup, srv, LOOK, py=True, timeout=60)
    f = json.loads(out.splitlines()[-1])
    stop, note = [], []
    if f["id"] not in ("ubuntu", "debian") and "debian" not in f["like"]:
        stop.append("It runs %s. Only Ubuntu and Debian are supported." % f["os"])
    if f["arch"] != "x86_64":
        stop.append("Its processor type is %s. Only ordinary 64-bit Intel and AMD servers are supported." % f["arch"])
    if not f["systemd"]:
        stop.append("It has no systemd, so programs can't be kept running. Pick a normal virtual server, not a container.")
    if f["mem"] < 400:
        stop.append("It has only %d MB of memory. It needs at least 512 MB." % f["mem"])
    if f["disk"] < 1500:
        stop.append("It has only %d MB of free disk space. It needs 1.5 GB." % f["disk"])
    if srv["ip"] not in f["ips"]:
        stop.append("The server doesn't hold %s itself, it has %s. Servers behind a shared or translated address aren't supported yet." % (srv["ip"], ", ".join(f["ips"]) or "none"))
    if f["xui"] and not f["ours_xui"]:
        stop.append("3x-ui is already installed there by someone else. Use an empty server, so its accounts stay safe.")
    need = {("tcp", 443)} | ({("tcp", ACCOUNTS)} | ({("udp", 53), ("tcp", ASYM)} if srv["domain"] else set()) if srv["kind"] == "exit" else {("tcp", p) for p in ONLY.values()})
    if not f["room"]:
        for proto, port, who in f["ports"]:
            if (proto, port) in need:
                stop.append("Another program (%s) is using port %d. Stop that program and check again%s." % (who, port, ", or leave the domain empty" if port == 53 else ""))
    mine = need | {("tcp", PANEL), ("tcp", 2096)}
    keep = sorted({(p, n, w) for p, n, w in f["ports"] if (p, n) not in mine and n != f["ssh"] and w not in ("sshd", "systemd-resolve", "systemd-network", "dhclient", "xray", "xray-linux-amd", "asym", "dns-server", "dns-client", "x-ui", "systemd-timesyn", "chronyd")})
    if keep and not f["room"]:
        note.append("Other programs there stay reachable: " + ", ".join("%s on port %d" % (w, n) for _, n, w in keep))
    f.update(stop=stop, note=note, keep=[[p, n] for p, n, _ in keep])
    return f


def ask_dns(name, kind, server="1.1.1.1"):
    """A tiny DNS question; returns names (NS) or addresses (A)."""
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack(">HH", kind, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, (server, 53))
        d = s.recv(4096)
    except OSError:
        return []
    finally:
        s.close()

    def label(i):
        parts, end = [], None
        for _ in range(60):
            n = d[i]
            if n >= 192:
                end, i = end or i + 2, (n & 63) << 8 | d[i + 1]
            elif n:
                parts.append(d[i + 1:i + 1 + n].decode("ascii", "replace")); i += n + 1
            else:
                break
        return ".".join(parts), end or i + 1
    out = []
    try:
        _, i = label(12); i += 4
        for _ in range(sum(struct.unpack(">HH", d[6:10]))):
            _, i = label(i)
            t, _, _, n = struct.unpack(">HHIH", d[i:i + 10]); i += 10
            if t == kind:
                out.append(socket.inet_ntoa(d[i:i + 4]) if t == 1 else label(i)[0])
            i += n
    except (IndexError, struct.error):
        pass
    return out


def domain_ready(srv):
    """Does the world already ask this server about its domain?"""
    if not srv.get("domain"):
        return False
    ns = ask_dns(srv["domain"], 2) or []
    return any(srv["ip"] in ask_dns(n, 1) for n in ns[:4])


# --- the settings of each server, made from the setup ---

def unit(what, run, after="network-online.target", extra=""):
    return "[Unit]\nDescription=%s\nAfter=%s\nWants=network-online.target\n[Service]\n%s\nRestart=always\nRestartSec=3\nLimitNOFILE=65536\n%s[Install]\nWantedBy=multi-user.target\n" % (what, after, run, extra)


def asym_unit(role, conf):
    return unit("Asymmetric route (%s)" % role, "ExecStart=/opt/room/bin/asym %s /opt/room/%s" % (role, conf),
                extra="ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nNoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_RAW\n")


def phone_token(key):
    return hashlib.sha256(b"asym phone|" + key.encode()).hexdigest()


def entry_token(k, entry):
    return hashlib.sha256(("%s|%s" % (k["split"], entry["id"])).encode()).hexdigest()


def reality_out(k, address, port, user, tag="proxy"):
    return {"tag": tag, "protocol": "vless", "settings": {
        "address": address, "port": port, "id": user, "encryption": "none", "flow": "xtls-rprx-vision"},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "serverName": k["sni"], "fingerprint": "chrome", "publicKey": k["pub"], "shortId": k["sid"]}}}


def firewall(srv, allow):
    ssh_port = sorted({srv.get("port", 22), srv.get("ssh", 22)})
    keep = "".join("    %s dport %d accept\n" % (p, n) for p, n in srv.get("keep", []))
    return "table inet room\ndelete table inet room\ntable inet room {\n  chain input { type filter hook input priority -5; policy drop;\n" \
        "    ct state established,related accept\n    iif lo accept\n    meta l4proto { icmp, ipv6-icmp } accept\n    udp dport 68 accept\n    tcp dport { %s } accept\n%s%s  }\n}\n" % (
            ", ".join(map(str, ssh_port)), keep, "".join("    %s accept\n" % a for a in allow))


def exit_files(setup, srv):
    k, me = setup.d["keys"], srv["ip"]
    log = {"access": "none", "loglevel": "warning"}
    own = {"type": "field", "ip": ["127.0.0.1/32"], "port": str(ACCOUNTS), "outboundTag": "direct"}
    block = {"type": "field", "ip": PRIVATE + [me], "outboundTag": "block"}
    # Newer Xray refuses every inside address by itself, so the few that are meant to work are named here too.
    outs = lambda ok: [{"tag": "direct", "protocol": "freedom", "settings": {"firewall": [{"action": "allow", "ip": ok["ip"], "port": ok["port"]}]}},
                       {"tag": "block", "protocol": "blackhole"}]
    f = {"/opt/room/tunnel.json": json.dumps({"log": log, "inbounds": [{"listen": "0.0.0.0", "port": 443, "protocol": "vless",
            "settings": {"clients": [{"id": k["tunnel_id"], "flow": "xtls-rprx-vision"}], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                "dest": k["sni"] + ":443", "serverNames": [k["sni"]], "privateKey": k["priv"], "shortIds": [k["sid"]]}}}],
            "outbounds": outs(own), "routing": {"domainStrategy": "IPIfNonMatch", "rules": [own, block]}}, indent=1),
         "/etc/systemd/system/room-tunnel.service": unit("Entrance for the relay servers", "ExecStart=/opt/room/bin/xray run -config /opt/room/tunnel.json")}
    allow = ["tcp dport { 443, %d }" % ACCOUNTS]
    main = setup.main
    if main and main["id"] != srv["id"]:
        allow.append("ip saddr %s tcp dport %d" % (main["ip"], PANEL))
    if srv.get("domain"):
        allow += ["udp dport 53", "udp dport 1024-65535"]            # DNS questions; phones opening the way for downloads
        inside = {"type": "field", "ip": ["127.0.0.1/32", me + "/32"], "port": "443,%d,%d" % (ACCOUNTS, ASYM), "outboundTag": "direct"}
        f["/opt/room/dnsexit.json"] = json.dumps({"log": log, "inbounds": [{"listen": "127.0.0.1", "port": 1090, "protocol": "socks",
            "settings": {"auth": "password", "accounts": [{"user": "dns", "pass": k["socks"]}], "udp": True}}],
            "outbounds": outs(inside), "routing": {"domainStrategy": "IPIfNonMatch", "rules": [inside, block]}}, indent=1)
        f["/etc/systemd/system/room-dnsexit.service"] = unit("Way out for the DNS tunnel", "ExecStart=/opt/room/bin/xray run -config /opt/room/dnsexit.json")
        f["/opt/room/dns/encrypt_key.txt"] = k["dns"]
        f["/opt/room/dns/server_config.toml"] = read("dns-server.toml").replace("@DOMAIN@", srv["domain"]).replace("@IP@", me).replace("@PASS@", k["socks"])
        f["/etc/systemd/system/room-dns.service"] = unit("DNS tunnel server", "WorkingDirectory=/opt/room/dns\nExecStart=/opt/room/bin/dns-server -config server_config.toml", "network-online.target room-dnsexit.service")
        # Phones may send these uploads through a relay server, which passes them on over whichever exit is quickest.
        others = [x["ip"] for x in setup.exits if x["ip"] != me]
        if others:
            allow.append("ip saddr { %s } tcp dport %d" % (", ".join(others), ASYM))
        clients = [{"name": "entry-" + e["id"], "token": entry_token(k, e), "target": "127.0.0.1:443", "dest": e["ip"], "helper": True, "max_mbit": 150} for e in setup.entries]
        clients.append({"name": "phone", "token": phone_token(k["dns"]), "target": "127.0.0.1:%d" % ACCOUNTS, "max_mbit": 60})
        f["/opt/room/asym.json"] = json.dumps({"tcp": "%s:%d" % (me, ASYM), "ip": me, "addresses": "/opt/room/addresses", "disguise": "/opt/room/disguise", "allow": [me, *others], "clients": clients}, indent=1)
        f["/opt/room/addresses"] = f["/opt/room/disguise"] = "\n"
        f["/etc/systemd/system/room-asym.service"] = asym_unit("exit", "asym.json")
    f["/opt/room/firewall.nft"] = firewall(srv, allow)
    return f


def entry_routes(setup):
    """Every route a relay server has, best first: [(tag, kind, exit, None, test port)]."""
    out = []
    for n, x in enumerate(setup.exits):
        for kind in ROUTES:
            if kind == "direct" or x.get("domain"):
                out.append(("%s-%s" % (kind, x["id"]), kind, x, None, 1100 + n * 3 + ROUTES.index(kind)))
    return out


def entry_files(setup, srv):
    k, f, outs, ins, rules = setup.d["keys"], {}, [], [], []
    routes = entry_routes(setup)
    for tag, kind, x, _, port in routes:
        n = setup.exits.index(x)
        if kind == "direct":
            outs.append(reality_out(k, x["ip"], 443, k["tunnel_id"], tag))
        elif kind == "asym":
            outs.append(reality_out(k, "127.0.0.1", 18200 + n, k["tunnel_id"], tag))
            f["/opt/room/asym-%s.json" % x["id"]] = json.dumps({"listen": "127.0.0.1:%d" % (18200 + n), "proxy": "127.0.0.1:%d" % (18100 + n),
                "exit": "%s:%d" % (x["ip"], ASYM), "token": entry_token(k, srv), "helper": phone_token(k["dns"])}, indent=1)
            f["/etc/systemd/system/room-asym-%s.service" % x["id"]] = asym_unit("client", "asym-%s.json" % x["id"])
        else:
            # The DNS tunnel carries traffic to public addresses only, so what phones send goes to the exit's
            # own entrance, inside our encrypted tunnel, with DNS underneath.
            o = reality_out(k, x["ip"], 443, k["tunnel_id"], tag)
            o["streamSettings"]["sockopt"] = {"dialerProxy": "wire-" + x["id"]}
            outs.append(o)
            outs.append({"tag": "wire-" + x["id"], "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 18100 + n}})
            d = "/opt/room/dns-" + x["id"]
            f[d + "/client_config.toml"] = read("dns-client.toml").replace("@DOMAIN@", x["domain"]).replace("@KEY@", k["dns"]).replace("@PORT@", str(18100 + n))
            f["/etc/systemd/system/room-dns-%s.service" % x["id"]] = unit("DNS tunnel to %s" % x["name"],
                "WorkingDirectory=%s\nExecStartPre=/bin/cp /opt/room/resolvers-%s.txt %s/client_resolvers.txt\nExecStart=/opt/room/bin/dns-client -config %s/client_config.toml -resolvers %s/client_resolvers.txt" % (d, x["id"], d, d, d),
                extra="Nice=5\nCPUQuota=60%\n")
        ins.append({"tag": "test-" + tag, "listen": "127.0.0.1", "port": port, "protocol": "socks"})
        rules.append({"type": "field", "inboundTag": ["test-" + tag], "outboundTag": tag})
    door = lambda tag, port: {"tag": tag, "listen": "0.0.0.0", "port": port, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1", "port": ACCOUNTS, "network": "tcp"}}
    on = [r for r in routes if "%s-%s" % (srv["id"], r[0]) not in setup.d["off"]] or routes
    # Direct first, then asymmetric, then DNS; within a kind the one that answers fastest. Xray's own
    # "leastLoad" can't do this: it goes by how steady the answers are and then sometimes prefers DNS.
    pick = lambda tag, some, other: {"tag": tag, "selector": [r[0] for r in some], "fallbackTag": other, "strategy": {"type": "leastPing"}}
    bal = []
    if on:
        ins.append(door("entry", 443))
        kinds = [kind for kind in ROUTES if any(r[1] == kind for r in on)]
        for n, kind in enumerate(kinds):
            into = "entry" if n == 0 else "next-" + kind
            other = "next-" + kinds[n + 1] if n + 1 < len(kinds) else on[0][0]
            if n:                    # leads back in, to the choice between the routes of this kind
                outs.append({"tag": into, "protocol": "loopback", "settings": {"inboundTag": into}})
            bal.append(pick("best-" + kind, [r for r in on if r[1] == kind], other))
            rules.append({"type": "field", "inboundTag": [into], "balancerTag": "best-" + kind})
        for kind, port in ONLY.items():
            some = [r for r in on if r[1] == kind]
            if some:
                ins.append(door("only-" + kind, port))
                bal.append(pick("any-" + kind, some, some[0][0]))
                rules.append({"type": "field", "inboundTag": ["only-" + kind], "balancerTag": "any-" + kind})
    conf = {"log": {"access": "none", "loglevel": "warning"}, "inbounds": ins, "outbounds": outs or [{"protocol": "blackhole"}], "routing": {"rules": rules, "balancers": bal}}
    if routes:
        conf["burstObservatory"] = {"subjectSelector": [r[0] for r in routes], "pingConfig": {
            "destination": "https://www.gstatic.com/generate_204", "interval": "10s", "timeout": "5s", "sampling": 2}}
    f["/opt/room/entry.json"] = json.dumps(conf, indent=1)
    f["/etc/systemd/system/room-entry.service"] = unit("Entrance for phones", "ExecStart=/opt/room/bin/xray run -config /opt/room/entry.json")
    back = "ip saddr { %s }" % ", ".join(x["ip"] for x in setup.exits) if setup.exits else None
    f["/opt/room/firewall.nft"] = firewall(srv, ["tcp dport { %s }" % ", ".join(map(str, [443, *ONLY.values()]))] + ([back] if back else []))
    return f


# --- putting settings on a server: only what changed, tested, and put back when a program doesn't start ---

APPLY = r"""
import io, json, os, subprocess, sys, tarfile, time
def run(*c): return subprocess.run(c, capture_output=True, text=True)
os.umask(0o077)
new = {m.name: tarfile.open("/opt/room/incoming.tgz").extractfile(m).read() for m in tarfile.open("/opt/room/incoming.tgz")}
os.remove("/opt/room/incoming.tgz")
UNITS = "/etc/systemd/system/"
old = {}
def cur(p):
    try: return open(p, "rb").read()
    except FileNotFoundError: return None
have = [UNITS + u for u in os.listdir(UNITS) if u.startswith("room-") and u.endswith(".service") and u != "room-firewall.service"]
gone = [u for u in have if u not in new]
changed = [p for p in new if cur(p) != new[p]]
def users(p):  # services that read this file
    return [u for u in new if u.startswith(UNITS) and (u == p or p.encode() in new[u] or (os.path.dirname(p) != "/opt/room" and os.path.dirname(p).encode() + b"\n" in new[u]))]
restart = sorted({u for p in changed for u in users(p)})
def write(files):
    for p, d in files.items():
        if d is None:
            if os.path.exists(p): os.remove(p)
            continue
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p + ".new", "wb") as f: f.write(d)
        if p.startswith(UNITS): os.chmod(p + ".new", 0o644)
        os.replace(p + ".new", p)
for p in changed + gone: old[p] = cur(p)
for u in gone: run("systemctl", "disable", "--now", os.path.basename(u))
write({p: new[p] for p in changed}); write({u: None for u in gone})
bad = ""
for p in changed:
    if p.endswith(("tunnel.json", "dnsexit.json", "entry.json")):
        r = run("/opt/room/bin/xray", "run", "-test", "-config", p)
        if r.returncode: bad = "Xray refuses its settings: " + (r.stdout + r.stderr).strip().splitlines()[-1][:300]
def start(units):
    run("systemctl", "daemon-reload")
    for u in units:
        run("systemctl", "enable", os.path.basename(u)); run("systemctl", "restart", os.path.basename(u))
if not bad:
    start(restart); time.sleep(4 if restart else 0)
    for u in restart:
        n = os.path.basename(u)
        r = run("systemctl", "show", n, "-p", "ActiveState,NRestarts", "--value").stdout.split()
        if r[0:1] != ["0"] and "active" not in r or any(x.isdigit() and int(x) > 0 for x in r):
            bad = n + " does not stay running: " + run("journalctl", "-u", n, "-n", "4", "-o", "cat", "--no-pager").stdout.strip()[-300:]
if bad:
    fresh = [u for u in restart if old[u] is None] if all(u in old for u in restart) else [u for u in restart if u in old and old[u] is None]
    for u in fresh: run("systemctl", "disable", "--now", os.path.basename(u))
    write(old); start([u for u in restart + gone if u not in fresh])
    sys.exit(bad)
import re, shutil
for n in os.listdir("/opt/room"):        # settings of routes to a server that is no longer in the setup hold keys
    p = "/opt/room/" + n
    if re.fullmatch(r"(dns|asym|resolvers)-[0-9a-f]{4}(\.json|\.txt)?", n) and not any(n.split("-")[1][:4] in q for q in new):
        shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
print(json.dumps({"changed": len(changed), "restarted": [os.path.basename(u) for u in restart]}))
"""


def apply(setup, srv):
    files = (exit_files if srv["kind"] == "exit" else entry_files)(setup, srv)
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for p, d in files.items():
            i, d = tarfile.TarInfo(p), d.encode()
            i.size = len(d)
            t.addfile(i, io.BytesIO(d))
    ssh(setup, srv, "umask 077; mkdir -p /opt/room; cat > /opt/room/incoming.tgz", stdin=out.getvalue())
    _, o = ssh(setup, srv, APPLY, py=True)
    return json.loads(o.splitlines()[-1])


def send_programs(setup, srv, names):
    want = json.loads(read("sha256.json"))
    _, have = ssh(setup, srv, "umask 077; mkdir -p /opt/room/bin; cd /opt/room/bin; sha256sum * 2>/dev/null || true")
    have = {l.split()[1].lstrip("*"): l.split()[0] for l in have.splitlines()}
    for n in names:
        if have.get(n) == want[n]:
            continue
        with open(os.path.join(FILES, n + ".gz"), "rb") as f:
            gz = f.read()
        if hashlib.sha256(gzip.decompress(gz)).hexdigest() != want[n]:
            raise Problem("The dashboard's own copy of %s is damaged. Install the dashboard again." % n)
        ssh(setup, srv, "set -e; umask 077; cd /opt/room/bin; gunzip -c > %s.new; echo '%s  %s.new' | sha256sum -c - >/dev/null; chmod 755 %s.new; [ ! -e %s ] || cp -p %s %s.old; mv %s.new %s" % (n, want[n], n, n, n, n, n, n, n), stdin=gz, timeout=900)


RENEW = r"""
# Services that still run the program from before an update. If the new one doesn't work, the old one comes back.
cd /opt/room/bin; L=""; bad=""
for u in $(systemctl list-units --type=service --state=running --no-legend 'room-*' | grep -o 'room-[^ ]*\.service'); do
  case "$(readlink /proc/$(systemctl show $u -p MainPID --value)/exe)" in *"(deleted)") L="$L $u";; esac
done
if [ -n "$L" ]; then
  for f in tunnel.json dnsexit.json entry.json; do [ ! -e /opt/room/$f ] || ./xray run -test -config /opt/room/$f >/dev/null 2>&1 || bad="$bad $f"; done
  if [ -z "$bad" ]; then
    systemctl restart $L || true; sleep 5
    for u in $L; do [ "$(systemctl show $u -p ActiveState --value) $(systemctl show $u -p NRestarts --value)" = "active 0" ] || bad="$bad $u"; done
  fi
  if [ -n "$bad" ]; then
    for o in *.old; do [ ! -e $o ] || mv $o ${o%.old}; done
    systemctl restart $L || true; echo "The updated programs don't work here ($bad), so the ones from before were put back." >&2; exit 1
  fi
fi
rm -f *.old
"""

BASICS = r"""
export DEBIAN_FRONTEND=noninteractive
need=""; for c in %s; do command -v ${c%%:*} >/dev/null || need="$need ${c#*:}"; done
[ -z "$need" ] || { apt-get update -qq >/dev/null 2>&1 || true; apt-get install -y -qq $need >/dev/null 2>&1 || { echo "The server could not install$need. Check that its system updates work, then try again." >&2; exit 1; }; }
printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/99-room.conf
modprobe tcp_bbr 2>/dev/null || true; sysctl -q -p /etc/sysctl.d/99-room.conf 2>/dev/null || true
"""

FIREWALL = r"""
cat > /etc/systemd/system/room-firewall.service <<'U'
[Unit]
Description=Only the needed ports are open
Before=network-pre.target x-ui.service
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/env nft -f /opt/room/firewall.nft
ExecStop=-/usr/bin/env nft delete table inet room
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload
nft -c -f /opt/room/firewall.nft
systemctl stop room-undo.timer 2>/dev/null || true; systemctl reset-failed room-undo.service 2>/dev/null || true
systemd-run -q --unit=room-undo --on-active=60 /bin/sh -c 'systemctl disable --now room-firewall; nft delete table inet room'
systemctl enable -q room-firewall; systemctl restart room-firewall
"""


def close_ports(setup, srv):
    """If the dashboard can't sign in again afterwards, the server opens itself after a minute."""
    ssh(setup, srv, FIREWALL)
    try:
        ssh(setup, srv, "systemctl stop room-undo.timer; nft list table inet room >/dev/null", timeout=30)
    except Problem:
        time.sleep(62)
        raise Problem("After closing the unused ports the dashboard could not sign in any more, so they were opened again.")


# --- 3x-ui ---

XUI_INSTALL = r"""
umask 077; X=/usr/local/x-ui/x-ui
now() { echo "v$($X -v 2>/dev/null | head -1 | tr -d v)"; }
if [ ! -x $X ] || { [ -e /opt/room/installed-xui ] && [ "$(now)" != "%(ver)s" ]; }; then
  mkdir -p /opt/room/x-ui-install; cd /opt/room/x-ui-install; mv /opt/room/x-ui.sh install.sh
  if [ -x $X ]; then             # an update: keep a copy of the accounts and of the panel's sign-in
    python3 -c 'import sqlite3, sys; a = sqlite3.connect(sys.argv[1]); b = sqlite3.connect(sys.argv[2]); a.backup(b)' /etc/x-ui/x-ui.db "/opt/room/x-ui-$(now).db"
    cp -p /etc/x-ui/install-result.env env.before
  fi
  touch /opt/room/installed-xui
  XUI_NONINTERACTIVE=1 XUI_PANEL_PORT=%(port)d XUI_SSL_MODE=none bash install.sh %(ver)s > install.log 2>&1 </dev/null || { echo "3x-ui could not be installed: $(tail -2 install.log)" >&2; exit 1; }
  if [ -e env.before ]; then mv env.before /etc/x-ui/install-result.env; fi
fi
rm -f /opt/room/x-ui.sh; chmod 600 /etc/x-ui/install-result.env
[ "$(now)" = "%(ver)s" ] || { echo "Another 3x-ui version is on this server." >&2; exit 1; }
[ "%(main)s" = yes ] && L=127.0.0.1 || L=%(ip)s
C=0
if [ "%(main)s" != yes ]; then
  mkdir -p /etc/x-ui/cert; cd /etc/x-ui/cert
  if ! openssl x509 -in node.crt -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:%(ip)s$"; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -keyout node.key -out node.crt -subj "/CN=node" -addext "subjectAltName=IP:%(ip)s" 2>/dev/null; C=1
  fi
  $X setting -getCert 2>/dev/null | grep -q /etc/x-ui/cert/node.crt || { $X setting -webCert /etc/x-ui/cert/node.crt -webCertKey /etc/x-ui/cert/node.key >/dev/null; C=1; }
fi
$X setting -getListen 2>/dev/null | grep -qw "$L" || { $X setting -listenIP $L >/dev/null; C=1; }
systemctl enable -q x-ui; [ $C = 1 ] && systemctl restart x-ui; systemctl is-active -q x-ui || systemctl restart x-ui
[ "%(main)s" = yes ] && U=http://$L:%(port)d/ || U=https://$L:%(port)d/
for i in $(seq 1 30); do curl -sk -m 3 -o /dev/null $U && exit 0; sleep 1; done
echo "3x-ui was installed but does not answer." >&2; exit 1
"""

API = r"""
import json, ssl, sys, time, urllib.parse, urllib.request as r
A = json.loads(%(args)r)
env = dict(l.strip().split("=", 1) for l in open("/etc/x-ui/install-result.env") if "=" in l)
g = lambda k: env[k].strip("\"'")
U = A["base"] + "/" + g("XUI_WEB_BASE_PATH").strip("/")
ctx = ssl._create_unverified_context()      # this machine talking to itself
def api(path, body=None, form=None):
    data = json.dumps(body).encode() if body is not None else urllib.parse.urlencode(form).encode() if form is not None else None
    h = {"Authorization": "Bearer " + g("XUI_API_TOKEN")}
    if body is not None: h["Content-Type"] = "application/json"
    try: return json.load(r.urlopen(r.Request(U + path, data=data, headers=h), timeout=40, context=ctx))
    except r.HTTPError as e: return {"success": False, "msg": "http %%d %%s" %% (e.code, e.read().decode(errors="replace")[:200])}
def must(a, what):
    if not a.get("success"): sys.exit("3x-ui refused to %%s: %%s" %% (what, a.get("msg")))
    return a.get("obj")
def clients():
    c = must(api("/panel/api/clients/list"), "list accounts") or []
    return c if isinstance(c, list) else c.get("clients") or c.get("items") or []
def inbounds(): return must(api("/panel/api/inbounds/list"), "list entrances") or []
"""

# People must not reach the server itself (its panel, its other programs) through their own account.
FENCE = API + r"""
o = must(api("/panel/api/xray/", form={}), "show its routing")
o = json.loads(o) if isinstance(o, str) else o
t = o["xraySetting"]; t = json.loads(t) if isinstance(t, str) else t
blocked = next(x["tag"] for x in t["outbounds"] if x.get("protocol") == "blackhole")
rule = {"type": "field", "ip": A["fence"], "outboundTag": blocked}
rules, was = t["routing"]["rules"], json.dumps(t)
if rule not in rules:
    rules.insert(1 if rules and rules[0].get("inboundTag") == ["api"] else 0, rule)
# One exception: uploads of the asymmetric route that came through a relay server. The program there asks for its own secret.
t["outbounds"] = [x for x in t["outbounds"] if x.get("tag") != "asym-up"]
rules[:] = [x for x in rules if x.get("outboundTag") != "asym-up"]
if A["up"]:
    ip, port = A["up"]
    t["outbounds"].append({"tag": "asym-up", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [ip], "port": str(port)}, {"action": "block"}]}})
    rules.insert(rules.index(rule), {"type": "field", "network": "tcp", "ip": [ip], "port": str(port), "outboundTag": "asym-up"})
if json.dumps(t) != was:
    must(api("/panel/api/xray/update", form={"xraySetting": json.dumps(t, indent=2)}), "change its routing")
print("OK")
"""

JOIN = API + r"""
import uuid, secrets
nid = None
if A.get("node"):
    N = A["node"]
    find = lambda: next((x for x in must(api("/panel/api/nodes/list"), "list servers") or [] if x["address"] == N["address"]), None)
    n = find()
    # Always: the server made a new token just now, and the one saved here stopped working.
    began = time.time()
    must(api("/panel/api/nodes/update/%%d" %% n["id"], N) if n else api("/panel/api/nodes/add", N), "add the server")
    for i in range(30):
        n = find()
        if n and n["status"] == "online" and (n.get("lastHeartbeat") or 0) > began: break
        time.sleep(2)
    else: sys.exit("The main 3x-ui can't reach the new server: " + str((n or {}).get("lastError") or "no answer")[:150])
    nid = n["id"]
mine = [i for i in inbounds() if (i.get("nodeId") or None) == nid and i["port"] == A["inbound"]["port"]]
if not mine:
    must(api("/panel/api/inbounds/add", dict(A["inbound"], **({"nodeId": nid} if nid else {}))), "add the entrance")
ids = [i["id"] for i in inbounds() if i["port"] == A["inbound"]["port"]]
if not any(c["email"] == A["tester"] for c in clients()):
    must(api("/panel/api/clients/add", {"client": {"email": A["tester"], "id": A["tester_id"], "subId": secrets.token_hex(8), "enable": True,
        "flow": "xtls-rprx-vision", "limitIp": 0, "totalGB": 0, "expiryTime": 0}, "inboundIds": ids}), "add the test account")
for c in clients():
    miss = sorted(set(ids) - set(c.get("inboundIds") or []))
    if miss: must(api("/panel/api/clients/" + r.quote(c["email"], safe="") + "/attach", {"inboundIds": miss}), "copy an account")
print(len(clients()))
"""

LEAVE = API + r"""
n = next((x for x in must(api("/panel/api/nodes/list"), "list servers") or [] if x["address"] == A["address"]), None)
if n:
    for i in inbounds():
        if i.get("nodeId") == n["id"]: api("/panel/api/inbounds/del/%%d" %% i["id"], {})
    api("/panel/api/nodes/del/%%d" %% n["id"], {})
print("OK")
"""

PEOPLE = API + r"""
print(json.dumps(clients()))
"""

NEW_PERSON = API + r"""
import secrets
if any(c["email"].lower() == A["email"].lower() for c in clients()): sys.exit("There is already someone with that name.")
ids = [i["id"] for i in inbounds() if i["port"] == A["port"]]
must(api("/panel/api/clients/add", {"client": {"email": A["email"], "id": A["id"], "subId": secrets.token_hex(8), "enable": True, "flow": "xtls-rprx-vision",
    "limitIp": 0, "totalGB": A["bytes"], "expiryTime": 0, "trafficReset": "monthly", "trafficResetDay": 1}, "inboundIds": ids}), "add the account")
print("OK")
"""


def xui(setup, srv, script, **args):
    args["base"] = "http://127.0.0.1:%d" % PANEL if srv.get("main") else "https://%s:%d" % (srv["ip"], PANEL)
    return ssh(setup, srv, script % {"args": json.dumps(args)}, py=True)[1]


def install_xui(setup, srv):
    body = open(os.path.join(FILES, "install-3x-ui.sh"), "rb").read()
    if hashlib.sha256(body).hexdigest() != json.loads(read("sha256.json"))["install-3x-ui.sh"]:
        raise Problem("The dashboard's own copy of the 3x-ui installer is damaged. Install the dashboard again.")
    ssh(setup, srv, "umask 077; cat > /opt/room/x-ui.sh", stdin=body)
    ssh(setup, srv, XUI_INSTALL % {"port": PANEL, "ver": XUI, "ip": srv["ip"], "main": "yes" if srv.get("main") else "no"}, timeout=900)
    xui(setup, srv, FENCE, fence=PRIVATE + [srv["ip"]], up=[srv["ip"], ASYM] if srv.get("domain") else None)


def join_xui(setup, srv):
    k, node = setup.d["keys"], None
    inbound = {"enable": True, "remark": srv["name"], "listen": "", "port": ACCOUNTS, "protocol": "vless", "expiryTime": 0, "total": 0,
               "settings": {"clients": [], "decryption": "none"},
               "streamSettings": {"network": "tcp", "security": "reality", "tcpSettings": {"header": {"type": "none"}}, "realitySettings": {
                   "show": False, "dest": k["sni"] + ":443", "target": k["sni"] + ":443", "xver": 0, "serverNames": [k["sni"]], "privateKey": k["priv"], "shortIds": [k["sid"]],
                   "settings": {"publicKey": k["pub"], "fingerprint": "chrome", "serverName": "", "spiderX": "/"}}},
               "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}}
    if not srv.get("main"):
        _, out = ssh(setup, srv, """. /etc/x-ui/install-result.env; echo "$XUI_WEB_BASE_PATH"
openssl x509 -in /etc/x-ui/cert/node.crt -outform der | sha256sum | cut -c1-64
/usr/local/x-ui/x-ui setting -getApiToken -tokenName dashboard-main -tokenScope node-sync 2>&1 | awk '/^apiToken:/ {print $2}'""")
        base, pin, token = out.split()
        node = {"name": srv["name"], "remark": "", "scheme": "https", "address": srv["ip"], "port": PANEL, "basePath": "/" + base.strip("/") + "/",
                "apiToken": token, "clearApiToken": False, "enable": True, "allowPrivateAddress": ipaddress.ip_address(srv["ip"]).is_private,
                "tlsVerifyMode": "pin", "pinnedCertSha256": pin, "inboundSyncMode": "all"}
    k.setdefault("tester", str(uuid.uuid4()))
    return xui(setup, setup.main, JOIN, node=node, inbound=inbound, tester=TESTER, tester_id=k["tester"])


# --- keys that need a server to be made ---

def first_keys(setup, srv):
    k = setup.d["keys"]
    if "priv" not in k:
        _, out = ssh(setup, srv, "/opt/room/bin/xray x25519 | awk -F': *' '{print $2}'")
        k["priv"], k["pub"] = out.split()[:2]
    if "sni" not in k:       # the ordinary website the servers look like; it must speak modern TLS from here
        names = random.sample(COVER, len(COVER))
        _, out = ssh(setup, srv, "for h in %s; do timeout 6 openssl s_client -connect $h:443 -servername $h -tls1_3 -alpn h2 </dev/null 2>/dev/null | grep -q 'ALPN protocol: h2' && { echo $h; break; }; done; true" % " ".join(names))
        if not out:
            raise Problem("The server can't reach ordinary websites. Check its internet connection.")
        k["sni"] = out.split()[0]
    setup.save()


# --- DNS resolvers, on relay servers ---

SCAN = r"""
import os, random, select, socket, string, struct, subprocess, sys, time
exit_id, domain = sys.argv[1:3]
ips = [l.strip() for l in open("/opt/room/candidates.txt") if l.strip()]
out = "/opt/room/resolvers-%s.txt" % exit_id
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setblocking(False)
sent, hits, took = {}, {}, {}
def ask(ip):
    tag = "zq%08x" % random.getrandbits(32)
    n = tag + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(30)) + "." + domain
    m = struct.pack(">HHHHHH", random.randrange(65536), 0x100, 1, 0, 0, 1) + b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0" + struct.pack(">HH", 16, 1) + b"\0" + struct.pack(">HHIH", 41, 1232, 0, 0)
    sent[tag] = (ip, time.time())
    try: s.sendto(m, (ip, 53))
    except OSError: pass
def hear():
    while select.select([s], [], [], 0)[0]:
        try: d, a = s.recvfrom(4096)
        except OSError: return
        tag = d[13:23].decode("ascii", "replace").lower() if len(d) > 23 else ""
        if tag in sent and sent[tag][0] == a[0] and d[2] & 0x80 and d[3] & 15 == 0:
            hits[a[0]] = hits.get(a[0], 0) + 1; took[a[0]] = took.get(a[0], 0) + time.time() - sent.pop(tag)[1]
for turn in range(3):
    for i, ip in enumerate(ips if turn == 0 else list(hits)):
        ask(ip)
        if i % 4 == 3: time.sleep(0.01); hear()
    end = time.time() + 4
    while time.time() < end: hear(); time.sleep(0.05)
good = sorted((ip for ip in hits if hits[ip] >= 2), key=lambda ip: (-hits[ip], took[ip] / hits[ip]))
try: cur = [l.strip() for l in open(out) if l.strip()]
except OSError: cur = []
still = sum(ip in good for ip in cur)
if good and still < 0.7 * len(cur or [1]) and (len(good) >= 5 or not still):  # a few that work beat a list where none does
    open(out + ".new", "w").write("\n".join(good[:50]) + "\n"); os.replace(out + ".new", out)
    subprocess.run(["systemctl", "try-restart", "room-dns-" + exit_id])
elif not cur: open(out, "w").write("\n".join(ips[:50]) + "\n")
print(len(good))
"""


def resolvers(setup, srv):
    """Which DNS servers, asked from the relay server, carry each domain; looked at again every night."""
    names, found = os.environ.get("ROOM_RESOLVERS"), {}
    lst = "\n".join(names.split(",")) if names else read("resolvers.txt") if DNS_WAYS else ""
    ssh(setup, srv, "umask 077; cat > /opt/room/candidates.txt", stdin=lst.encode())
    ssh(setup, srv, "umask 077; cat > /opt/room/scan.py", stdin=SCAN.encode())
    for x in setup.exits:
        if x.get("domain"):
            _, out = ssh(setup, srv, "python3 -I /opt/room/scan.py %s %s" % (x["id"], x["domain"]))
            found[x["name"]] = int(out.split()[-1])
    lines = "".join("ExecStart=/usr/bin/python3 -I /opt/room/scan.py %s %s\n" % (x["id"], x["domain"]) for x in setup.exits if x.get("domain"))
    if lines:
        ssh(setup, srv, "cat > /etc/systemd/system/room-resolvers.service <<'U'\n[Unit]\nDescription=Look for good DNS resolvers\n[Service]\nType=oneshot\n%sU\n" % lines
            + "cat > /etc/systemd/system/room-resolvers.timer <<'U'\n[Unit]\nDescription=Look for good DNS resolvers every night\n[Timer]\nOnCalendar=*-*-* 01:00\nRandomizedDelaySec=3600\n[Install]\nWantedBy=timers.target\nU\n"
            + "systemctl daemon-reload; systemctl enable -q --now room-resolvers.timer")
    return found


# --- testing ---

PROBE = r"""
import json, os, socket, ssl, struct, subprocess, sys, tempfile, threading, time
A = json.loads(%(args)r)
if not all(os.path.exists(r[0]) for r in A["run"]): print("{}"); sys.exit()     # installed before this test existed; "Repair" brings the program
def get(port, host, path, limit):
    s = socket.create_connection(("127.0.0.1", port), 5); s.settimeout(limit)
    s.sendall(b"\5\1\0"); s.recv(2)
    s.sendall(b"\5\1\0\3" + bytes([len(host)]) + host.encode() + struct.pack(">H", 443))
    if s.recv(10)[1:2] != b"\0": raise OSError("refused")
    t = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    t.sendall(("GET %%s HTTP/1.1\r\nHost: %%s\r\nConnection: close\r\n\r\n" %% (path, host)).encode())
    d = b""
    while b"\r\n\r\n" not in d and len(d) < 4096:
        x = t.recv(4096)
        if not x: break
        d += x
    return d.decode(errors="replace")
res = {}
def test(name, port):
    begin = time.time()
    for n in range(A["tries"]):
        if n and time.time() - begin > 30: break
        t = time.time()
        try:
            if " 204 " in get(port, "www.gstatic.com", "/generate_204", 10).split("\r\n")[0]:
                res[name] = round(time.time() - t, 2); return
        except Exception: pass
        time.sleep(3)
    res[name] = None
p, helpers, tmp = None, [], tempfile.TemporaryDirectory(dir="/opt/room")
for name, text in A["files"].items(): open(os.path.join(tmp.name, name), "w").write(text)
for r in A["run"]: helpers.append(subprocess.Popen([x.replace("@TMP@", tmp.name) for x in r], cwd=tmp.name, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
ports, first = dict(A["ports"]), A["first"]
if A["links"]:
    c = {"log": {"loglevel": "none"}, "inbounds": [], "outbounds": A["wires"], "routing": {"rules": []}}
    for i, (name, out) in enumerate(A["links"].items()):
        ports[name] = first + i
        c["inbounds"].append({"tag": "i%%d" %% i, "listen": "127.0.0.1", "port": first + i, "protocol": "socks"})
        c["outbounds"].append(dict(out, tag="o%%d" %% i)); c["routing"]["rules"].append({"type": "field", "inboundTag": ["i%%d" %% i], "outboundTag": "o%%d" %% i})
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); json.dump(c, f); f.close()
    p = subprocess.Popen(["/opt/room/bin/xray", "run", "-config", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1.5)
try:
    ts = [threading.Thread(target=test, args=x) for x in ports.items()]
    [t.start() for t in ts]; [t.join() for t in ts]
finally:
    for h in helpers: h.terminate(); h.wait()
    if p: p.terminate(); p.wait(); os.remove(f.name)
    tmp.cleanup()
print(json.dumps(res))
"""


def probe(setup, srv, ports=None, links=None, tries=2, files=None, run=(), wires=(), first=1190):
    args = {"ports": ports or {}, "links": links or {}, "tries": tries, "files": files or {}, "run": list(run), "wires": list(wires), "first": first}
    return json.loads(ssh(setup, srv, PROBE % {"args": json.dumps(args)}, py=True, timeout=200)[1].splitlines()[-1])


def own_side(setup, x):
    """What a phone does on the DNS and asymmetric routes, with the exit as its own DNS server: everything is proven except the way
    through other people's DNS servers. It runs on any server that has the programs, also on that exit itself."""
    k, me, n = setup.d["keys"], x["ip"], setup.exits.index(x)
    socks, local = 18150 + n, 18250 + n
    dns = reality_out(k, me, ACCOUNTS, k["tester"])
    dns["streamSettings"]["sockopt"] = {"dialerProxy": "wire"}
    return {"links": {"phone-dns-" + x["id"]: dns, "phone-asym-" + x["id"]: reality_out(k, "127.0.0.1", local, k["tester"])},
            "run": [["/opt/room/bin/dns-client", "-config", "@TMP@/dns.toml", "-resolvers", "@TMP@/resolvers.txt"], ["/opt/room/bin/asym", "client", "@TMP@/asym.json"]],
            "wires": [{"tag": "first", "protocol": "blackhole"}, {"tag": "wire", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": socks}}], "first": 1300 + 4 * n,
            "files": {"dns.toml": read("dns-client.toml").replace("@DOMAIN@", x["domain"]).replace("@KEY@", k["dns"]).replace("@PORT@", str(socks)), "resolvers.txt": me + "\n",
                      "asym.json": json.dumps({"listen": "127.0.0.1:%d" % local, "proxy": "127.0.0.1:%d" % socks, "exit": "%s:%d" % (me, ASYM), "token": phone_token(k["dns"]), "phone": True})}}


def test_all(setup, only=None, tries=2):
    """Every route, tried for real with the test account. Returns {route: seconds, or None when it fails}.
    phone-...  what a phone does, tried from a relay server if there is one, else from the server itself
    <entry>-.. what the relay server does; <entry>-people is a phone connecting through it"""
    k, res, jobs = setup.d["keys"], {}, []
    if not setup.exits:
        return {}
    look_from = setup.entries[0] if setup.entries else None

    def do(fn, *a, **kw):
        def go():
            try:
                res.update(fn(*a, **kw))
            except Problem:
                res.update({n: None for n in list(kw.get("ports") or {}) + list(kw.get("links") or {})})
        th = threading.Thread(target=go); th.start(); jobs.append(th)
    for x in setup.exits:
        do(probe, setup, look_from or x, links={"phone-direct-" + x["id"]: reality_out(k, x["ip"], ACCOUNTS, k["tester"])}, tries=tries)
        jobs[-1].join()          # they share ports when tried from one server
        if x.get("domain"):
            on = look_from or next((y for y in setup.exits if y is not x and y.get("domain") and y.get("ready")), x)
            do(probe, setup, on, **own_side(setup, x), tries=max(tries, 4))      # the tunnel takes some seconds to connect
    for e in setup.entries:
        do(probe, setup, e, ports={"%s-%s" % (e["id"], tag): port for tag, _, _, _, port in entry_routes(setup)}, tries=tries)
        do(probe, setup, setup.exits[0], links={e["id"] + "-people": reality_out(k, e["ip"], 443, k["tester"])}, tries=tries)
    [j.join() for j in jobs]
    setup.d["tests"].update({n: {"s": v, "t": int(time.time())} for n, v in res.items()})
    setup.save()
    return res


# --- undo, on a server that was empty before ---

UNDO = r"""
set +e
systemctl stop room-undo.timer 2>/dev/null
for u in $(cd /etc/systemd/system; ls room-*.service room-*.timer 2>/dev/null); do systemctl disable --now $u 2>/dev/null; rm -f /etc/systemd/system/$u; done
nft delete table inet room 2>/dev/null
if [ -e /opt/room/installed-xui ]; then
  systemctl disable --now x-ui 2>/dev/null
  rm -rf /usr/local/x-ui /etc/x-ui /usr/bin/x-ui /etc/systemd/system/x-ui.service /etc/systemd/system/x-ui.service.d /etc/default/x-ui /var/log/x-ui
fi
rm -rf /opt/room /etc/sysctl.d/99-room.conf
systemctl daemon-reload; systemctl reset-failed 2>/dev/null; true
"""


# --- the jobs people start ---

class Job:
    """A list of named steps. The browser reads .view() while it runs."""

    def __init__(self, title, steps, done, undo=None):
        self.id, self.title, self.steps, self.at = secrets.token_hex(6), title, steps, 0
        self.state, self.text, self.done, self.undo, self.result = "running", "", done, undo, None

    def view(self):
        return {"id": self.id, "title": self.title, "steps": [s[0] for s in self.steps], "at": self.at, "state": self.state, "text": self.text, "result": self.result}

    def run(self):
        try:
            for self.at, (_, fn) in enumerate(self.steps):
                fn()
            self.at = len(self.steps)
            self.text = self.done() or ""
            self.state = "done"
        except Exception as e:
            why = str(e) if isinstance(e, Problem) else "Something unexpected went wrong: %s: %s" % (type(e).__name__, e)
            back = ""
            if self.undo:
                self.state = "undoing"
                try:
                    back = self.undo() or ""
                except Exception as e2:
                    back = "Putting things back did not fully work: %s" % e2
            self.text, self.state = why + ("\n" + back if back else ""), "failed"


def install_job(setup, raw):
    srv = clean(raw)
    new = not any(s["ip"] == srv["ip"] for s in setup.d["servers"])
    if new:
        srv["id"] = secrets.token_hex(2)
        while any(s["id"] == srv["id"] for s in setup.d["servers"]):
            srv["id"] = secrets.token_hex(2)
        if any(s["name"].lower() == srv["name"].lower() for s in setup.d["servers"]):
            raise Problem("One of your servers already has that name.")
        if srv["domain"] and any(srv["domain"] == s.get("domain") for s in setup.exits):
            raise Problem("Another server already uses that domain. Each server needs its own.")
        if srv["kind"] == "exit" and not setup.main:
            srv["main"] = True
    else:
        srv = next(s for s in setup.d["servers"] if s["ip"] == srv["ip"])
    out, memo = srv["kind"] == "exit", {"started": False}

    def check():
        f = look(setup, srv)
        if f["stop"]:
            raise Problem("\n".join(f["stop"]))
        if new and f["room"]:
            raise Problem("This server already belongs to another setup. Reinstall it at your provider first.")
        srv["ssh"] = f["ssh"]
        if new:
            srv["keep"] = f["keep"]
        memo["started"] = new
        ssh(setup, srv, "umask 077; mkdir -p /opt/room")

    def basics():
        ssh(setup, srv, BASICS % ("nft:nftables curl:curl openssl:openssl tar:tar" if out else "nft:nftables"), timeout=600)

    def programs():
        send_programs(setup, srv, ["xray"] + ((["dns-server", "dns-client", "asym"] if srv["domain"] else []) if out else ["dns-client", "asym"] if DNS_WAYS else []))
        if out:
            first_keys(setup, srv)

    def register():
        if new and srv not in setup.d["servers"]:
            setup.d["servers"].append(srv)

    def settings():
        register()
        if not out:
            resolvers(setup, srv)
        apply(setup, srv)
        ssh(setup, srv, RENEW)

    def others():
        """The rest of the setup learns about this server."""
        for s in setup.d["servers"]:
            if s is not srv and (out or s["kind"] == "exit"):
                if s["kind"] == "entry":
                    resolvers(setup, s)
                apply(setup, s)
                ssh(setup, s, "nft -f /opt/room/firewall.nft")

    def test():
        tag = srv["id"]
        time.sleep(3)
        worked = {n for n, t in setup.d["tests"].items() if t["s"] is not None and n.endswith("-people")}
        r = test_all(setup, tries=4)
        must = [n for n in r if tag in n and ("direct" in n or "people" in n) or n in worked]
        bad = [n for n in must if r[n] is None]
        if bad and (out or setup.exits):
            raise Problem("Everything was installed, but no traffic gets through on: " + ", ".join(route_name(setup, n) for n in bad))
        memo["dns"] = [n for n in r if tag in n and ("-dns-" in n or "-asym-" in n) and r[n] is None]

    def done():
        ssh(setup, srv, "date -u +%F > /opt/room/installed")
        srv["ready"] = True              # without it the installation was cut short; "Repair" finishes it
        setup.log("%s was %s and tested" % (srv["name"], "installed" if new else "repaired"))
        setup.save()
        text = "Installed, and it passed every test." if new else "Checked and repaired. It passed every test."
        if srv.get("domain") and not domain_ready(srv):
            text = "Installed and working. The DNS routes start once %s points here: at the place where you bought it, create name servers ns1 and ns2 on the domain, both with the address %s, and make them its name servers." % (srv["domain"], srv["ip"])
        elif memo.get("dns"):
            text = "Installed and working, but these routes don't answer yet: " + ", ".join(route_name(setup, n) for n in memo["dns"]) + ". DNS routes can take a few minutes to connect. Test again later."
        return text

    def undo():
        if not memo["started"]:
            return "Nothing was changed." if new else "Each part that failed was put back."
        was = srv in setup.d["servers"]
        if was:
            setup.d["servers"].remove(srv)
        for n in [n for n in setup.d["tests"] if srv["id"] in n]:
            del setup.d["tests"][n]
        setup.save()
        if out and not srv.get("main") and setup.main:
            try:
                xui(setup, setup.main, LEAVE, address=srv["ip"])
            except Problem:
                pass
        left = []
        for s in [srv] + [s for s in setup.d["servers"] if was and (out or s["kind"] == "exit")]:
            try:
                ssh(setup, s, UNDO) if s is srv else (apply(setup, s), ssh(setup, s, "nft -f /opt/room/firewall.nft"))
            except Problem:
                left.append(s["name"])
        if left:
            return "Could not finish putting things back on: " + ", ".join(left)
        return "The server was put back as it was, and nothing else changed."
    steps = [("Look at the server", check), ("Install the basics", basics), ("Send the programs", programs)]
    if out:
        steps += [("Set up %s" % ("the direct, DNS and asymmetric routes" if srv["domain"] else "the direct route"), settings),
                  ("Install 3x-ui", lambda: install_xui(setup, srv)), ("Close unused ports", lambda: close_ports(setup, srv)),
                  ("Copy the accounts", lambda: join_xui(setup, srv))]
    else:
        steps += [("Find working DNS resolvers and connect the exits", settings), ("Close unused ports", lambda: close_ports(setup, srv))]
    if any(s is not srv and (out or s["kind"] == "exit") for s in setup.d["servers"]):
        steps.append(("Tell your other servers", others))
    steps.append(("Test every route", test))
    return Job(("Installing " if new else "Repairing ") + srv["name"], steps, done, undo)


def check_job(setup, raw):
    srv = clean(raw)
    if any(s["ip"] == srv["ip"] for s in setup.d["servers"]):
        raise Problem("One of your servers already has this address.")
    job = Job("Checking " + srv["name"], [], lambda: "")

    def go():
        forget(setup, srv)
        f = look(setup, srv)
        if f["room"]:
            f["stop"].append("This server already belongs to another setup. Reinstall it at your provider first.")
        if srv["domain"]:
            f["domain_ready"] = domain_ready(srv)
        if f["stop"]:
            raise Problem("\n".join(f["stop"]))
        job.result = {k: f[k] for k in ("os", "cpus", "mem", "note")} | {"domain_ready": f.get("domain_ready")}
    job.steps = [("Sign in and look at the server", go)]
    return job


def test_job(setup):
    def done():
        bad = [route_name(setup, n) for n, v in setup.d["tests"].items() if v["s"] is None]
        return "Not working: " + ", ".join(bad) if bad else "Every route works."
    return Job("Testing every route", [("Try each route with a test account", lambda: test_all(setup))], done)


def switch_job(setup, route, on):
    eid, _, tag = route.partition("-")
    e = setup.get(eid)
    if e["kind"] != "entry" or tag not in [r[0] for r in entry_routes(setup)]:
        raise Problem("Only routes through a relay server can be switched here. Phones choose their own.")
    before = list(setup.d["off"])
    off = [x for x in before if x != route] + ([] if on else [route])
    if all("%s-%s" % (eid, r[0]) in off for r in entry_routes(setup)):
        raise Problem("At least one route has to stay on, or nobody can connect through %s." % e["name"])

    def go():
        setup.d["off"] = off
        apply(setup, e)

    def undo():
        setup.d["off"] = before
        apply(setup, e)
        return "The route was put back as it was."

    def done():
        setup.log("%s was turned %s" % (route_name(setup, route), "on" if on else "off"))
        return "Done."
    return Job("Switching a route", [("Change and restart the entrance", go)], done, undo)


def route_name(setup, n):
    names = {s["id"]: s["name"] for s in setup.d["servers"]}
    a = n.split("-")
    if a[-1] == "people":
        return "Phones through " + names.get(a[0], "?")
    kind = {"direct": "Direct", "asym": "Asymmetric", "dns": "DNS only"}[a[1]]
    return "%s to %s%s" % (kind, names.get(a[2], "?"), "" if a[0] == "phone" else " through " + names.get(a[0], "?"))


# --- people ---

def people(setup):
    if not setup.main:
        return []
    return [c for c in json.loads(xui(setup, setup.main, PEOPLE)) if c.get("email") != TESTER]


def add_person(setup, name, gb):
    name = " ".join(str(name).split())
    if not re.fullmatch(r"[\w .\-]{1,30}", name) or name.lower() == TESTER:
        raise Problem("Use only letters, digits, spaces, dots and dashes in the name.")
    if not setup.main:
        raise Problem("Add an exit server first.")
    try:
        gb = int(gb)
        assert 0 <= gb <= 100000
    except (ValueError, TypeError, AssertionError):
        raise Problem("Give the data limit in whole GB. 0 means no limit.")
    uid = str(uuid.uuid4())          # 3x-ui takes no spaces in names
    xui(setup, setup.main, NEW_PERSON, email=name.replace(" ", "_"), id=uid, bytes=gb << 30, port=ACCOUNTS)
    setup.log("Account for %s was created" % name)
    return uid


def varyan(setup, name, uid):
    """The account for the Varyan app, which picks among all routes by itself. The text always has the same parts (see unpack in the app):
    what this setup doesn't have gets an address or a name that leads nowhere, and the app leaves it out. It has room for two exits and
    one relay server; the first exit is one with a domain, if there is any, because the DNS routes lead there."""
    k = setup.d["keys"]
    exits = sorted(setup.exits, key=lambda x: (not x.get("domain"), not x.get("main")))
    none = "none.invalid"

    def s(v):
        v = v.encode()
        return bytes([len(v)]) + v
    b = bytes([2]) + s(name) + uuid.UUID(uid).bytes + base64.urlsafe_b64decode(k["pub"] + "=") + s(k["sid"]) + s(k["sni"])
    for ip, port in ((setup.entries[0]["ip"] if setup.entries else "0.0.0.0", 443), (exits[0]["ip"], ACCOUNTS)):
        b += socket.inet_aton(ip) + port.to_bytes(2, "big")
    b += s(none) + s("/") + s(exits[0].get("domain") or none) + s(k["dns"]) + s("http://" + none)
    if len(exits) > 1:
        b += s(exits[1].get("domain") or none) + socket.inet_aton(exits[1]["ip"])
    b += zlib.crc32(b).to_bytes(4, "big")
    return "varyan://" + base64.urlsafe_b64encode(b).decode().rstrip("=")


def links(setup, name, uid):
    from urllib.parse import quote
    k = setup.d["keys"]
    q = "encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp" % (k["sni"], k["pub"], k["sid"])
    out = [("Through " + s["name"], s["ip"], 443) for s in setup.entries] + [("Direct to " + s["name"], s["ip"], ACCOUNTS) for s in setup.exits]
    return [{"name": "Varyan app", "link": varyan(setup, name, uid)}] + [{"name": n, "link": "vless://%s@%s:%d?%s#%s" % (uid, ip, port, q, quote("%s, %s" % (name, n)))} for n, ip, port in out]
