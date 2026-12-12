#!/usr/bin/env python3
"""在本机 Clash Verge Rev / Mihomo 上读取已有订阅并按实测结果筛选 AI 节点。"""
import argparse
import base64
import concurrent.futures
import contextlib
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import statistics
import sys
import tempfile
import time
from urllib.parse import quote, urlsplit

WORKERS = 5
INTERVAL = 300
RETRY_INTERVAL = 30
STATE = Path.home() / ".ai-route"
CONFIG = "AI分流.yaml"
GEO_RULE = "AND,((NOT,((DOMAIN-REGEX,[.][a-zA-Z][a-zA-Z0-9-]*[.]?$))),(GEOIP,google,no-resolve))"
EXCLUDE_FILTER = "(?i)剩余流量|套餐到期|距离下次|流量重置|官网地址|expire|traffic|订阅|网址"
HEALTH_URL = "https://www.gstatic.com/generate_204"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
FAKE_IP_FILTER = [
    "*.lan",
    "*.local",
    "*.localdomain",
    "*.home.arpa",
    "localhost",
    "geosite:private",
    "geosite:cn",
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
    "+.srv.nintendo.net",
    "+.stun.playstation.net",
    "xbox.*.microsoft.com",
    "+.xboxlive.com",
    "+.battlenet.com.cn",
    "+.wotgame.cn",
    "+.wggames.cn",
    "+.wowsgame.cn",
    "+.wugame.cn",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "+.stun.*.*.*.*",
    "time.*.com",
    "time.*.gov",
    "time.*.edu.cn",
    "time.*.apple.com",
    "ntp.*.com",
    "+.pool.ntp.org",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "captive.apple.com",
    "+.push.apple.com",
    "WORKGROUP",
]
TLS = ssl.create_default_context()


def alloc_ports(count):
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(count):
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
        return ports


def make_settings():
    return {
        "id": secrets.token_hex(4),
        "password": secrets.token_urlsafe(28),
        "ports": alloc_ports(WORKERS),
    }


def name(settings, kind):
    return "AI路由-" + settings["id"] + " · " + kind


def _unquote_yaml(raw):
    s = raw.strip()
    if not s or s in ("null", "~"):
        return ""
    if s[0] == '"':
        out = []
        i = 1
        while i < len(s):
            ch = s[i]
            if ch == "\\" and i + 1 < len(s):
                nxt = s[i + 1]
                out.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                i += 2
            elif ch == '"':
                break
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if s[0] == "'":
        out = []
        i = 1
        while i < len(s):
            if s[i] == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    out.append("'")
                    i += 2
                else:
                    break
            else:
                out.append(s[i])
                i += 1
        return "".join(out)
    return re.split(r"\s+#", s, maxsplit=1)[0].strip()


def parse_verge_profiles(path):
    """解析 Clash Verge Rev 的 profiles.yaml，返回 (current_uid, items)。"""
    text = path.read_text(encoding="utf-8", errors="replace")
    current = ""
    items = []
    in_items = False
    list_indent = None
    field_indent = None
    cur_item = None

    for raw in text.splitlines():
        stripped_end = raw.rstrip("\r\n")
        stripped = stripped_end.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(stripped_end) - len(stripped)

        if indent == 0:
            if stripped.startswith("current:"):
                current = _unquote_yaml(stripped.split(":", 1)[1])
                in_items = False
                continue
            if stripped == "items:" or stripped.startswith("items: "):
                rest = stripped.split(":", 1)[1].strip()
                in_items = rest != "[]"
                list_indent = None
                field_indent = None
                cur_item = None
                continue
            if not stripped.startswith("-"):
                in_items = False
                continue

        if not in_items:
            continue

        if (list_indent is None or indent == list_indent) and (stripped == "-" or stripped.startswith("- ")):
            list_indent = indent
            field_indent = None
            cur_item = {}
            items.append(cur_item)
            rest = stripped[1:].lstrip(" ")
            if rest and not rest.startswith("#") and ":" in rest:
                field_indent = indent + (len(stripped) - len(rest))
                k, v = rest.split(":", 1)
                cur_item[k.strip()] = _unquote_yaml(v)
            continue

        if cur_item is not None:
            if indent <= (list_indent if list_indent is not None else 0):
                in_items = False
                continue
            if field_indent is None and not stripped.startswith("-"):
                field_indent = indent
            if indent == field_indent and not stripped.startswith("-") and ":" in stripped:
                k, v = stripped.split(":", 1)
                cur_item[k.strip()] = _unquote_yaml(v)

    return current, items


def verge_dirs():
    candidates = []
    custom = os.environ.get("AI_ROUTE_VERGE_DIR")
    if custom:
        candidates.append(Path(custom).expanduser())
    home = Path.home()
    if sys.platform == "darwin":
        app = home / "Library" / "Application Support"
        candidates += [
            app / "io.github.clash-verge-rev.clash-verge-rev",
            app / "clash-verge",
        ]
    elif os.name == "nt":
        for env_key in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env_key)
            if base:
                candidates += [
                    Path(base) / "io.github.clash-verge-rev.clash-verge-rev",
                    Path(base) / "clash-verge",
                ]
    else:
        xdg_data = Path(os.environ.get("XDG_DATA_HOME", home / ".local" / "share"))
        xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
        candidates += [
            xdg_data / "io.github.clash-verge-rev.clash-verge-rev",
            xdg_cfg / "io.github.clash-verge-rev.clash-verge-rev",
            xdg_cfg / "clash-verge",
        ]
    return candidates


def read_verge_tun_enabled(verge_dir):
    verge_yaml = verge_dir / "verge.yaml"
    if not verge_yaml.is_file():
        return False
    try:
        for line in verge_yaml.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("enable_tun_mode:"):
                val = _unquote_yaml(s.split(":", 1)[1]).lower()
                if val in ("false", "0", "no"):
                    return False
                if val in ("true", "1", "yes"):
                    return True
    except OSError:
        pass
    return False


def _is_self_generated(item, verge_dir):
    title = item.get("name", "")
    if title.startswith("AI分流") or "ai-route" in title.lower():
        return True
    file_name = item.get("file", "")
    if not file_name:
        return False
    fpath = verge_dir / "profiles" / file_name
    if not fpath.is_file():
        return False
    try:
        head = fpath.read_text(encoding="utf-8", errors="replace")[:8192]
        return "AI路由-" in head and ("probe-" in head or "air-" in head)
    except OSError:
        return False


def _has_local_proxies(fpath):
    if not fpath.is_file():
        return False
    try:
        text = fpath.read_text(encoding="utf-8", errors="replace")
        return bool(re.search(r"(?m)^(proxies|proxy-providers)\s*:", text))
    except OSError:
        return False


def discover_verge_subscriptions():
    """自动扫描本机 Clash Verge Rev 中现成的订阅，返回 (verge_dir, subs)。"""
    for vdir in verge_dirs():
        pfile = vdir / "profiles.yaml"
        try:
            if not pfile.is_file():
                continue
            current_uid, items = parse_verge_profiles(pfile)
        except OSError:
            continue

        subs = []
        seen = set()
        for item in items:
            ptype = item.get("type", "").lower()
            if ptype not in ("remote", "local"):
                continue
            if _is_self_generated(item, vdir):
                continue

            uid = item.get("uid", "")
            label = item.get("name") or uid or "未命名订阅"
            is_current = bool(current_uid and uid == current_uid)

            if ptype == "remote":
                url = item.get("url", "").strip()
                parsed = urlsplit(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname or url in seen:
                    continue
                seen.add(url)
                subs.append({
                    "name": label,
                    "type": "remote",
                    "url": url,
                    "is_current": is_current,
                })
            else:
                file_name = item.get("file", "").strip()
                if not file_name:
                    continue
                fpath = (vdir / "profiles" / file_name).resolve()
                key = str(fpath)
                if key in seen or not _has_local_proxies(fpath):
                    continue
                seen.add(key)
                subs.append({
                    "name": label,
                    "type": "local",
                    "file": key,
                    "is_current": is_current,
                })

        if subs:
            return vdir, subs
    return None, []


def mask_url(url):
    p = urlsplit(url)
    host = p.netloc or p.path
    return f"{p.scheme}://{host}/..." if p.scheme else host


def profile(s, entries, tun_enable=False):
    if not entries:
        raise ValueError("需要至少一个订阅")

    normalized = []
    for entry in entries:
        if isinstance(entry, str):
            normalized.append({"type": "remote", "url": entry})
        else:
            normalized.append(entry)

    providers = {}
    for i, entry in enumerate(normalized, 1):
        key = "air-" + s["id"] + "-" + str(i)
        provider = {
            "override": {"additional-prefix": "S%d | " % i},
            "exclude-filter": EXCLUDE_FILTER,
            "health-check": {
                "enable": True,
                "lazy": True,
                "interval": 300,
                "url": HEALTH_URL,
            },
        }
        if entry.get("type") == "local":
            provider["type"] = "file"
            provider["path"] = entry["file"]
        else:
            provider["type"] = "http"
            provider["url"] = entry["url"]
            provider["interval"] = 86400
            provider["path"] = "./proxy_provider/" + key + ".yaml"
        providers[key] = provider

    sources = list(providers)
    ai, ai_auto, general, auto = [name(s, k) for k in ("AI", "AI自动", "海外", "海外自动")]

    groups = [
        # AI 组使用原生 AI自动 作为默认与兜底，绝不使用 REJECT 断网
        {
            "name": ai,
            "type": "select",
            "proxies": [ai_auto],
            "use": sources,
        },
        {
            "name": ai_auto,
            "type": "url-test",
            "use": sources,
            "url": HEALTH_URL,
            "interval": 300,
            "tolerance": 50,
            "lazy": True,
        },
        {
            "name": auto,
            "type": "url-test",
            "use": sources,
            "url": HEALTH_URL,
            "interval": 300,
            "tolerance": 50,
            "lazy": True,
        },
        {
            "name": general,
            "type": "select",
            "proxies": [auto],
            "use": sources,
        },
    ]

    listeners = []
    for i, port in enumerate(s["ports"]):
        group = name(s, "探测" + str(i))
        groups.append({
            "name": group,
            "type": "select",
            "proxies": ["REJECT"],
            "use": sources,
            "empty-fallback": "REJECT",
            "hidden": True,
        })
        listeners.append({
            "name": "probe-" + s["id"] + "-" + str(i),
            "type": "http",
            "listen": "127.0.0.1",
            "port": port,
            "proxy": group,
            "users": [{"username": "probe", "password": s["password"]}],
        })

    rules = ["GEOSITE,private,DIRECT"]
    for prefix in [
        "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "169.254.0.0/16", "224.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    ]:
        rules.append(("IP-CIDR6," if ":" in prefix else "IP-CIDR,") + prefix + ",DIRECT,no-resolve")
    for category in ("google", "google-cn", "youtube", "openai", "anthropic"):
        rules.append("GEOSITE," + category + "," + ai)
    rules += [
        GEO_RULE + "," + ai,
        "GEOSITE,cn,DIRECT",
        "DOMAIN-SUFFIX,cn,DIRECT",
        "GEOIP,CN,DIRECT",
        "MATCH," + general,
    ]

    return {
        "mode": "rule",
        "geodata-mode": True,
        "tun": {
            "enable": tun_enable,
            "stack": "mixed",
            "auto-route": True,
            "auto-detect-interface": True,
            "dns-hijack": ["any:53", "tcp://any:53"],
        },
        "dns": {
            "enable": True,
            "use-hosts": True,
            "use-system-hosts": True,
            "enhanced-mode": "fake-ip",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
            "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
            "fake-ip-filter": FAKE_IP_FILTER,
            "nameserver": [
                "223.5.5.5",
                "119.29.29.29",
                "https://dns.alidns.com/dns-query",
                "https://doh.pub/dns-query",
            ],
        },
        "proxy-providers": providers,
        "proxy-groups": groups,
        "listeners": listeners,
        "rules": rules,
    }


def ranks(history):
    ranked = {}
    for node, samples in history.items():
        latest = samples[-5:]
        if len(latest) < 2 or not latest[-1] or not latest[-2] or latest[-2][0] != latest[-1][0]:
            continue
        cc = latest[-1][0]
        times = [x[1] for x in latest if x and x[0] == cc]
        median = statistics.median(times)
        jitter = statistics.median(abs(t - median) for t in times)
        ranked[node] = (0 if cc == "US" else 1, median + jitter + (len(latest) - len(times)) * 350)
    return ranked


class SwitchPolicy:
    def __init__(self):
        self.changed = 0
        self.challenger = None
        self.streak = 0

    def choose(self, history, current, now, active):
        ranked = ranks(history)
        best = min(ranked, key=ranked.get) if ranked else None
        if best is None or current not in ranked or ranked[best][0] < ranked[current][0]:
            choice = best
        elif best == current or ranked[current][1] - ranked[best][1] < max(200, 0.25 * ranked[current][1]):
            self.challenger, self.streak = None, 0
            return current
        else:
            self.streak = self.streak + 1 if self.challenger == best else 1
            self.challenger = best
            if self.streak < 3 or now - self.changed < 1800 or active:
                return current
            choice = best
        if choice != current:
            self.changed = now
        self.challenger, self.streak = None, 0
        return choice


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Controller:
    def __init__(self, endpoint, token):
        self.endpoint, self.token = endpoint, token

    def request(self, path, data=None, timeout=5):
        if self.endpoint.startswith("/"):
            c = UnixHTTP(self.endpoint, timeout=timeout)
        else:
            host, port = self.endpoint.rsplit(":", 1)
            if host not in ("localhost", "127.0.0.1"):
                raise ValueError("控制接口必须在本机")
            c = http.client.HTTPConnection(host, int(port), timeout=timeout)
        try:
            headers = {"Content-Type": "application/json"}
            if self.token:
                headers["Authorization"] = "Bearer " + self.token
            c.request(
                "PUT" if data is not None else "GET",
                path,
                json.dumps(data).encode() if data is not None else None,
                headers,
            )
            resp = c.getresponse()
            if not 200 <= resp.status < 300:
                detail = resp.read(512).decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"控制接口 HTTP {resp.status}" + (f": {detail}" if detail else ""))
            raw = resp.read()
            return json.loads(raw) if raw else None
        finally:
            c.close()

    def configs(self):
        return self.request("/configs") or {}

    def reload_config(self, cfg):
        self.request("/configs?force=true", {"payload": json.dumps(cfg, ensure_ascii=False)}, timeout=60)

    def group(self, group):
        return self.request("/proxies/" + quote(group, safe=""))

    def select(self, group, node):
        self.request("/proxies/" + quote(group, safe=""), {"name": node})


def discover_verge_controllers():
    """从 Clash Verge 的 clash.yaml / config.yaml 读取本机控制接口与密钥。"""
    found = []
    seen = set()
    for vdir in verge_dirs():
        for fname in ("clash.yaml", "config.yaml"):
            cfile = vdir / fname
            try:
                if not cfile.is_file():
                    continue
                lines = cfile.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            ctrl = ""
            secret = ""
            for raw in lines:
                stripped_end = raw.rstrip("\r\n")
                stripped = stripped_end.lstrip(" ")
                if not stripped or stripped.startswith("#"):
                    continue
                if len(stripped_end) != len(stripped):
                    continue
                if stripped.startswith("external-controller:"):
                    ctrl = _unquote_yaml(stripped.split(":", 1)[1])
                elif stripped.startswith("secret:"):
                    secret = _unquote_yaml(stripped.split(":", 1)[1])
            if not ctrl or ":" not in ctrl:
                continue
            host, port = ctrl.rsplit(":", 1)
            host = host.strip().strip("[]")
            port = port.strip()
            if not port.isdigit():
                continue
            if host in ("", "0.0.0.0", "127.0.0.1"):
                norm_host = "127.0.0.1"
            elif host == "localhost":
                norm_host = "localhost"
            else:
                continue
            item = (f"{norm_host}:{port}", secret)
            if item not in seen:
                seen.add(item)
                found.append(item)
    return found


def connect_kernel():
    custom = os.environ.get("AI_ROUTE_CONTROLLER")
    env_secret = os.environ.get("AI_ROUTE_SECRET", "")
    raw_candidates = [(custom, env_secret)] if custom else []
    if not custom:
        if os.name == "posix":
            for sock in (
                f"/var/run/clash-verge-service/users/{os.getuid()}/verge-mihomo.sock",
                str(Path(tempfile.gettempdir()) / "verge-mihomo.sock"),
                "/tmp/verge-mihomo.sock",
            ):
                raw_candidates.append((sock, env_secret))
        for addr, secret in discover_verge_controllers():
            raw_candidates.append((addr, env_secret or secret))
        raw_candidates.append(("127.0.0.1:9090", env_secret))

    candidates = []
    seen = set()
    for item in raw_candidates:
        if item not in seen:
            seen.add(item)
            candidates.append(item)

    for address, token in candidates:
        if address.startswith("/") and not Path(address).is_socket():
            continue
        api = Controller(address, token)
        try:
            live_cfg = api.configs()
            if isinstance(live_cfg, dict) and any(k in live_cfg for k in ("mode", "mixed-port", "port", "socks-port")):
                return api, live_cfg
        except (OSError, RuntimeError, ValueError, http.client.HTTPException):
            continue
    raise RuntimeError("未连接到运行中的 Clash Verge / Mihomo 内核。请确认已启动 Clash Verge，或设置 AI_ROUTE_CONTROLLER / AI_ROUTE_SECRET。")


def merge_live_config(cfg, live_cfg, api):
    for k in ("port", "socks-port", "redir-port", "tproxy-port", "mixed-port"):
        val = live_cfg.get(k)
        if isinstance(val, int) and val > 0:
            cfg[k] = val
    for k in ("allow-lan", "bind-address", "ipv6", "log-level"):
        val = live_cfg.get(k)
        if k in live_cfg and val is not None and val != "":
            cfg[k] = val

    live_tun = live_cfg.get("tun")
    if isinstance(live_tun, dict):
        cfg["tun"]["enable"] = bool(live_tun.get("enable"))
        if live_tun.get("stack"):
            cfg["tun"]["stack"] = str(live_tun["stack"]).lower()
        if live_tun.get("device"):
            cfg["tun"]["device"] = live_tun["device"]
        if live_tun.get("auto-route") is not None:
            cfg["tun"]["auto-route"] = bool(live_tun["auto-route"])
        if live_tun.get("auto-detect-interface") is not None:
            cfg["tun"]["auto-detect-interface"] = bool(live_tun["auto-detect-interface"])
        if live_tun.get("dns-hijack"):
            cfg["tun"]["dns-hijack"] = live_tun["dns-hijack"]

    if not api.endpoint.startswith("/"):
        cfg["external-controller"] = api.endpoint
        if api.token:
            cfg["secret"] = api.token
    else:
        ctrls = discover_verge_controllers()
        if ctrls:
            cfg["external-controller"] = ctrls[0][0]
            if ctrls[0][1]:
                cfg["secret"] = ctrls[0][1]
    return cfg


def is_ai_config_loaded(s, api):
    try:
        group = api.group(name(s, "AI"))
        if group.get("type") != "Selector" or name(s, "AI自动") not in (group.get("all") or []):
            return False
        for lane in range(len(s["ports"])):
            if api.group(name(s, "探测" + str(lane))).get("type") != "Selector":
                return False
        return True
    except (OSError, RuntimeError, ValueError, http.client.HTTPException):
        return False


def ensure_loaded(state, s, api, live_cfg):
    if is_ai_config_loaded(s, api):
        return s

    if s.get("entries"):
        entries = s["entries"]
        print("使用已保存的 %d 个订阅配置。" % len(entries), flush=True)
    else:
        _, subs = discover_verge_subscriptions()
        if subs:
            entries = subs
            print("已自动读取 Clash Verge 中的 %d 个现成订阅：" % len(entries), flush=True)
            for idx, sub in enumerate(entries, 1):
                src = mask_url(sub["url"]) if sub["type"] == "remote" else "本地配置"
                print(f"  [{idx}] {sub['name']} ({src})", flush=True)
        else:
            print("未检测到 Clash Verge 现成订阅，转为手动输入。", flush=True)
            entries = prompt_manual_urls()
            s["entries"] = entries

    s["ports"] = alloc_ports(WORKERS)
    cfg = merge_live_config(profile(s, entries, tun_enable=False), live_cfg, api)
    private_write(state / "settings.json", s)
    private_write(state / CONFIG, cfg)

    print("正在自动热加载 AI 分流配置到 Clash 内核（免手动导入）...", flush=True)
    api.reload_config(cfg)
    for _ in range(3):
        if is_ai_config_loaded(s, api):
            print("已自动生效！重启 Clash Verge 或切换卡片后会自动恢复原配置。", flush=True)
            return s
        time.sleep(0.5)
    raise RuntimeError("热加载后未检测到 AI 分流策略组")


def get_page(port, password, host, path, limit):
    auth = base64.b64encode(("probe:" + password).encode()).decode()
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=TLS)
    conn.set_tunnel(host, 443, {"Host": host + ":443", "Proxy-Authorization": "Basic " + auth})
    try:
        start = time.monotonic()
        conn.request(
            "GET",
            path,
            headers={"Host": host, "User-Agent": UA, "Accept-Encoding": "identity", "Connection": "close"},
        )
        r = conn.getresponse()
        elapsed = (time.monotonic() - start) * 1000
        return r.status, r.read(limit) if r.status == 200 else b"", elapsed
    finally:
        conn.close()


def try_probe(s, api, lane, node):
    api.select(name(s, "探测" + str(lane)), node)
    port = s["ports"][lane]
    try:
        code, body, ms = get_page(port, s["password"], "www.google.com", "/", 196608)
        if code != 200:
            return None, "Google HTTP " + str(code)
        if not re.search(rb"<title[^>]*>\s*Google\s*</title>", body, re.I):
            return None, "非 Google 搜索首页"
        code, body, _ = get_page(port, s["password"], "www.cloudflare.com", "/cdn-cgi/trace", 8192)
        loc = re.search(rb"(?m)^loc=([A-Z]{2})\s*$", body)
        if code != 200 or not loc:
            return None, "无法验证出口地区"
        return (loc[1].decode(), round(ms)), "合格"
    except (OSError, http.client.HTTPException):
        return None, "连接或证书检查失败"


def probe(s, api, lane, node):
    sample, why = try_probe(s, api, lane, node)
    if sample is None and why == "连接或证书检查失败":
        time.sleep(0.5)
        return try_probe(s, api, lane, node)
    return sample, why


def sweep(s, api, nodes, history, current, fallback_target):
    ai = name(s, "AI")
    workers = len(s["ports"])

    # Each lane owns a different selector; ordinary application traffic uses none of them.
    def lane_work(lane, items):
        for node in items:
            sample, why = probe(s, api, lane, node)
            yield node, sample, why

    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        lanes = [lane_work(i, nodes[i::workers]) for i in range(workers)]
        pending = {pool.submit(next, it, None): it for it in lanes}
        while pending:
            done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for task in done:
                it = pending.pop(task)
                result = task.result()
                if result is None:
                    continue
                node, sample, why = result
                previous = history.get(node, [])
                history[node] = (previous + [sample])[-5:]
                if current == node and (not sample or not previous or not previous[-1] or previous[-1][0] != sample[0]):
                    # 当前节点失败时优先切到下一个已知合格节点或原生自动组，绝不切 REJECT
                    alt_ranked = ranks({k: v for k, v in history.items() if k != node})
                    alt = min(alt_ranked, key=alt_ranked.get) if alt_ranked else fallback_target
                    if alt:
                        api.select(ai, alt)
                        current = alt if alt != fallback_target else None
                print(" ", node, ("%s %d ms" % sample) if sample else why, flush=True)
                pending[pool.submit(next, it, None)] = it
    for lane in range(workers):
        api.select(name(s, "探测" + str(lane)), "REJECT")
    return current


def monitor(s, api):
    ai = name(s, "AI")
    ai_auto = name(s, "AI自动")
    group = api.group(ai)
    fallback_target = ai_auto if ai_auto in group.get("all", []) else None
    if fallback_target is None:
        print("提示：当前配置为旧版规则，建议执行 setup 并重新导入以启用 AI自动 不断网兜底。", flush=True)

    current = group.get("now")
    if current in (None, "", "REJECT", fallback_target):
        current = None
        if fallback_target and group.get("now") != fallback_target:
            api.select(ai, fallback_target)

    history = {}
    policy = SwitchPolicy()
    try:
        rounds = 0
        while True:
            group = api.group(ai)
            sources = (api.request("/providers/proxies") or {}).get("providers") or {}
            raw_nodes = {
                node["name"]: node
                for key, src in sources.items()
                if key.startswith("air-" + s["id"] + "-")
                for node in src.get("proxies", [])
            }
            invalid = {
                "direct", "reject", "rejectdrop", "pass", "compatible",
                "dns", "selector", "urltest", "fallback", "loadbalance", "relay",
            }
            nodes = [
                n for n in (group.get("all") or [])
                if n not in ("REJECT", fallback_target)
                and n in raw_nodes
                and raw_nodes[n].get("type", "").lower() not in invalid
            ]
            history = {n: h for n, h in history.items() if n in nodes}
            if current in nodes:
                nodes.remove(current)
                nodes.insert(0, current)
            print(time.strftime("%H:%M:%S"), "检测", len(nodes), "个候选", flush=True)
            current = sweep(s, api, nodes, history, current, fallback_target)
            active = any(ai in (c.get("chains") or []) for c in ((api.request("/connections") or {}).get("connections") or []))
            choice = policy.choose(history, current, time.monotonic(), active)
            target = choice or fallback_target
            if target and api.group(ai).get("now") != target:
                api.select(ai, target)
            current = choice
            if current:
                print("AI 出口：", current, history[current][-1], flush=True)
            elif fallback_target:
                print("AI 出口：AI自动（由 Clash 内核自动选路，等待直出 Google 节点）", flush=True)
            else:
                print("AI 出口：保持现状（等待合格节点）", flush=True)
            rounds += 1
            delay = 2 if rounds == 1 else (15 if not nodes else (RETRY_INTERVAL if choice is None else INTERVAL))
            time.sleep(delay)
    finally:
        # 退出时交还给原生 AI自动 组继续工作，不设成 REJECT
        if fallback_target:
            try:
                api.select(ai, fallback_target)
            except (OSError, RuntimeError, http.client.HTTPException):
                pass


def private_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(json.dumps(data, indent=2, ensure_ascii=False).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


@contextlib.contextmanager
def lock(state):
    with (state / ".lock").open("a+b") as f:
        try:
            if os.name == "nt":
                import msvcrt
                if not f.tell():
                    f.write(b"0")
                    f.flush()
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError("此目录已有巡检脚本运行")
        yield


def prompt_manual_urls():
    print("依次输入 Clash/Mihomo 格式的订阅地址（支持 https/http）；输入时隐藏。")
    urls = []
    while True:
        u = getpass.getpass("订阅 %d（直接回车结束）：" % (len(urls) + 1)).strip()
        if not u:
            break
        parsed = urlsplit(u)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("仅支持 HTTP/HTTPS 订阅地址")
        if u not in urls:
            urls.append(u)
    return [{"type": "remote", "url": u} for u in urls]


def choose_subscriptions():
    vdir, subs = discover_verge_subscriptions()
    tun_enable = read_verge_tun_enabled(vdir) if vdir else False
    if not subs:
        print("未检测到 Clash Verge 现成订阅，转为手动输入。")
        return prompt_manual_urls(), tun_enable, True

    print("检测到 Clash Verge 现成订阅：")
    for idx, sub in enumerate(subs, 1):
        tag = " [当前启用]" if sub["is_current"] else ""
        src = mask_url(sub["url"]) if sub["type"] == "remote" else "本地配置"
        print(f"  [{idx}] {sub['name']} ({src}){tag}")

    raw = input("直接回车全部使用；输入编号筛选（如 1,2），或输入 m 手动输入：").strip()
    if raw.lower() == "m":
        return prompt_manual_urls(), tun_enable, True
    if not raw:
        return subs, tun_enable, False

    picked = []
    for part in re.split(r"[,，\s]+", raw):
        if not part:
            continue
        if not part.isdigit():
            raise ValueError("无效编号：" + part)
        idx = int(part)
        if not 1 <= idx <= len(subs):
            raise ValueError("编号超出范围：" + part)
        if subs[idx - 1] not in picked:
            picked.append(subs[idx - 1])
    if not picked:
        raise ValueError("未选择任何订阅")
    return picked, tun_enable, True


def setup(state):
    path = state / "settings.json"
    if path.exists():
        s = json.loads(path.read_text(encoding="utf-8"))
        s["ports"] = alloc_ports(WORKERS)
    else:
        s = make_settings()

    entries, tun_enable, is_custom = choose_subscriptions()
    if is_custom:
        s["entries"] = entries
    else:
        s.pop("entries", None)
    cfg = profile(s, entries, tun_enable=tun_enable)
    private_write(path, s)
    private_write(state / CONFIG, cfg)
    print("已生成配置：", state / CONFIG)
    print("运行 python3 ai_route.py run 可使用旧版自动热加载。")
    print("如需在 Clash Verge 中持久化保留，也可手动导入并启用该文件。")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["strict", "setup", "run"], nargs="?", default="strict")
    parser.add_argument("--state", type=Path, default=STATE)
    parser.add_argument("--choose", action="store_true", help="重新选择严格筛选的订阅")
    parser.add_argument("--foreground", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--stop", action="store_true", help="清理严格模式的旧版登录启动项")
    args = parser.parse_args()
    os.umask(0o077)
    state = args.state.expanduser().resolve()
    if args.action == "strict":
        from ai_strict import entrypoint

        entrypoint(state / "strict", choose=args.choose, stop_startup=args.stop)
        return
    if args.choose or args.foreground or args.stop:
        parser.error("--choose、--foreground 和 --stop 适用于 strict 模式")
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock(state):
        if args.action == "setup":
            setup(state)
            return
        settings_path = state / "settings.json"
        s = json.loads(settings_path.read_text(encoding="utf-8")) if settings_path.exists() else make_settings()
        while True:
            try:
                api, live_cfg = connect_kernel()
                s = ensure_loaded(state, s, api, live_cfg)
                print("已连接内核并开始巡检。Ctrl+C 结束（AI 出口会交回 AI自动，不会断网）。", flush=True)
                monitor(s, api)
            except (OSError, RuntimeError, ValueError, http.client.HTTPException) as err:
                print("等待内核就绪，15 秒后重试：", err, flush=True)
                time.sleep(15)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n已停止。")
    except (ValueError, RuntimeError, OSError, http.client.HTTPException) as e:
        print("未完成：", e, file=sys.stderr)
        sys.exit(1)
