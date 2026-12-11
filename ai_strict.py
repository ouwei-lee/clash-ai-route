"""从本机 Clash 订阅筛选三项 AI 服务均通过的节点。"""
import argparse
import concurrent.futures
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import ai_route as route

sys.path.insert(0, str(Path(__file__).resolve().parent / "vendor" / "pyyaml-6.0.3.zip"))
import yaml

GEMINI_BLOCKED = {"CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR", "HKG", "MAC"}
CLAUDE_BLOCKED = {"AF", "BY", "CN", "CU", "HK", "IR", "KP", "MO", "RU", "SY"}
CHECK_URLS = (
    "https://gemini.google.com",
    "https://api.openai.com/compliance/cookie_requirements",
    "https://claude.ai/cdn-cgi/trace",
)
REFRESH = 6 * 60 * 60
CHECK_WORKERS = 4
EXPORT_DIR = "可导入配置"
EXPORT_WAIT = 5 * 60
NODE_EXCLUSION = re.compile(route.EXCLUDE_FILTER)


class SourceUpdated(RuntimeError):
    pass


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")


def read_yaml(filename):
    return yaml.safe_load(filename.read_text(encoding="utf-8-sig"))


def node_id(node):
    return sha256(encode(node)).hexdigest()


def collect_nodes(sources, clash_dir):
    nodes, observed = {}, {}

    def load(filename):
        before = snapshot([filename])[0]
        try:
            data = read_yaml(filename)
        except (OSError, yaml.YAMLError, UnicodeError):
            data = None
        if snapshot([filename])[0] != before:
            raise SourceUpdated()
        observed[filename] = before
        return data if isinstance(data, dict) else {}

    for source in sources:
        filename = Path(source["file"])
        loaded = load(filename)
        candidates = list(node_list(loaded.get("proxies")))
        providers = loaded.get("proxy-providers")
        for spec in providers.values() if isinstance(providers, dict) else ():
            if not isinstance(spec, dict):
                continue
            if spec.get("type") == "inline":
                candidates.extend(node_list(spec.get("payload")))
                continue
            if isinstance(spec.get("path"), str):
                cached = (clash_dir / spec["path"]).resolve()
                if not cached.is_relative_to(clash_dir):
                    continue
                candidates.extend(node_list(load(cached).get("proxies")))
        for raw in candidates:
            if not isinstance(raw, dict):
                continue
            label = raw.get("name")
            if not isinstance(label, str) or NODE_EXCLUSION.search(label):
                continue
            if not raw.get("server") or not raw.get("port") or raw.get("dialer-proxy"):
                continue
            key = node_id(raw)
            named = {**raw, "name": f"{source['label']} | {label} [{key[:8]}]"}
            nodes[node_id(named)] = named
    if snapshot(observed) != list(observed.values()):
        raise SourceUpdated()
    return list(nodes.values()), observed


def node_list(value):
    return value if isinstance(value, list) else ()


def provider_name(settings):
    return "air-strict-verified-" + settings["id"]


def build_profile(settings, port, token):
    # Reuse the legacy tool's established routing and DNS defaults.
    base = route.profile(settings, [{"type": "local", "file": "unused"}])
    verified = provider_name(settings)
    group_name = route.name(settings, "三项通过 · 手动选线")
    base["proxy-providers"] = {
        verified: {
            "type": "http", "url": f"http://127.0.0.1:{port}/{token}/proxies",
            "interval": 60, "proxy": "DIRECT",
            "path": f"./proxy_provider/{verified}.yaml",
        },
    }
    base["proxy-groups"] = [{
        "name": group_name, "type": "select", "default-selected": "REJECT",
        "proxies": ["REJECT"], "use": [verified],
    }]
    base["rules"] = [
        line.rpartition(",")[0] + "," + group_name
        if line.endswith(("," + route.name(settings, "AI"), "," + route.name(settings, "海外")))
        else line for line in base["rules"]
    ]
    base["profile"] = {"store-selected": True}
    base.pop("listeners", None)
    return base


def profile_filename(settings, count):
    sources = settings["sources"]
    title = "AI分流-严格筛选"
    if len(sources) == 1:
        label = re.sub(r'[:<>"/\\|?*\x00-\x1f]', "_", sources[0]["label"])
        title = label.strip(" .")[:48].rstrip(" .") or "订阅"
        title += " AI"
    return f"{title}（可用 {count} 条）.yaml"


def export_profile(directory, settings, count):
    folder = directory / EXPORT_DIR
    folder.mkdir(exist_ok=True, mode=0o700)
    path = folder / profile_filename(settings, count)
    profile = build_profile(settings, settings["port"], settings["token"])
    route.private_write(path, profile)
    return path


def read_result(directory):
    try:
        result = json.loads((directory / "results.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return result if isinstance(result, dict) else {}


def publish_result(directory, settings, nodes, verified, checked_at):
    previous = read_result(directory)
    names = [node["name"] for node in nodes if node_id(node) in verified]
    path = export_profile(directory, settings, len(names))
    route.private_write(directory / "results.json", {
        "checked_at": checked_at, "checked": len(nodes), "keys": sorted(verified),
        "names": names, "profile_file": path.name,
    })
    old_name = previous.get("profile_file")
    if not old_name and "names" in previous:
        old_name = profile_filename(settings, len(previous["names"]))
    if old_name and old_name != path.name and re.fullmatch(r'[^/\\]+（可用 \d+ 条）\.yaml', old_name):
        try:
            (path.parent / old_name).unlink(missing_ok=True)
        except OSError:
            # Importing in Clash may keep the previous file briefly open on Windows.
            pass
    return path


def completed_export(directory, settings):
    result = read_result(directory)
    checked_at = result.get("checked_at", 0)
    inputs = [directory / "settings.json", *(Path(source["file"]) for source in settings["sources"])]
    if time.time() - checked_at >= REFRESH or "names" not in result:
        return None
    if any(entry is not None and entry[2] / 1_000_000_000 > checked_at for entry in snapshot(inputs)):
        return None
    name = profile_filename(settings, len(result["names"]))
    path = directory / EXPORT_DIR / name
    if path.is_file():
        return path
    return export_profile(directory, settings, len(result["names"]))


def interpret_checks(responses):
    (g_status, g_body), (o_status, o_body), (c_status, c_body) = responses
    g_match = re.search(r',2,1,200,"([A-Z]{3})', g_body) if g_status == 200 else None
    c_match = re.search(r"^loc=([A-Z]{2})\s*$", c_body, re.MULTILINE) if c_status == 200 else None
    try:
        openai = json.loads(o_body) if o_status == 200 else None
    except ValueError:
        openai = None
    return (g_match[1] if g_match else None,
            isinstance(openai, dict) and "error" not in openai and "unsupported_country" not in o_body.lower(),
            c_match[1] if c_match else None)


def eligible(result):
    gemini, chatgpt, claude = result
    return bool(gemini and gemini not in GEMINI_BLOCKED and chatgpt and claude and claude not in CLAUDE_BLOCKED)


def find_executable():
    custom = os.environ.get("AI_ROUTE_MIHOMO")
    if custom:
        candidates = [Path(custom).expanduser()]
    else:
        exe_names = ("verge-mihomo.exe", "mihomo.exe") if os.name == "nt" else ("verge-mihomo", "mihomo")
        candidates = [Path(path) for exe in exe_names if (path := shutil.which(exe))]
        if os.name == "nt":
            roots = [Path(os.environ[key]) for key in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "ProgramData") if os.environ.get(key)]
            paths = ["Clash Verge", "Clash Verge Rev", "Programs/Clash Verge", "Programs/Clash Verge Rev",
                     "clash-verge-service/cores"]
            candidates.extend(root / path / "verge-mihomo.exe" for root in roots for path in paths)
        elif sys.platform == "darwin":
            candidates.extend(parent / "Clash Verge.app/Contents/MacOS/verge-mihomo"
                              for parent in (Path("/Applications"), Path.home() / "Applications"))
    for path in candidates:
        if path.is_file():
            return path.resolve()
    raise RuntimeError("找不到 Mihomo。请将 AI_ROUTE_MIHOMO 设为现有 verge-mihomo 的完整路径。")


def get(port, url):
    curl = shutil.which("curl.exe" if os.name == "nt" else "curl")
    if not curl:
        raise RuntimeError("找不到 curl。Windows 请确认 curl.exe 可以正常运行。")
    command = [
        curl, "-q", "-sS", "--compressed", "--http1.1", "--cookie", "",
        "--location", "--max-redirs", "5", "--proto-redir", "=https", "--noproxy", "",
        "--proxy", f"http://127.0.0.1:{port}", "--connect-timeout", "6", "--max-time", "12",
        "--user-agent", route.UA, "--write-out", "\n%{http_code}", url,
    ]
    try:
        proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return 0, ""
    body, _, status = proc.stdout.decode(errors="replace").rpartition("\n")
    return (int(status), body) if not proc.returncode and status.isdigit() else (0, "")


def check_node(port):
    first = get(port, CHECK_URLS[0])
    gemini = interpret_checks((first, (0, ""), (0, "")))[0]
    if not gemini or gemini in GEMINI_BLOCKED:
        return False
    return eligible(interpret_checks([first, get(port, CHECK_URLS[1]), get(port, CHECK_URLS[2])]))


def probe_batch(engine, nodes):
    ports = route.alloc_ports(len(nodes))
    config = {
        "mode": "rule", "ipv6": True, "allow-lan": False, "log-level": "silent",
        "proxies": nodes, "rules": ["MATCH,REJECT"],
        "listeners": [
            {"name": f"probe-{i}", "type": "http", "listen": "127.0.0.1", "port": port, "proxy": node["name"]}
            for i, (port, node) in enumerate(zip(ports, nodes))
        ],
    }
    with tempfile.TemporaryDirectory(prefix="clash-ai-probe-") as temp_dir:
        config_path = Path(temp_dir) / "config.yaml"
        config_path.write_bytes(encode(config))
        core = subprocess.Popen([str(engine), "-d", temp_dir, "-f", str(config_path)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            for _ in range(80):
                if core.poll() is not None:
                    raise RuntimeError("隔离测试内核无法加载节点")
                try:
                    with socket.create_connection(("127.0.0.1", ports[0]), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("隔离测试内核未启动")
            with concurrent.futures.ThreadPoolExecutor(max_workers=CHECK_WORKERS) as pool:
                return list(pool.map(check_node, ports))
        finally:
            if core.poll() is None:
                core.terminate()
                try:
                    core.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    core.kill()
                    core.wait()


def provider_payload(verified, nodes, port):
    filtered = [node for node in nodes if node_id(node) in verified]
    # This local endpoint does not implement CONNECT. An empty result cannot relay traffic.
    return {"proxies": filtered or [{"name": "暂无三项通过节点", "type": "http",
                                    "server": "127.0.0.1", "port": port}]}


class ProviderHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if not hmac.compare_digest(self.path.encode(), self.server.protected_path):
            self.send_error(404)
            return
        body = self.server.payload
        self.send_response(200)
        self.send_header("Content-Type", "application/yaml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def snapshot(paths):
    values = []
    for path in paths:
        try:
            stat = path.stat()
            values.append((stat.st_ino, stat.st_size, stat.st_mtime_ns))
        except FileNotFoundError:
            values.append(None)
    return values


def worker(directory):
    with route.lock(directory):
        watch(directory)


def watch(directory):
    settings_path = directory / "settings.json"
    stop_path = directory / "stop"
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    port = settings["port"]
    checkpoint = directory / "results.json"
    with ThreadingHTTPServer(("127.0.0.1", port), ProviderHandler) as server:
        server.payload = encode(provider_payload(set(), [], port))
        server.protected_path = f"/{settings['token']}/proxies".encode()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        known = set()
        expires_at = 0.0
        try:
            previous = json.loads(checkpoint.read_text(encoding="utf-8"))
            expires_at = previous["checked_at"] + REFRESH
            if time.time() < expires_at:
                known = set(previous["keys"])
        except (OSError, ValueError, KeyError):
            pass
        observed = None
        last_scan = 0.0
        last_error = None
        while not stop_path.exists():
            try:
                fingerprint = snapshot(paths) if observed is not None else None
                if fingerprint != observed or time.monotonic() - last_scan >= REFRESH or observed is None:
                    before = snapshot([settings_path])[0]
                    with settings_path.open(encoding="utf-8") as handle:
                        settings = json.load(handle)
                    engine = Path(settings["engine"])
                    nodes, inputs = collect_nodes(settings["sources"], Path(settings["clash_dir"]))
                    inputs[settings_path] = before
                    paths, beginning = list(inputs), list(inputs.values())
                    if snapshot(paths) != beginning:
                        raise SourceUpdated()
                    if time.time() >= expires_at:
                        known.clear()
                    server.payload = encode(provider_payload(known, nodes, port))
                    new = set()
                    for start in range(0, len(nodes), CHECK_WORKERS):
                        batch = nodes[start:start + CHECK_WORKERS]
                        try:
                            outcomes = probe_batch(engine, batch)
                        except RuntimeError:
                            # One unsupported node must not invalidate the other nodes in its batch.
                            outcomes = []
                            for node in batch:
                                try:
                                    outcomes.extend(probe_batch(engine, [node]))
                                except RuntimeError:
                                    outcomes.append(False)
                        new.update(node_id(node) for node, result in zip(batch, outcomes) if result)
                        if stop_path.exists() or snapshot(paths) != beginning:
                            break
                    else:
                        known = new
                        server.payload = encode(provider_payload(new, nodes, port))
                        checked_at = time.time()
                        expires_at = checked_at + REFRESH
                        exported = publish_result(directory, settings, nodes, new, checked_at)
                        observed = beginning
                        last_scan = time.monotonic()
                        last_error = None
                        print(f"完成筛选：{len(new)} / {len(nodes)} 个节点三项通过。", flush=True)
                        print(f"首次导入文件：{exported}", flush=True)
            except SourceUpdated:
                observed = None
            except (OSError, ValueError, RuntimeError, yaml.YAMLError) as error:
                if time.time() >= expires_at:
                    server.payload = encode(provider_payload(set(), [], port))
                if type(error) is not last_error:
                    print(f"筛选暂缓（{type(error).__name__}）。", flush=True)
                    last_error = type(error)
                time.sleep(15)
            time.sleep(4)


def discover_sources():
    for root in route.verge_dirs():
        if not (root / "profiles.yaml").is_file():
            continue
        _, profiles = route.parse_verge_profiles(root / "profiles.yaml")
        directory = (root / "profiles").resolve()
        sources = []
        for item in profiles:
            if item.get("type") not in ("remote", "local") or route._is_self_generated(item, root):
                continue
            path = (directory / item.get("file", "")).resolve()
            if not path.is_relative_to(directory) or not path.is_file() or not route._has_local_proxies(path):
                continue
            label = item.get("name") or path.stem
            head = path.read_text(encoding="utf-8-sig", errors="replace")[:8192]
            if "雪山·Link 三项通过" in head or "air-strict-verified-" in head:
                continue
            sources.append({"label": label, "file": str(path)})
        if sources:
            return root.resolve(), sources
    raise RuntimeError("未找到可用的 Clash 订阅缓存。请先在 Clash Verge 导入并刷新原订阅。")


def pick(sources):
    print("发现本机 Clash 订阅：")
    for index, source in enumerate(sources, 1):
        print(f"  [{index}] {source['label']}")
    raw = input("回车使用全部订阅，或输入编号（如 1,2）：").strip()
    if not raw:
        return sources
    try:
        indexes = list(dict.fromkeys(int(n) for n in re.split(r"[,，\s]+", raw)))
        if not all(1 <= n <= len(sources) for n in indexes):
            raise ValueError()
        return [sources[n - 1] for n in indexes]
    except ValueError as error:
        raise ValueError("请输入有效的订阅编号。") from error


def configure(directory, choose=False):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / "settings.json"
    existing = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if existing and not choose:
        return existing
    clash_dir, gathered = discover_sources()
    sources = pick(gathered)
    nodes, _ = collect_nodes(sources, clash_dir)
    if not nodes:
        raise RuntimeError("所选订阅没有可读取的候选节点。请先在 Clash 中刷新或加载源订阅。")
    settings = {
        "id": existing["id"] if existing else secrets.token_hex(7),
        "token": existing["token"] if existing else secrets.token_urlsafe(32),
        "port": existing["port"] if existing else route.alloc_ports(1)[0],
        "ports": [], "sources": sources, "clash_dir": str(clash_dir), "engine": str(find_executable()),
    }
    route.private_write(path, settings)
    return settings


def stage_runtime(directory):
    source_root = Path(__file__).resolve().parent
    target_root = directory / "runtime"
    for name in ("ai_strict.py", "ai_route.py", "vendor/pyyaml-6.0.3.zip"):
        source = source_root / name
        target = target_root / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        content = source.read_bytes()
        if target.is_file() and target.read_bytes() == content:
            continue
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as handle:
            pending = Path(handle.name)
            handle.write(content)
        try:
            pending.replace(target)
        finally:
            pending.unlink(missing_ok=True)
    return target_root / "ai_strict.py"


def entrypoint(directory, choose=False, foreground=False, stop_startup=False):
    from strict_startup import install_startup, remove_startup

    directory = directory.expanduser().resolve()
    if stop_startup:
        settings = json.loads((directory / "settings.json").read_text(encoding="utf-8"))
        (directory / "stop").touch()
        remove_startup(settings["id"])
        print("已关闭登录启动。当前检测批次结束后会停止。请在 Clash 中切回原订阅。")
        return
    settings = configure(directory, choose=choose)
    (directory / "stop").unlink(missing_ok=True)
    if foreground:
        print("正在筛选。完成后会显示带可用条数的 Clash 导入文件。", flush=True)
        worker(directory)
        return
    install_startup(directory, Path(sys.executable), stage_runtime(directory), settings["id"])
    print("已设置登录后启动。源订阅刷新会触发重筛。", flush=True)
    exported = completed_export(directory, settings)
    if exported is None:
        print("等候筛选完成后生成带可用条数的配置……", flush=True)
        deadline = time.monotonic() + EXPORT_WAIT
        while exported is None and time.monotonic() < deadline:
            time.sleep(2)
            exported = completed_export(directory, settings)
    if exported:
        print(f"首次使用请在 Clash Verge 导入并选中：\n{exported}", flush=True)
        print("在代理页手动选择一个三项通过的节点。没有可用节点时可切回原订阅。", flush=True)
    else:
        print(f"后台仍在检测。完成后会把文件生成到：\n{directory / EXPORT_DIR}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["serve"])
    parser.add_argument("--instance-dir", type=Path, required=True)
    worker(parser.parse_args().instance_dir)
