"""从本机 Clash 订阅筛选三项 AI 服务均通过的节点。"""
import concurrent.futures
from hashlib import sha256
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
CHECK_WORKERS = 4
EXPORT_DIR = "可导入配置"
NODE_EXCLUSION = re.compile(route.EXCLUDE_FILTER)


class SourceUpdated(RuntimeError):
    def __init__(self):
        super().__init__("检测期间源订阅发生了变化，请等刷新完成后重试。")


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


def provider_path(settings):
    return Path("proxy_provider") / f"{provider_name(settings)}-local.yaml"


def build_profile(settings):
    # Reuse the legacy tool's established routing and DNS defaults.
    base = route.profile(settings, [{"type": "local", "file": "unused"}])
    verified = provider_name(settings)
    group_name = route.name(settings, "三项通过 · 手动选线")
    base["proxy-providers"] = {
        verified: {
            "type": "file",
            "path": "./" + provider_path(settings).as_posix(),
            "interval": 60,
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
    profile = build_profile(settings)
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
    save_provider(settings, provider_payload(verified, nodes))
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


def provider_payload(verified, nodes):
    filtered = [node for node in nodes if node_id(node) in verified]
    # Mihomo rejects an empty provider update, so publish a native deny entry for zero.
    return {"proxies": filtered or [{"name": "暂无三项通过节点", "type": "reject"}]}


def save_provider(settings, payload):
    path = Path(settings["clash_dir"]) / provider_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        previous = read_yaml(path)
    except (OSError, ValueError, yaml.YAMLError):
        previous = None
    if previous != payload:
        route.private_write(path, payload)


def snapshot(paths):
    values = []
    for path in paths:
        try:
            stat = path.stat()
            values.append((stat.st_ino, stat.st_size, stat.st_mtime_ns))
        except FileNotFoundError:
            values.append(None)
    return values


def run_once(directory, settings):
    engine = Path(settings["engine"])
    nodes, inputs = collect_nodes(settings["sources"], Path(settings["clash_dir"]))
    paths, beginning = list(inputs), list(inputs.values())
    if not nodes:
        raise RuntimeError("所选订阅没有可读取的候选节点。请先在 Clash 中刷新原订阅。")
    print(f"开始筛选 {len(nodes)} 个节点。", flush=True)
    verified = set()
    for start in range(0, len(nodes), CHECK_WORKERS):
        batch = nodes[start:start + CHECK_WORKERS]
        try:
            outcomes = probe_batch(engine, batch)
        except RuntimeError:
            # Test nodes separately if one unsupported entry prevents starting the batch.
            outcomes = []
            for node in batch:
                try:
                    outcomes.extend(probe_batch(engine, [node]))
                except RuntimeError:
                    outcomes.append(False)
        verified.update(node_id(node) for node, result in zip(batch, outcomes) if result)
        if snapshot(paths) != beginning:
            raise SourceUpdated()
    exported = publish_result(directory, settings, nodes, verified, time.time())
    print(f"完成筛选：{len(verified)} / {len(nodes)} 个节点三项通过。", flush=True)
    return exported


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
        "ports": [], "sources": sources, "clash_dir": str(clash_dir), "engine": str(find_executable()),
    }
    route.private_write(path, settings)
    return settings


def entrypoint(directory, choose=False, stop_startup=False):
    directory = directory.expanduser().resolve()
    if stop_startup:
        from strict_startup import remove_startup

        settings_path = directory / "settings.json"
        if settings_path.is_file():
            settings = json.loads(settings_path.read_text(encoding="utf-8"))
            (directory / "stop").touch()
            remove_startup(settings["id"])
        print("已清理这份配置的旧版登录启动项。")
        return

    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with route.lock(directory):
        settings = configure(directory, choose=choose)
        exported = run_once(directory, settings)
    print(f"首次使用请在 Clash Verge 导入：\n{exported}", flush=True)
    print("已导入过这份配置时，Clash 会读取本次更新后的名单。", flush=True)
