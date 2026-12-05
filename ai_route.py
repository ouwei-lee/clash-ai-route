#!/usr/bin/env python3
"""在本机 Clash Verge Rev / Mihomo 上按实测结果选择 AI 出口。仅用 Python 标准库。"""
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

WORKERS = 3
INTERVAL = 300
STATE = Path.home() / ".ai-route"
CONFIG = "AI分流.yaml"
GEO_RULE = "AND,((NOT,((DOMAIN-REGEX,[.][a-zA-Z][a-zA-Z0-9-]*[.]?$))),(GEOIP,google,no-resolve))"
TLS = ssl.create_default_context()


def make_settings():
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(WORKERS):
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
    return {"id": secrets.token_hex(4), "password": secrets.token_urlsafe(28), "ports": ports}


def name(settings, kind):
    return "AI路由-" + settings["id"] + " · " + kind


def profile(s, urls):
    if not urls:
        raise ValueError("需要至少一个订阅")
    providers = {}
    for i, url in enumerate(urls, 1):
        key = "air-" + s["id"] + "-" + str(i)
        providers[key] = {"type": "http", "url": url, "interval": 86400,
                          "path": "./proxy_provider/" + key + ".yaml",
                          "override": {"additional-prefix": "S%d | " % i},
                          "exclude-filter": "剩余流量|套餐到期|距离下次|流量重置|官网地址",
                          "health-check": {"enable": True, "lazy": True, "interval": 300,
                                           "url": "https://cp.cloudflare.com/generate_204"}}
    sources = list(providers)
    ai, general, auto = [name(s, k) for k in ("AI", "海外", "海外自动")]

    def selector(group):
        return {"name": group, "type": "select", "proxies": ["REJECT"],
                "use": sources, "empty-fallback": "REJECT"}

    groups = [selector(ai),
              {"name": auto, "type": "url-test", "use": sources[-1:],
               "url": "https://cp.cloudflare.com/generate_204", "interval": 300,
               "expected-status": 204, "tolerance": 45, "empty-fallback": "REJECT"},
              {"name": general, "type": "select", "proxies": [auto], "use": sources[-1:]}]
    listeners = []
    for i, port in enumerate(s["ports"]):
        group = name(s, "探测" + str(i))
        groups.append(dict(selector(group), hidden=True))
        listeners.append({"name": "probe-" + s["id"] + "-" + str(i), "type": "http",
                          "listen": "127.0.0.1", "port": port, "proxy": group,
                          "users": [{"username": "probe", "password": s["password"]}]})
    rules = ["GEOSITE,private,DIRECT"]
    for prefix in ["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16",
                   "169.254.0.0/16","224.0.0.0/4","::1/128","fc00::/7","fe80::/10","ff00::/8"]:
        rules.append(("IP-CIDR6," if ":" in prefix else "IP-CIDR,") + prefix + ",DIRECT,no-resolve")
    for category in ("google","google-cn","youtube","openai","anthropic"):
        rules.append("GEOSITE," + category + "," + ai)
    rules += [GEO_RULE + "," + ai, "GEOSITE,cn,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT",
              "GEOIP,CN,DIRECT", "MATCH," + general]
    return {"mode":"rule", "allow-lan":False, "geodata-mode":True, "tun":{"enable":True},
            "dns":{"enable":True, "enhanced-mode":"fake-ip",
                   "nameserver":["https://dns.alidns.com/dns-query","https://doh.pub/dns-query"]},
            "proxy-providers":providers,"proxy-groups":groups,"listeners":listeners,"rules":rules}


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
        ranked[node] = (0 if cc == "US" else 1, median + jitter + (len(latest)-len(times))*350)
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
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Controller:
    def __init__(self, endpoint, token):
        self.endpoint, self.token = endpoint, token

    def request(self, path, data=None):
        if self.endpoint.startswith("/"):
            c = UnixHTTP(self.endpoint)
        else:
            host, port = self.endpoint.rsplit(":",1)
            if host not in ("localhost","127.0.0.1"):
                raise ValueError("控制接口必须在本机")
            c = http.client.HTTPConnection(host,int(port),timeout=5)
        try:
            headers={"Content-Type":"application/json"}
            if self.token:headers["Authorization"]="Bearer "+self.token
            c.request("PUT" if data is not None else "GET", path,
                      json.dumps(data).encode() if data is not None else None, headers)
            resp=c.getresponse()
            if not 200<=resp.status<300:raise RuntimeError("控制接口 HTTP "+str(resp.status))
            raw=resp.read()
            return json.loads(raw) if raw else None
        finally:c.close()

    def group(self, group):
        return self.request("/proxies/"+quote(group,safe=""))

    def select(self, group, node):
        self.request("/proxies/"+quote(group,safe=""),{"name":node})


def connect(s):
    custom=os.environ.get("AI_ROUTE_CONTROLLER")
    candidates=[custom] if custom else []
    if not custom:
        if os.name=="posix":
            candidates += [f"/var/run/clash-verge-service/users/{os.getuid()}/verge-mihomo.sock",
                           str(Path(tempfile.gettempdir())/"verge-mihomo.sock"),"/tmp/verge-mihomo.sock"]
        candidates.append("127.0.0.1:9090")
    for address in candidates:
        if address.startswith("/") and not Path(address).is_socket():continue
        api=Controller(address,os.environ.get("AI_ROUTE_SECRET",""))
        try:
            if api.group(name(s,"AI"))["type"]=="Selector":return api
        except (OSError,RuntimeError,ValueError,http.client.HTTPException):continue
    raise RuntimeError("未找到已启用的 AI 分流配置。检查导入、控制接口地址和密钥。")


def get_page(port, password, host, path, limit):
    auth=base64.b64encode(("probe:"+password).encode()).decode()
    conn=http.client.HTTPSConnection("127.0.0.1",port,timeout=5,context=TLS)
    conn.set_tunnel(host,443,{"Host":host+":443","Proxy-Authorization":"Basic "+auth})
    try:
        start=time.monotonic()
        conn.request("GET",path,headers={"Host":host,"User-Agent":"Mozilla/5.0","Accept-Encoding":"identity","Connection":"close"})
        r=conn.getresponse()
        elapsed=(time.monotonic()-start)*1000
        return r.status, r.read(limit) if r.status==200 else b"", elapsed
    finally:conn.close()


def try_probe(s, api, lane, node):
    api.select(name(s,"探测"+str(lane)),node)
    port=s["ports"][lane]
    try:
        code,body,ms=get_page(port,s["password"],"www.google.com","/",196608)
        if code!=200:return None,"Google HTTP "+str(code)
        if not re.search(rb"<title[^>]*>\s*Google\s*</title>",body,re.I):
            return None,"非 Google 搜索首页"
        code,body,_=get_page(port,s["password"],"www.cloudflare.com","/cdn-cgi/trace",8192)
        loc=re.search(rb"(?m)^loc=([A-Z]{2})\s*$",body)
        if code!=200 or not loc:return None,"无法验证出口地区"
        return (loc[1].decode(),round(ms)),"合格"
    except (OSError,http.client.HTTPException):
        return None,"连接或证书检查失败"


def probe(s, api, lane, node):
    sample, why = try_probe(s, api, lane, node)
    if sample is None and why == "连接或证书检查失败":
        time.sleep(0.5)
        return try_probe(s, api, lane, node)
    return sample, why


def sweep(s,api,nodes,history,current):
    ai=name(s,"AI")
    # Each lane owns a different selector; ordinary application traffic uses none of them.
    def lane_work(lane,items):
        for node in items:
            sample,why=probe(s,api,lane,node)
            yield node,sample,why
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        lanes=[lane_work(i,nodes[i::WORKERS]) for i in range(WORKERS)]
        pending={pool.submit(next,it,None):it for it in lanes}
        while pending:
            done,_=concurrent.futures.wait(pending,return_when=concurrent.futures.FIRST_COMPLETED)
            for task in done:
                it=pending.pop(task);result=task.result()
                if result is None:continue
                node,sample,why=result
                previous=history.get(node,[])
                history[node]=(previous+[sample])[-5:]
                if current==node and (not sample or not previous or not previous[-1] or previous[-1][0]!=sample[0]):
                    api.select(ai,"REJECT");current=None
                print(" ",node,("%s %d ms"%sample) if sample else why,flush=True)
                pending[pool.submit(next,it,None)]=it
    for lane in range(WORKERS):
        api.select(name(s,"探测"+str(lane)),"REJECT")
    return current


def monitor(s,api):
    ai=name(s,"AI");current=None;history={}
    policy=SwitchPolicy()
    api.select(ai,"REJECT")
    try:
        rounds=0
        while True:
            group=api.group(ai)
            sources = api.request("/providers/proxies")["providers"]
            raw_nodes = {node["name"]:node for key,src in sources.items()
                         if key.startswith("air-"+s["id"]+"-") for node in src.get("proxies",[])}
            invalid={"direct","reject","rejectdrop","pass","compatible","dns","selector","urltest","fallback","loadbalance","relay"}
            nodes=[n for n in group["all"] if n!="REJECT" and
                   n in raw_nodes and raw_nodes[n].get("type","").lower() not in invalid]
            history={n:h for n,h in history.items() if n in nodes}
            if current in nodes:nodes.remove(current);nodes.insert(0,current)
            print(time.strftime("%H:%M:%S"),"检测",len(nodes),"个候选",flush=True)
            current=sweep(s,api,nodes,history,current)
            active = any(ai in (c.get("chains") or []) for c in api.request("/connections")["connections"])
            choice = policy.choose(history,current,time.monotonic(),active)
            if api.group(ai).get("now") != (choice or "REJECT"):
                api.select(ai,choice or "REJECT")
            current = choice
            print("AI 出口：",current or "等待合格节点",history[current][-1] if current else "",flush=True)
            rounds+=1
            time.sleep(2 if rounds==1 else (15 if not nodes else INTERVAL))
    finally:
        try:api.select(ai,"REJECT")
        except (OSError,RuntimeError,http.client.HTTPException):pass


def private_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(json.dumps(data,indent=2,ensure_ascii=False).encode())
        f.flush();os.fsync(f.fileno())
    os.replace(f.name,path)


@contextlib.contextmanager
def lock(state):
    with (state/".lock").open("a+b") as f:
        try:
            if os.name=="nt":
                import msvcrt
                if not f.tell():f.write(b"0");f.flush()
                f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:raise RuntimeError("此目录已有巡检脚本运行")
        yield


def setup(state):
    path=state/"settings.json"
    s=json.loads(path.read_text(encoding="utf-8")) if path.exists() else make_settings()
    print("依次输入 Clash/Mihomo 格式的 HTTPS 订阅地址；输入时隐藏。最后一个订阅用于其他海外网站。")
    urls=[]
    while True:
        u=getpass.getpass("订阅 %d（直接回车结束）："%(len(urls)+1)).strip()
        if not u:break
        if urlsplit(u).scheme!="https" or not urlsplit(u).hostname:raise ValueError("仅支持 HTTPS 订阅地址")
        if u not in urls:urls.append(u)
    cfg=profile(s,urls)
    private_write(path,s)
    private_write(state/CONFIG,cfg)
    print("请在 Clash Verge 导入并启用本地文件：",state/CONFIG)
    print("打开 Rule 和 TUN。以后改订阅再次 setup 后，请重新导入新文件。")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["setup","run"],nargs="?",default="run")
    parser.add_argument("--state",type=Path,default=STATE)
    args=parser.parse_args()
    os.umask(0o077);state=args.state.expanduser().resolve();state.mkdir(mode=0o700,parents=True,exist_ok=True)
    with lock(state):
        if args.action=="setup" or not (state/"settings.json").exists():
            setup(state)
            if args.action=="setup":return
            input("导入并启用后按回车开始巡检：")
        s=json.loads((state/"settings.json").read_text(encoding="utf-8"))
        while True:
            try:
                api=connect(s)
                print("已连接内核。保持运行；Ctrl+C 结束巡检并暂停 AI 出口。")
                monitor(s,api)
            except (OSError,RuntimeError,http.client.HTTPException) as err:
                print("等待控制接口，15 秒后重试：",err,flush=True)
                time.sleep(15)


if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:print("\n已停止。")
    except (ValueError,RuntimeError,OSError,http.client.HTTPException) as e:
        print("未完成：",e,file=sys.stderr);sys.exit(1)
