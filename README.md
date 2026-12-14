# AI 分流工具

为 Clash Verge Rev / Mihomo 读取本地已有订阅，实测筛选干净的 AI 节点，并在 Clash Verge「订阅」页为每个订阅生成对应的 `<原订阅名> AI（可用 N 条）` 卡片，平时无需后台常驻脚本。

- **一订阅一卡片**：自动扫描 Clash Verge Rev 中已有的多份订阅（支持远程与本地配置），通过运行中的内核逐个实测节点，生成 `原订阅名 AI（可用 N 条）` 本地订阅卡片并写入 Clash Verge 订阅列表（自动备份 `profiles.yaml.bak`）。
- **不断网兜底**：每张 AI 卡片内部包含 `AI 美国优选`、`AI 合格节点` 和 `AI 自动兜底`（`url-test`），绝不使用 `REJECT` 兜底；即使可用节点为 `0` 条，AI 流量也会自动走 `AI 自动兜底` 保持网络可用。
- **探测标准**：要求匿名访问 Google 首页直接返回 HTTP 200 且含 Google 首页标题（排除地区跳转和验证页），并通过 Cloudflare trace 确认真实出口国家。
- **分流规则**：Google（含 YouTube）、OpenAI 和 Anthropic 走 `AI` 组；中国大陆和局域网流量直连；其余海外流量走该订阅对应的 `海外` / `海外自动` 组。

## 快速开始

1. 保持 Clash Verge Rev 正常运行（里面已有你的原始订阅）。
2. 在 macOS 双击 `运行.command`，在 Windows 双击 `start.cmd`；也可直接执行 `python3 ai_route.py`（Windows 用 `py -3 ai_route.py`）。
3. 脚本会自动探测所有订阅里的可用 AI 节点，为每个订阅生成 `xxx AI（可用 N 条）` 卡片并写入 Clash Verge 订阅列表，完成后自动恢复内核当前配置并退出。
4. 重启 Clash Verge（macOS 按 `Cmd+Q` 退出再打开），在「订阅」页即可看到并直接切换使用，平时无需后台挂着脚本。

> 如果你仍需要后台持续巡检动态切换，可执行 `python3 ai_route.py watch`。

完整说明、控制接口及异常恢复方法见[使用说明](./使用说明.md)。生成的配置含订阅凭据，请仅在本机保存。
