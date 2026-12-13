# net-scope

运行时网络拓扑与服务状态唯一事实源（SSOT）及 Web/PWA 面板，遵循 `SCOPE.md` 状态机与权限治理规范。

## 核心原则

- **只读探测**：严格遵循 `scope.yaml` 的 `may_probe` / `may_record` 权限；所有远端目标 `may_act` 均为 `false`。
- **不采集敏感信息**：不读取或暴露密码、私钥、token、API key。
- **状态机**：每条事实自动判定 `corroborated` / `observed` / `stale` / `disputed` / `unknown` / `asserted`，并自动检测运行时与 `scope.yaml` 静态声明之间的漂移（drift）。
- **受管服务 + 按需审计**：常驻轮询仅探测 `scope.yaml` 中登记的受管服务（含 `managed_by` 维护归属）；需要排查未登记进程/容器/LaunchAgent 时通过 `POST /api/audit` 按需全量审计。

## 接口（前端与 Agent 共用）

- `GET /` — 实时拓扑、受管服务、代理切换与事实账本 Web 面板
- `GET /api/snapshot` — 完整运行时快照 JSON（Agent 推荐直接读取此接口）
- `GET /api/facts?domain=&status=&target=` — 按域 / 状态 / 目标筛选事实
- `GET /api/topology` — 实时节点与链路图
- `GET /api/scope` — 当前 `scope.yaml` 与漂移列表
- `POST /api/probe` — 立即触发一轮重新探测
- `POST /api/audit` — 按需扫描本机未纳管的监听端口、容器与 LaunchAgent
- `POST /api/ingest` — 接收已授权观测点（`scope.yaml` 中 `may_record: true`）主动 Push 上报的只读观测，自动参与多源印证（`corroborated` / `disputed`）
- `POST /api/proxy/select` — 切换本机 `sing-box` Clash API 生效出站节点
- `POST /api/proxy/delay` — 测试各候选代理节点实时延迟
- `GET /api/health` — 健康检查

## 多源印证：在 Linux 节点上启用 Push 上报

`clients/node-push.py` 零外部依赖（仅用系统 Python 3 标准库），每 60s 将节点 LAN IP、默认网关、`mihomo` 状态和代理出口 IP 上报给 Hub，无需开放入站 SSH：

```bash
mkdir -p ~/.local/bin ~/.config/systemd/user
cp clients/node-push.py ~/.local/bin/
cp clients/net-scope-push.{service,timer} ~/.config/systemd/user/
chmod +x ~/.local/bin/node-push.py
# 编辑 ~/.config/systemd/user/net-scope-push.service 中的 NET_SCOPE_HUB 与 NET_SCOPE_VANTAGE
systemctl --user daemon-reload
systemctl --user enable --now net-scope-push.timer
NET_SCOPE_HUB=http://<hub-ip>:8787/api/ingest NET_SCOPE_VANTAGE=<node-id> ~/.local/bin/node-push.py
```

## Docker 一键复用（GHCR 双架构镜像）

在任意运行 `sing-box` / `mihomo` + `Tailscale` 的 Linux 宿主机上，无需 `git clone`，直接拉取镜像即可运行：

```bash
docker run -d --name net-scope --restart unless-stopped \
  --network host \
  -v /var/run/tailscale/tailscaled.sock:/var/run/tailscale/tailscaled.sock:ro \
  -e NET_SCOPE_HOST_ID=<node-id> \
  -e NET_SCOPE_CLASH_API=http://127.0.0.1:9090 \
  -e NET_SCOPE_PROXY_URL=http://127.0.0.1:7890 \
  ghcr.io/dysnom1a/net-scope:latest
```

如需自定义 `scope.yaml` 权限与漂移检测，追加 `-v /path/to/scope.yaml:/config/scope.yaml:ro` 即可。

## 本地运行

```bash
cp scope.example.yaml /path/to/your/scope.yaml
uv sync
NET_SCOPE_FILE=/path/to/your/scope.yaml uv run python -m net_scope.server --once        # 单次探测并输出 JSON
NET_SCOPE_FILE=/path/to/your/scope.yaml uv run python -m net_scope.server --port 8787   # 启动常驻服务
```

## 环境变量

- `NET_SCOPE_FILE`：`scope.yaml` 路径（默认 `~/work/entities/scope.yaml`）
- `NET_SCOPE_HOST` / `NET_SCOPE_PORT`：监听地址与端口（默认 `0.0.0.0:8787`）
- `NET_SCOPE_INTERVAL`：轮询周期秒数（默认 `60`）
- `NET_SCOPE_SSL_CERT` / `NET_SCOPE_SSL_KEY` / `NET_SCOPE_HTTPS_PORT`：可选 HTTPS 监听（供移动端 PWA 安装）
