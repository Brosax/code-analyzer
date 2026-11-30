# 断网沙箱

在本机上跑一份与外网隔断的 code-analyzer：分析器容器没有网卡（`network_mode: none`，只有 `lo`），
唯一的出口是一个 unix socket，经桥接容器只放行模型网关的 `/litellm/*`；唯一的入口是本机
`127.0.0.1:8766` 上的网页。

```
浏览器 ──127.0.0.1:8766──▶ bridge(Caddy) ──web.sock──▶ analyzer: 127.0.0.1:8766  网页
analyzer: 127.0.0.1:4000 ──model.sock──▶ bridge ──▶ 192.168.5.34:8787/litellm/*  只此一条
                                         bridge 对其他路径一律 403（/、/code-analyzer/、hermes…）
```

## 用法

```bash
deploy/sandbox/sandbox.sh up      # 构建并启动；网页 http://127.0.0.1:8766/
deploy/sandbox/sandbox.sh check   # 验证：只有 lo、直连全部失败、模型通道可用、其他路径 403
deploy/sandbox/sandbox.sh run doctor   # 在沙箱里跑一次性命令
deploy/sandbox/sandbox.sh logs
deploy/sandbox/sandbox.sh down
```

- 状态全在 `~/.code-analyzer-sandbox/`（`SANDBOX_HOME` 可改）：`data/` 是沙箱的
  `CODE_ANALYZER_HOME`（settings.toml、上传的源码、评估），`bridge/` 放两个 socket。与本机的
  `~/.code-analyzer` 互不相通。
- 第一次 `up` 会生成 `data/settings.toml`：端点 `http://127.0.0.1:4000/litellm/v1`，模型名取自本机
  settings.toml。网关 key 运行时从 `~/.code-analyzer/model.env` 读入（`MODEL_ENV` 可改），不进镜像。
- 换网关：`MODEL_GATEWAY=host:port deploy/sandbox/sandbox.sh up`。
- 局域网入口：bench 网关（LowCostBaseStation 的 `station/tools/gateway/Caddyfile`）把
  `http://192.168.5.34:8787/code-analyzer-sandbox/` 去前缀转到 `127.0.0.1:8766`，主页上有
  “Code Analyzer (sandbox)” 卡片。页面检查 Host，所以 settings.toml 里的 `web_url` 必须是这个地址
  （第一次 `up` 默认写入，`SANDBOX_WEB_URL` 可改）。网关关了 admin，改完要
  `systemctl --user restart bench-gateway`。
- 两个容器都是只读根文件系统、`cap_drop: ALL`、`no-new-privileges`、uid 1000；分析器另限 8 GB
  内存、512 进程。桥接容器额外保留 `NET_BIND_SERVICE`：官方 caddy 二进制带这个文件能力，
  不在边界集里会 exec 失败。

## 注意

- 只有网页（v3）走 settings.toml。旧命令 `code-analyzer model` / `analyze --llm` 读的是另一套
  LLM 配置，沙箱里它们连不上模型（会显示 Network is unreachable），这是预期的。
- 隔离针对的是被审查的代码；能操作 Docker 的人（docker 组）本身就等于宿主机 root。
- 网关并发会 500：本机网页和沙箱同时审查时可能撞上。
