# code-analyzer 使用教程

`code-analyzer` 用于一次性扫描 C/C++ 工程，并保存 Cppcheck、Flawfinder、
Splint 的原始报告、执行清单、HTML 索引和脱敏 ZIP。它不会自动安装软件、
运行构建、判断误报或修改被扫描的源码。默认还会从原生 XML、SARIF、CSV
和诊断日志派生非权威 review；review 不会覆盖原生证据，findings 与工具/
配置 diagnostics 始终分开。

## 1. 安装

在本项目根目录执行：

```bash
python3 -m pip install -e .
code-analyzer --version
```

需要 Python 3.11 或更高版本。没有安装命令入口时，也可以使用：

```bash
python3 -m code_analyzer --version
python3 run_code_analyzer.py --version
```

## 2. 检查运行环境

```bash
code-analyzer doctor
code-analyzer doctor --json
```

Doctor 会检查 Python、WSL、Ubuntu、`C.UTF-8` locale，以及三个分析器的
可执行文件和必需能力。它只给出 Ubuntu 24.04 安装建议，不会执行安装。

当前 Ubuntu 提供的 Cppcheck 2.13.0 虽然实际接受 `--xml-version=2`，但其
帮助页没有声明该参数时，doctor 会运行最小临时 canary；如果实际能力可用，
会记录为经 canary 验证的 `compatible`，而不是误判为不兼容。

## 3. 对话界面

在一个源码目录里直接运行 `code-analyzer`（交互式终端），或显式指定：

```bash
code-analyzer
code-analyzer tui /path/to/project
code-analyzer tui /path/to/project --config ./review-config.toml
```

界面就是一条对话：**一个滚动的记录 + 一个输入框**，没有表单，没有模式。你说的每
一句话是一个块，工具的每一次回答是一个块，一次扫描是一个可以展开的块，它中途要问
你的每一个问题也是同一条记录里的一轮。全部可以往上翻。

界面至少需要 80×24，且必须在 TTY 中运行；非 TTY 的无参数或 `tui` 调用退出 `2`。

### 3.1 谁在理解你输入的那句话

**只有两种输入走 0ms 的确定性快路**，因为只有这两种无歧义：

| 你输入 | 解析为 | 耗时 |
|---|---|---|
| `/scan ~/fw --llm-jobs 4` | 斜杠命令。**尾巴交给 `code-analyzer analyze` 自己的 parser**，所以它接受的 flag 与子命令逐字相同，`--llm-jobs 0` 也用同一句话拒绝 | 0ms |
| `~/fw/tfm` | 裸路径 → 提议扫描它（**只是提议**，仍要确认） | 0ms |
| **其余一切** | **自动交给模型**，不需要任何前缀 | 21–31 秒（实测） |

以前还有第三种：一张关键词表，在整行任意位置匹配动词。它被**删除**了。它是在用查表
冒充理解，而且能凭一个子串启动几小时的扫描——「帮我扫描一下这个目录」里那个「扫描」。

**三条边刻意保持确定性**，因为交给模型只会更差：

- **不存在的路径**：意图模型的 skill 声明 `allowed-tools: []`，它**没有文件系统**，
  修不了 `~/fwm` 这种错字。把最常见的键盘错误变成最贵的操作是荒谬的。
- **含 `manifest.json` 的目录**：五个读法、其中四个会写。模型拿到的输入和解析器一模一样，
  只会花二三十秒在同一份目录里挑同样五个候选。只升级**呈现**，不升级读者。
- **中文没有空格**：`扫描~/fw` 是**一个 token**，含 `/` 和 `~`，会被裸路径通道认领并
  死在「路径不存在」——而这正是中文操作员最自然的写法。所以加了 CJK 判据。

`parse()` 仍然不 import textual / `llm.*` / harness：`ASK` 是**数据**，这个模块从不调
`gate()` 或 `propose()`。所以主干在什么都没装、什么都连不上时依然回答。

### 3.2 模型能拿它理解到的东西做什么

目录（catalogue）从注册表**生成**，所以模型说得出的 action 一定存在。护栏逐条：

- 目录之外的 action 按名字丢弃；
- 提议的配置改动必须是真实叶子、可写、且过 `validate_config`；
- `llm.profile` / `llm.endpoint` / `llm.api_key_env` **一律拒绝**——三者都能通过校验，
  却会悄悄把会话指向计费的第三方，而计费警告读的正是 `llm.profile`，模型等于能关掉
  关于它自己的警告；
- **每一条丢弃都写明理由**；最多三步。

**只读的直接跑。** 一个步骤的 action 若声明了**不写入、不花钱、不阻塞**，就直接执行——
按代码审计，这是 `doctor` / `preflight` / `config` / `model` 四个。（决定 E5 当时写的是
「就这 3 个」，那时 `/model` 还不存在；它只向端点要一次模型列表，不发起生成，所以按同一条规则
落在同一侧。这个集合是从声明的效果**派生**的，不是一张手写名单。）其余全部确认一次，并在确认框里
**点名将要写入的文件**。带 `/set` 的步骤**永不自动执行**，无论其 action 策略：配置是实测中
模型最高频的错误面（它发明过 `llm.scanners=['memory-safety']`），而 `validate_config` 挡得住
不存在的叶子，挡不住一个合法但不是你要的值。

执行的永远是**你本来也能敲出来的那条斜杠命令**，所以确认检查只有一处，自动执行路径绕不过它。

**模型只路由，不回答。** 提不出操作时，块里显示它自己说的不确定之处，并指向 `/help`。
屏幕上永不出现模型的自由散文。

模型拿到的是：目录、当前路径、与默认值不同的配置项、以及被围栏标成 DATA 的那句话。
**拿不到 finding、拿不到分析器输出、拿不到源码**——`docs/platform-architecture.md` §2.3
那条硬规则不因这条通道放宽，skill 也不授予 `fs`。

### 3.2.1 等待、打断、排队

一次往返实测 **21–31 秒**（把 skill 内联进提示词之前是 58–79 秒——模型当时要调七次
`skill` 工具去取自己的说明，把六步预算全烧光）；`[llm] intent_reasoning` 打开之后，
模型会先想一会儿，实测到过 **52 秒**（输出 590 token，其中大部分是思维链）。所以等待
必须诚实：

```text
› 帮我看看哪些单元最值得先扫
  ↳ → 模型
  ⠹ 正在理解这句话… 24s · 模型在思考 · Ctrl+C 放弃
    qwen3.8:27b · ≈17.6 tok/s（估算） · 上次 21.7s（本会话测量）
    ▾ 思维链 · 4199 字符
    │ …

› 然后扫一下 ~/fw
  ↳ 排队中（1）
```

- 转圈的是**运转指示**，帧和流程图、CLI 用的是同一套（一个产品，一种待机动画），
  由 5Hz 的定时器推进：只靠秒表的话，一秒才动一次的计数器和卡死的计数器分不出来。
  底部状态栏同步转同一帧。`CODE_ANALYZER_NO_ANIMATION=1` 或 `TERM=dumb` 时它不再转动，
  但仍显示一个 `●`——「在跑」这件事不该因为关掉动画就消失。
- 两个阶段（`探测端点` / `等待模型的第一个 token`）都为真，**并且真的会切换**：闸门探测
  实测毫秒级，其后整整二三十秒都在等第一个 token，所以 lane 在发出请求那一刻回调前端改写
  这一行。此前它整段时间都写着「探测端点」。
- 秒表本身由已有的 1Hz 定时器保底，动画关掉时仍然走字。
- 「上次 N 秒」是**测量值并标注为测量**；首次提问不显示。**不发明 ETA。**
- **等待时的 tok/s 是估算，答完后的是测量，两者永不混淆。** 等待中的 `≈N tok/s（估算）`
  按 `字符 / 4`（预算用的同一除数）算，第一个 token 到达之后才出现；答案落地时换成
  provider 自己报的 `outputTokens ÷ 整个往返`，标成**（测量）**。同一条规则、同一套措辞在
  扫描界面的 `chat.Turn.speed()` 里已经用了很久——把估算当测量显示，等于凭空发明一个
  没人量过的吞吐。思维链**计入**这两个数：它按输出计费，不算进去会把一个会思考的模型
  报成慢好几倍。
- `Ctrl+C` 是**脱手不是杀死**：`HarnessRuntime` 只在通知回调里轮询取消谓词，SDK 没有
  cancel 句柄，所以实测 18–52 秒的首 token 窗口**真的打不断**。界面因此说明
  「请求可能仍在提供方那边跑，晚到的回答会被丢弃」，第三方计费时再加一句。
  全会话至多**一个**在飞的 provider 请求。
- 思考期间**可以继续敲**：自由文本排队并显示位置，`/命令` 与运行控制不排队、立即执行，
  `Esc` 清空队列。
- **不画运行块的操作也有指示**。`/doctor`、`/llm-doctor`、`/preflight`、`/serve` 这几个
  不是 `long_running`，屏幕上没有流程图可转；它们运行时底部状态栏显示
  `⠹ 运行中 12s · Ctrl+C 取消`。`/llm-doctor` 是一次真实生成（实测 18–52 秒），此前
  这段时间里屏幕上没有任何东西在动。

### 3.2.2 模型不可达时

四条机制：路由闸门用 `ROUTE_PROBE_SECONDS = 3.0`（扫描 preflight 仍是 15 秒）；
请求超时 `ROUTE_REQUEST_TIMEOUT = 120.0`（不再继承 600）；闸门结果按
`(endpoint, model)` 缓存（up 60 秒 / down 20 秒，都是**估算**；一次成功的回答直接刷新它）；
`CODE_ANALYZER_NO_MODEL=1` 在任何 socket 之前短路。

实测：网络黑洞时，**三句话共 6.4 秒**（此前 15 秒的超时要付两次、每句 30 秒，共 90 秒）。

```text
模型不可达：<原因>
  离线仍然可用：/help 列出全部命令；/scan <目录>、/preflight <目录> 直接可用；
  直接输入一个目录也可以。/llm-doctor 重新探测。
  你可能想要：/scan ~/fw      ← 仅当整行第一个 token 精确等于某个注册表名/别名
```

同一原因**只说一次**，重复时只有一行「模型仍不可达（同上）」——但**提示会保留**，因为它
说的是这一句话而不是这台主机。那条提示不是关键词表复活：它只精确匹配 token 0、返回的是
一个**字符串**而不是 `Intent`、`parse()` 够不到它、且必须你按回车。

**已接受的退化**：「扫描 ~/fw」在 GPU 主机关机时不再可用，只有 `/scan ~/fw` 可用。

ask 通道的证据写在 `~/.code-analyzer/ask`（或 `CODE_ANALYZER_ASK_ROOT`），保留最近 50 轮
——**不在你当前所在的目录**，否则每个错字都会在别人的项目里建一棵树。


### 3.2.3 连接的是哪个模型，跑多快

`/model`（别名 `/模型`）**不发起生成**——它读配置，并向端点要一次模型列表，就是 preflight
一直在做的那次请求。所以它是免费的、秒回的，模型也可以自己去跑它。

```text
› /model
qwen3.8:27b @ http://192.168.5.10:11434/v1
  模型：qwen3.8:27b
  端点：http://192.168.5.10:11434/v1（profile: gpu-host）
  运行时：可用 · SDK 0.1.1rc1
  凭据：可用（none (keyless)）
  连接：可达，端点列出 10 个模型；配置的这个在其中
  上下文窗口：配置 32768，端点提供 24576
    端点只提供 24576 个 token，而 [llm] context_window 配的是 32768：超出的提示词会被静默截断
  本会话测得的速度：
    · 一次生成：24.6 tok/s，整个请求 8.2s（/llm-doctor 实测，312s 前）
    · 理解一句话的往返：52.1s，11.3 tok/s（实测）
    · 扫描时的模型对话：18.3 tok/s（会话均值，实测）
```

- **速度只来自实测，没测过就说没测过。** 上面三行分别来自 `/llm-doctor` 的基准、上一次
  自由文本的往返、以及上一次扫描的模型对话；一条都没有时它直说「本会话还没有测到任何速度」，
  **不拿配置或历史猜一个数**。想要一个真数字就跑 `/llm-doctor`——那是一次真实生成
  （计费、实测 18–52 秒），所以它要你自己敲。
- **`/llm-doctor` 的结果现在也进对话。** 它一直在测 tok/s 和延迟，但此前只有 CLI 渲染，
  对话里只剩一行 `模型 @ 端点`。两个前端现在共用 `llm.doctor.describe()` 这一个渲染函数。
- **底部状态栏常驻显示** `qwen3.8:27b ✓ 24.6 tok/s`：名字、闸门上次的判定、以及测到的速度。
  它读的是闸门缓存，**自己从不探测**——状态栏不该能花掉一次网络往返。没探测过就只显示
  名字，不显示对错：「还没问过」是第三种状态，画成「不可达」是在撒谎。
- 思考中的那一行也带上模型名与实时速率：
  `qwen3.8:27b · ≈17.6 tok/s（估算） · 上次 21.7s（本会话测量）`。
- **答案落地的地方说明这次往返的代价**，就在提议块的第一行：

  ```text
  模型理解为（只读，直接执行）：
    qwen3.8:27b · 52.1s · 11.3 tok/s（测量） · 输出 590 token
    [x] /doctor
  ```

  这个数一直被测着，却从来没显示过——只有**下一次**等待会以「上次 21.7s」的形式提一句。

### 3.2.4 思维链

模型作答前的思考（运行时把它作为 `reasoning-delta` 单独发出，与答案的 `text-delta` 分开）
**有就显示，没有就不显示**。它一直都在被发出，此前被直接丢弃——所以把 `[llm] reasoning`
调到 off 以外的任何一档，都是在花生成预算买一段没人看得见的思考。

```text
› 帮我看看这棵树先做什么
  ⠹ 正在理解这句话… 14s · 模型在思考 · Ctrl+C 放弃
    qwen3.8:27b · 上次 21.7s（本会话测量）
    ▾ 思维链 · 412 字符
    │ 这句话没有给路径，所以主语是当前的源码树。
    │ 它问"先做什么"，不是"扫描"，所以 preflight 比 scan 更贴切。
```

- **两条通道，两个开关。** `[llm] reasoning` 是扫描器的（默认 `off`）：一个扫描器要在
  2000 token 的上限内交出一个 JSON 对象，而思考 token 计入同一个上限——实测一个 GLM
  在这上面烧掉 4000 token 然后什么都没返回。`[llm] intent_reasoning` 是决策通道的
  （默认 `low`）：那边的答案只有三行 JSON，预算不是约束，而思维链正是你在勾选一个
  会跑一下午的步骤之前想读的东西。
- **思维链永不与答案拼接。** 拼上去，每个单元的 JSON 都会解析失败。它是自己的 stream
  （`thinking`），在对话、扫描的模型对话面板和 `serve` 实时页上都是单独一段。
- **它按输出计费，所以按输出计数。** tok/s 与「输出 ~N tok」把思考字符一并算入——
  provider 自己的 `completion_tokens` 就是这么算的，只数答案会把一个会思考的模型
  报成慢好几倍。
- 显示是**有界**的：等待中只留最后 6 行，扫描面板里每个单元最多 24 行、8000 字符。
  完整的会话证据始终在报告目录的 `llm/sessions/` 下。

### 3.2.5 总体汇总

`/summarize`（别名 `/汇总`、`/总结`，以及 `code-analyzer summarize REPORT_DIR`）是流程的
最后一步：**一次**模型会话，读的是这次运行**自己的账本**——findings 的计数与最严重的
那一批、每个 producer 的覆盖率、关联候选项与验证器的判定、以及运行自己报告的完整性——
然后写出一个人在决定「所以要做什么」之前要读的那一页。

- **它读账本，不读源码。** 与验证器一样看得到 findings 的正文，但看不到任何一行源码、
  任何一个单元的内容。111,482 条 findings 的运行也能装进一个上下文窗口：计数是完整的，
  样本是有界的（最严重的 60 条，每个 (文件, 规则) 只取一条），而且它被明确告知计数才是
  完整的那一半。
- **它是意见层，和 `assess` 并排。** 写 `audit/summary.json` 与 `audit/summary.md`，
  authority 与 `audit/assessment.json` 同一个字符串：不改证据层的任何一行，不进质量门，
  不能移动退出码。provider 答不出来时退出码是 20，报告本身分毫不变。
- **覆盖度先于结论。** 技能里钉死了这一条：一次只预处理了 8% 翻译单元的运行，没有证明
  代码是干净的；这种情况下 `posture` 是 `blocked`，而且必须写进 `headline`，不能只藏在
  保留意见里。
- 五档结论：`clean` / `minor` / `serious` / `blocked` / `inconclusive`。模型编一个别的
  档位出来，会被记为 `inconclusive` 并在 `dropped` 里写明。

### 3.2.6 这一步在跑什么，模型说了什么

修补这一段可以很久——实测 TF-M 上配置器问模型问了 60 分钟——所以它不再只在展开的运行块里
出声：

- **折叠行说出它正等在哪个阶段**：`修补 · 问模型 · 已等 12:30`。此前折叠行只点名正在跑的
  *生产者*，于是一个独占整次运行的阶段一个字都不会出现，读起来和"扫描比较慢"完全一样。
  阶段词来自阶段自己发的 status（`问模型` / `试补丁` / `等你决定` / `重跑失败单元`），
  没有对应词就只显示阶段名——不猜。`审查`、`导出` 在大树上同样会静默好几分钟，一并适用。
- **每一轮的结论直接落进对话**，不用展开：

  ```text
  修补 · splint: configurator failed: agent step ceiling of 24 reached; the deterministic patch proceeds alone
  修补 · splint: 3/12 sampled unit(s) now reach Finished checking
  修补 · splint: attempt 2 partial; analysis reached 173/1588 (was 123); 1465 unit(s) superseded
  ```

  **失败的那一轮也说**——那恰恰是最该被看见的一条，此前它和成功的那轮长得一模一样。
  只有这四种事件（`consulted`/`probed`/`applied`/`rejected`）会这样，心跳不会：对话不是日志。
- **决策一被提出就广播**，而不是只广播答案。于是折叠行出现 `待决策 1`、`serve` 实时页同步、
  `events.jsonl` 里也留下"何时问的人"。此前走 TUI 这条路时，等人的那整段窗口里没有任何记录。
- 模型的提示词、工具调用、流式回复和思维链仍在运行块里（`Enter`/`F2` 展开），那里是全文。

### 3.3 配置

`/config` 列出已设的项与它们的来源（default / 某个 TOML / session），
`/config --all` 连同 59 个高级项一起列出，`/set <路径> <值>` 可以改 83 个 schema
叶子中的任意一个。值在你输入的地方就被校验——`FieldSpec.minimum` 第一次真正被读，
`llm.jobs 0` 当场被拒而不是留到 `validate_config`。

一处**诚实的例外**：`build.overrides` 是 83 个里唯一的表格型配置
（`[[build.overrides]]`），一行编辑器表达不了它，所以 `/set` 明确拒绝并说明只能在
TOML 里改，而不是假装能改。

`Ctrl+S` 写 TOML 快照（同目录临时文件 + 重载一致性校验 + 原子替换）。

### 3.4 运行块

一次扫描是对话里的一个可折叠块。折叠时是一行活摘要；`Enter` 展开是完整的流程图、
泳道进度条、速度条、逐 scanner 面板和模型自己的对话记录（`F6` 显示发送的提示词）。

```text
▼ 正在扫描 · llm-memory-safety copy.c · 85% · 已运行 03:32 · 静态 3/3 · LLM 1/2
     ✓ 发现                       1 文件 · 无 compile-db
   ├ ✓ cppcheck                 单元 1/1 · 4 findings
   ├ ⠦ llm-memory-safety        单元 1/2 · copy.c (medium)
   └→ ○ 修补 → ○ 稳定 → ○ 审查 → ○ 关联 → ○ 导出 → ○ 报告
   静态分析    ██████████████████████ 100%  3/3 工具
   LLM 扫描    ███████████░░░░░░░░░░░  50%  1/2 单元
   ⚡ qwen3.8:27b · 18.8 tok/s（估算） · 峰值 36.0 · 输入 15,772 · 输出 427 tok（测量）
```

**两种速度，永不混淆**：回复还在流入时只有字符可数，按 `字符/4`（预算用的同一除数）
给**估算**；provider 报回自己的 `outputTokens` 后换成 `输出 token / 会话耗时` 的
**测量**值。窗口过期就什么都不显示——停住的 provider 不该看起来很快。

运行结束后块折叠成一行：状态、退出码、用时、报告目录；历史留在上面可以往上翻。
**流程图是用这次运行真正使用的配置画的**——旧界面用的是会话配置，于是
`--llm-scanner llm-memory-safety` 会画出五个没人要的 scanner 一直停在「等待」。

### 3.5 运行中的按键与命令

| 输入 | 作用 |
|---|---|
| `/pause llm` `/resume static` | 暂停 / 恢复一条泳道（在下一个单元边界） |
| `/skip <producer>` | 跳过某个 producer 尚未开始的单元 |
| `/jobs 4` | 调整 LLM 并发 |
| `/retry` | 把未得到模型回答的单元作为新一轮重扫 |
| `/decide` | 把待决策的构建上下文补丁**重新完整陈述**一遍（逐项的勾选状态、evidence、探针结果）；`/decide 全部` 直接作答 |
| `Ctrl+C` | 放弃正在进行的理解 → 取消正在跑的操作 → 回答待答问题 → 退出（按此顺序） |
| `Esc` | 回到输入框；输入框为空时清空排队 |
| `F2` | 展开 / 折叠最后一个运行块 |
| `F5` / `F4` | 日志面板 / 日志过滤 |
| `F6` | 显示 / 隐藏发送给模型的提示词 |

这些以前是单字母键（`p P s + - d r`）。现在是可以被发现、补全、写进日志的名字——
每一次操作仍然以 `control/*` 事件写入 `events.jsonl` 与 `logs/runner.log`。

**底部状态栏**（输入框上面那一行）报告随时都想知道、又不值得占一个对话块的东西：模型思考
的秒数、运行进度百分比与 LLM 泳道是暂停还是在跑、`排队 N`、`● 配置未保存`、以及当前
`Ctrl+C` 会做什么。它一直是这么写的，但直到 2026-09-04 都**看不见**——它和 `Footer` 同样
`dock: bottom`，而 `Footer` 不让出最后一行，于是整条状态栏被画在页脚下面。现在两者各占一行。

### 3.6 对话记录落盘

整场对话写进 `~/.code-analyzer/sessions/<时间戳>.jsonl`：你输入的、解析成了什么
action、确认与否、结果指向哪个报告目录。与 `events.jsonl` 同性质——**进度日志，
不是证据**，不进共享包，不进 artifact 索引。`CODE_ANALYZER_NO_JOURNAL=1` 关掉它。
主目录不可写时它自动降级为不记录，绝不因此挡住一次扫描。

### 3.7 一处定义，两个前端

对话能做的每一件事，CLI 也能做，走的是同一个 action 注册表：
`doctor`、`llm-doctor`、`model`、`preflight`、`compile-db`、`analyze`、`llm-resume`、
`tools-resume`、`assess`、`summarize`、`rebuild-dashboard`、`recover-report`、`serve`、`config`。
其中 `preflight` 与 `config` 是上一轮重构才有的子命令，`model` 是这一轮的。

`code-analyzer <你说的一句话>` 也走同一个解析器，但**自由文本一律拒绝**（在 TTY 上也拒绝：
一次性 argv 不是对话），提示改用 `code-analyzer tui`。理由未变——无人值守绝不能调用
provider，provider 故障绝不能改变退出码——只是面从一个字面的 `/ask` 变成了每一个不认识的词。
**裸路径在非 TTY 下只打印它将要运行的那条命令然后退出 2**：一次扫描不是副作用。

**确认策略只影响对话界面。** `cli.py` 从不读 `Action.confirm`（`cli.py:305-312`），
无人值守的退出码不能因为审计而改变。

### 3.8 每个 action 会做什么（审计结论）

`confirm` 与 `auto_run` 是从声明的**效果**派生出来的属性，不是手写的字段——手写的字段会和
调用树不一致，而且确实不一致过：`rebuild-dashboard`、`recover-report`、`serve` 三个都曾标着
「从不确认」，却在重写 `manifest.json`（节点真相的唯一来源）或开着一个不会关的端口。

| action | 写入 | 花钱 | 阻塞 | 手敲时 | 模型推断时 |
|---|:--:|:--:|:--:|---|:--:|
| `doctor` | — | — | — | 直接跑 | **直接跑** |
| `preflight` | — | — | — | 直接跑 | **直接跑** |
| `config` | — | — | — | 直接跑 | **直接跑** |
| `model` | — | — | — | 直接跑 | **直接跑** |
| `llm-doctor` | — | ✔ | — | 直接跑 | 要确认 |
| `summarize` | 报告目录的 audit/ | ✔ | — | 要确认 | 要确认 |
| `compile-db` | CWD 与源码树内 | — | — | 要确认 | 要确认 |
| `scan` | 输出目录 + 缓存 | ✔ | — | 要确认 | 要确认 |
| `llm-resume` | 报告目录六个派生文件 | ✔ | — | 要确认 | 要确认 |
| `tools-resume` | 报告目录 | ✔ | ✔ | 要确认 | 要确认 |
| `assess` | 报告目录 | ✔ | — | 要确认 | 要确认 |
| `rebuild-dashboard` | `index.html` + `manifest.json` | — | — | 要确认 | 要确认 |
| `recover-report` | 六个派生文件 + 每次一个新 ZIP | — | — | 要确认 | 要确认 |
| `serve` | — | — | ✔ | 要确认 | 要确认 |

两栏不同，是因为同意有两种：**手敲即同意**（点了它的名），**模型推断不算同意**。
`llm-doctor` 不写文件，但它是一次真实的生成请求——计费、实测 18–52 秒——所以你敲它可以，
模型替你敲不行。

## 4. 开始扫描

最简单的调用：

```bash
code-analyzer analyze /path/to/c-project
```

例如：

```bash
code-analyzer analyze trusted-firmware-m
```

扫描进度实时写到 stderr，例如：

```text
[code-analyzer] discovering source files and build context
[code-analyzer] inventory ready: 42 files; compile database entries: 8
[code-analyzer] tool 1/3 cppcheck: starting
[code-analyzer] tool 1/3 cppcheck: unit 1/2 compile-db: scanning 8 files
[code-analyzer] tool 1/3 cppcheck: unit 1/2 compile-db: completed in 3.42s
[code-analyzer] run finished: status complete, exit code 0
```

在交互式终端中，两条进度消息之间会显示一个原地旋转的状态行和已运行时间，
例如 `⠹ active 00:18 · ... scanning ...`，用于确认长时间扫描仍在继续。输出被
重定向、由 CI 捕获或终端为 `dumb` 时会自动退回普通逐行文本，不会写入 ANSI
控制字符。需要手动关闭动画时：

```bash
CODE_ANALYZER_NO_ANIMATION=1 code-analyzer analyze ./project
```

stdout 始终只输出最终私有报告目录。因此脚本可以安全捕获路径，同时让进度
继续显示在终端：

```bash
run_dir=$(code-analyzer analyze ./project)
echo "报告目录：$run_dir"
```

### 4.1 跑几个小时的扫描要脱离终端会话

从一个交互会话里用 `nohup … &` 甚至 `setsid` 起的长扫描，会随会话一起消失（2026-09-04
的 TF-M 全量审查在 480 分钟里的第 423 分钟就是这样没的）。交给一个不属于会话的监督者：

```bash
UNIT=code-analyzer-$(date -u +%Y%m%dT%H%M%SZ)
systemd-run --user --unit=$UNIT --working-directory="$PWD" \
  --setenv=PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin" \
  -p StandardOutput=append:$HOME/.code-analyzer/launch/$UNIT.log \
  -p StandardError=append:$HOME/.code-analyzer/launch/$UNIT.log \
  "$PWD/.venv/bin/code-analyzer" analyze /path/to/project --config runs/juliet-review.toml --build-assist-yes
systemctl --user status $UNIT        # 还在跑吗
systemctl --user stop $UNIT          # 停：SIGTERM 走 Ctrl+C 的路，manifest 记 interrupted
```

报告目录才是检查点：被杀的运行只损失最后一个单元之后的壁钟，`recover-report` 从原生证据
重建派生产物，`llm-resume` 接着扫没调度到的单元。`runs/` 下放着两份现成配置：
`runs/juliet-review.toml`（12 个文件、四类 CWE、有 bad/good 标准答案的短示例）和
`runs/tfm-review.toml`（TF-M 全量、8 小时）。

## 5. Compile database

自动模式会在以下有界位置查找并校验 `compile_commands.json`，不会跟随符号
链接，也不会因此运行 CMake 或构建命令：

- `SOURCE/compile_commands.json`
- `SOURCE/build*`、`SOURCE/cmake-build-*`、`SOURCE/out`
- `SOURCE.parent/build`、`SOURCE.parent/out` 下最多三层

有多个候选时，依次按源码 TU 覆盖数、有效工作目录比例和修改时间选择。候选
诊断与最终选择记录在 `manifest.json` 的 `compile_database.discovery` 中。
缺失时，`analyze` 在 stderr 给出下一条命令并继续降级扫描；stdout 仍只包含
报告目录。

只读检查（不会执行生成）：

```bash
code-analyzer compile-db ./project --json
```

若已找到有效数据库，普通 `compile-db` 只输出其绝对路径。CMake 工程可由向导
只运行 configure，默认输出目录为 `SOURCE/build/code-analyzer`：

```bash
code-analyzer compile-db ./project --method cmake
code-analyzer compile-db ./project --method cmake --generator Ninja --yes
code-analyzer compile-db ./project --method cmake --preset linux-debug --yes
code-analyzer compile-db ./project --method cmake \
  --cmake-arg=-DCMAKE_TOOLCHAIN_FILE=/opt/toolchain.cmake --yes
```

向导会强制传入 `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`，但不会执行
`cmake --build`、清理 build 目录或安装 CMake/Ninja/Make。自定义构建必须同时
给出预期产物和完整 argv：

```bash
code-analyzer compile-db ./project \
  --method command \
  --expected-db ./project/compile_commands.json \
  --yes \
  -- bear -- make -j8
```

命令以 `shell=False` 执行。交互终端在展示 cwd、完整 argv、输出路径和影响后
询问 `[y/N]`；非交互环境只有显式 `--yes` 才执行。生成日志保存在
`code-analyzer-reports/compile-db/`，成功后输出可复制的 `analyze` 命令与
`[build]` TOML 片段，但不会修改项目配置。

`compile-db` 的退出码为：`0` 表示找到或成功生成并验证，`10` 表示仅给出引导
或用户取消，`20` 表示生成失败/超时/产物验证失败，`2` 表示参数或路径错误，
`130` 表示用户中断。

显式指定数据库：

```bash
code-analyzer analyze ./project \
  --compile-db ./build/compile_commands.json
```

禁用数据库：

```bash
code-analyzer analyze ./project --no-compile-db
```

数据库缺失或被禁用时仍会扫描，但 manifest 会记录
`analysis_context: "degraded"`。

有有效数据库时，Splint 默认只扫描数据库覆盖的 C TU/配置，未覆盖 C 文件写入
`inputs/splint-not-in-build.txt`，不算 completed 或 unscheduled。Cppcheck 仍会
对数据库外 inventory 做 fallback，Flawfinder 始终覆盖完整 inventory：

```bash
code-analyzer analyze ./project --splint-scope auto
code-analyzer analyze ./project --splint-scope build
code-analyzer analyze ./project --splint-scope inventory
```

## 6. 选择分析器

默认请求三个工具。只运行一个或两个工具：

```bash
code-analyzer analyze ./project --tool cppcheck

code-analyzer analyze ./project \
  --tool cppcheck \
  --tool flawfinder
```

未选择的工具也会出现在 manifest 中，状态为 `not_requested`。

## 7. 输出目录

```bash
code-analyzer analyze ./project \
  --output-root /tmp/code-review-reports
```

相对输出路径相对于当前工作目录。每次运行都会创建唯一目录，不覆盖或自动
删除旧报告。

## 8. 提供 fallback 构建参数

```bash
code-analyzer analyze ./project \
  --no-compile-db \
  --include ./project/include \
  --system-include /opt/sdk/include \
  --define PRODUCT_VERSION=2 \
  --define FEATURE_X \
  --undefine LEGACY_MODE \
  --c-standard c11 \
  --cpp-standard c++20 \
  --cppcheck-platform unix64
```

这些参数只用于未被 compile database 覆盖的 fallback 扫描。

### 8.1 让工具自己找出缺的构建上下文

没有 compile database 时，Splint 常常在第一条 `#include` 就死掉：头文件明明在树里，
只是没人告诉它去哪找。`[build] assist`（默认 `propose`）让运行在静态工具跑完后
多走一个**修补循环**：

1. **诊断**：汇总失败单元记录下的原因——缺哪些头文件、哪些 `#error`、几处解析错误。
2. **推断**（确定性代码）：只提出树能证明的东西——唯一地携带某个缺失头文件的目录成为
   `-I`；同名头文件出现在多个板级目录时，按失败文件所在子树给出 `[[build.overrides]]`；
   保留名警告是唯一失败原因时提出 `report_reserved_names = false`；缺的是 glibc 的
   `gnu/stubs-32.h` 时提出 `-D __x86_64__`（预选）；树里根本没有的其他头文件
   可以生成**空的桩头文件**（默认不勾选，永远由代码生成、放在报告目录内、排在 `-I` 最后）。

   **`gnu/stubs-32.h` 这一条是主机证明的，不是猜的。** Splint 自带的预处理器不预定义任何
   架构宏，于是 glibc 的 `gnu/stubs.h` 在 64 位主机上去找 32 位那份清单，而它没有安装——
   任何 `#include <stdio.h>` 的单元都死在 `features.h`。Juliet 子集 2026-09-04 那次就是
   10/10 单元全死于此，而对话框里唯一的选项是一个不勾选的桩头文件。缺失的名字说明 glibc
   走到了这一分支，`platform.machine()` 说明装的是哪一份：`-D __x86_64__` 让 glibc 选中真
   实存在的 `stubs-64.h`，比用空文件把分支藏起来诚实。表里没有的主机架构仍按外部头文件
   处理（可桩、不预选）。
3. **咨询模型**（8.2 节）：只要 `[llm]` 端点可达就会问一次，与 `llm.enabled` 无关。
4. **探针**：先在 ≤ `assist_probe_units`（默认 12）个失败单元上试跑补丁，报告有几个
   现在能到达 `Finished checking`。
5. **决定**：TUI 弹出逐项勾选的对话框；终端上是 `[y/N]`；无 TTY 的运行只记录不应用，
   除非给了 `--build-assist-yes`。`assist = "auto"` 只在补丁全部来自确定性推断且探针有
   改善时自动应用。
   ```text
   Build-context patch (build-context, round 1): splint: round 1: 3 item(s)
      1 [x] -I platform/include  satisfies 987 unit(s)  (deterministic)
      2 [ ] stub psa/crypto.h  the tree carries no psa/crypto.h  (llm)
      3 [ ] stub cmsis_compiler.h  external toolchain header  (llm)
     probe: 5/12 sampled unit(s) now preprocess
     impact: re-runs only the failed units into new unit directories; …
   Apply and re-run? (y=已勾选的 · 编号 1,3 · 范围 1-6 · 全部 · 回车或 n 全拒绝)
   ```

   **选项带编号，提示语说清能答什么。** `y` 只取预选项；`2,3`、`1-6`、`全部` 才能取到它
   画成**未勾选**的那些。这一条 2026-09-04 才真正接上，而且分三处才补齐：在那之前答案
   只有 y/n 两种（于是「默认不勾选」的桩头文件根本选不中），选项**没有编号**（于是"输入
   编号"无从下手），而两个前端的 decider 都只读 `answer.yes`、把解析出来的选择丢掉。
   一棵没有工具链的树（TF-M：1588 个 Splint 单元里 1465 个死在 `psa/crypto.h` 之类的
   头文件上）恰恰只能靠这些桩头文件过预处理。**两个前端现在共用 `ask.selection` 这一套
   词汇**——在对话里管用而在终端上不管用的答案，比一个只认 y 的对话框更糟。
   对话框滚上去了也不要紧：`/decide` 会把它原样重述一遍（读的是同一个问题块，不是另写一份），
   `/decide 全部` 则一步作答。状态栏在有待答问题时一直显示「等你回答上面的问题」。
   **在对话框上敲斜杠命令仍然是命令，不是答案**——此前待答问题会吞掉一切输入，而对一个
   `select` 问题来说「既不是 y 也不是编号」等于**拒绝**，所以想问一句 `/help` 就把补丁扔了。
   只对答案是封闭集合的问题这样处理；`text` 问题问的是路径或参数，`/usr/include` 在那里
   是合法答案而不是命令。
6. **重跑**：只重跑失败单元，作为 attempt 2 写进**新的**单元目录；原尝试保留并标记
   `superseded_by`，审查表中对应行的 `evidence_context` 带 `/superseded` 后缀，
   dashboard 可按"已被替代的尝试"过滤。

```bash
code-analyzer analyze ./project --no-compile-db --build-assist propose        # 询问（默认）
code-analyzer analyze ./project --no-compile-db --build-assist-yes            # 无人值守：应用预选项
code-analyzer analyze ./project --build-assist off                            # 关闭
code-analyzer tools-resume ./reports/<slug>/<run> --tool splint               # 事后续跑同一循环
```

证据全部在报告目录里：`inputs/build-context/r<N>/` 下有 `diagnosis.json`、`patch.json`、
`probe.json`、`llm.json`、`decision.json`、`applied-config.toml`、`stubs/`；
`suggested-config.toml` 是可以直接粘进项目 TOML 的 `[build]` 片段；`manifest.json` 的
`build_context` 记录每一轮的前后对比。循环**从不**改写项目自己的 `.code-analyzer.toml`、
不往源码树写任何文件、不运行构建命令、不安装工具。

`tools-resume` 从上一轮之后继续：无人值守时只记录了补丁的运行，事后在终端里确认一次
即可应用并重新推导审查报告。

### 8.2 LLM 配置器

确定性推断解决不了"这个子树到底按哪块板编译"、"`#error` 要的宏该是什么值"、
"哪些缺失头文件真的是外部 SDK"这类问题。`build-context-configurator` 技能把诊断
（只有计数、头文件名与目录名，没有源码正文）交给 `[llm]` 端点的模型，允许它只读地翻
几个头文件，然后返回一个 JSON 提议。提议里的每一项都经过与手写 TOML 相同的校验：
路径必须是树内目录、`match` 必须命中至少一个文件、宏定义必须符合 `NAME[=VALUE]`、
桩头文件名必须来自诊断的 external 列表；不合规的项被丢弃并逐条记录在
`llm/sessions/build-context-configurator/r<N>/proposal.json` 的 `problems` 里。模型提出的
项在对话框里标为 **LLM**，探针没有改善时默认不勾选，且**永远**不会被 `auto` 模式
自动应用。第三方端点会在决策摘要里注明"诊断已离开本机"。

排除路径或选择读取 `.gitignore`：

```bash
code-analyzer analyze ./project \
  --exclude "fixtures/broken/**" \
  --exclude "generated/test.c" \
  --respect-gitignore
```

默认不读取 `.gitignore`。

## 9. 超时设置

```bash
code-analyzer analyze ./project \
  --cppcheck-timeout 7200 \
  --flawfinder-timeout 1800 \
  --splint-tu-timeout 60 \
  --splint-total-timeout 14400 \
  --splint-jobs 4 \
  --splint-heartbeat 10 \
  --termination-grace 5
```

所有时间单位都是秒。超时后会终止对应进程组并继续其他任务；预算耗尽后未
启动的 pass、shard 或 TU 会记录为 `unscheduled`。

## 10. 配置文件

项目配置可放在 `SOURCE/.code-analyzer.toml`，也可显式指定：

```bash
code-analyzer analyze ./project --config ./review-config.toml
```

示例：

```toml
config_schema_version = 2

[run]
output_root = "./reports"
profile = "exhaustive"
shareable_export = true
termination_grace_seconds = 5

[source]
include = ["**/*"]
exclude = ["fixtures/**"]
follow_symlinks = false
respect_gitignore = false
hash_algorithm = "sha256"

[build]
compile_database_mode = "auto"
c_standard = "c11"
cpp_standard = "c++20"
cppcheck_platform = "unix64"
include = ["include"]
system_include = []
define = ["PRODUCT=1"]
undefine = []
assist = "propose"            # off | propose | auto（8.1 节）
assist_rounds = 1
assist_probe_units = 12
approval_timeout_seconds = 0  # 0 = 一直等操作者
stub_headers = true

[[build.overrides]]           # 子树专属的 include / define
match = "platform/ext/target/arm/rse/**"
include = ["platform/ext/target/arm/rse/common/partition"]

[review]
enabled = true
fail_on = "none"
max_markdown_findings = 200

[tools.cppcheck]
enabled = true
executable = "cppcheck"
timeout_seconds = 7200

[tools.flawfinder]
enabled = true
executable = "flawfinder"
timeout_seconds = 1800

[tools.splint]
enabled = true
executable = "splint"
tu_timeout_seconds = 60
total_timeout_seconds = 14400
scope = "auto"
jobs = 1
heartbeat_seconds = 10
mode = "weak"                 # weak | standard | checks | strict
report_reserved_names = true
try_to_recover = true
skip_system_headers = true

[tools.gcc]                   # gcc -fanalyzer，逐个 C 文件编译；需要 GCC 13 或更新
enabled = true
executable = "gcc"            # 交叉编译器也行，如 "arm-none-eabi-gcc"
tu_timeout_seconds = 120
total_timeout_seconds = 14400
jobs = 4
heartbeat_seconds = 10
```

配置优先级是：内建默认值、小于 `SOURCE/.code-analyzer.toml`、小于显式
`--config`、小于 CLI 参数。TOML 路径相对于配置文件，CLI 路径相对于当前
工作目录。

### 10.1 `respect_gitignore` 支持哪些规则

`[source] respect_gitignore` 默认 `false`。打开后，扫描按 Git 的语义排除
被忽略的路径：

- **规则来源**：只读源码树内部的 `.gitignore`，每一层目录都读。不读
  `.git/info/exclude`，不读全局 `core.excludesFile`，也不看 index —— 它们
  在被扫描的树之外，读了会让同一份源码在两台机器上得到不同的扫描范围。
- **规则语义**：注释、空行、`!` 取反、`\#` 与 `\!` 转义、未转义的行尾空格、
  目录专用的结尾 `/`、开头或中间的 `/` 表示相对本层 `.gitignore` 锚定、
  `*`、`?`、`[abc]`、`[!abc]`、POSIX 字符类（`[[:digit:]]`、`[[:upper:]]`
  等十二种），以及跨目录的 `**`（`**/x`、`x/**`、`a/**/b`）。
- **优先级**：深层 `.gitignore` 覆盖浅层，同一文件内最后匹配的规则生效。
  与 Git 一致，父目录已被排除时，子文件的取反规则不能把它救回来。
- **谁更大**：`[source] exclude`、内建的默认排除目录（`.git`、`node_modules`、
  `build` 等）以及位于源码树内部的报告输出目录，优先级都高于 `.gitignore`
  的取反规则。
- **读不到规则时**：存在但读不出的 `.gitignore` 记为一条范围异常，本次扫描
  的范围判定为不完整（第 13 节），而不是当作"没有规则"继续。

## 11. 查看结果

运行目录主要包含：

```text
manifest.json
index.html
review/summary.json
review/summary.md
inputs/
logs/runner.log
tools/cppcheck/
tools/flawfinder/
tools/splint/
exports/<run-id>-shareable.zip
```

- `index.html`：单文件离线审计报告，支持中英文切换。阅读顺序为审计概览、
  扫描范围与缺口、候选核验、AI 辅助总结、原始发现，最后是统计、执行和诊断附录。
  运行状态、证据收集完整性、扫描范围完整性和质量门禁分别展示；完成不表示代码安全。
  候选与发现采用五列列表和行内展开，完整理由、原生等级、规则、CWE、指纹及
  证据链接保留在展开区。候选与成员支持双向定位，查看成员会清除冲突筛选，
  并可返回原筛选。默认显示全部证据上下文。
- `review/summary.json`：review schema v3 的完整派生数据；Dashboard 仍兼容 v1、v2。
- `review/summary.md`：与 HTML 阅读重点一致的摘要；章节、字段及关键状态为中英双语，
  原始证据保留原语言。发现和候选分别受 `review.max_markdown_findings` 限制，
  截断数量及完整数据入口会明确列出。
- `audit/summary.json`、`audit/summary.md`：可选的 AI 总结及双语结构文本。
  报告只读取已有总结，不自动调用模型。摘要输入指纹一致、输入变化或脱敏、
  无法核验、总结缺失或损坏、最近生成失败均明确区分；生成失败不会把上次成功
  总结作为本次结果展示。模型意见不改变证据、门禁或退出码。
- `manifest.json`：正式、机器可读的执行契约。
- `tools/cppcheck/*/report.xml`：Cppcheck 原始报告。
- `tools/flawfinder/*/report.sarif`：Flawfinder 原始报告。
- `tools/splint/*/report.csv`：Splint 原始报告。
- `exports/*.zip`：机器路径、用户名和主机路径脱敏后的共享包。非核心坏报告会
  被安全省略并记录，导出状态为 `partial`。
- `inputs/source-inventory.json`：本次扫描读到的文件清单，外加两次源码发现
  各自的异常记录（`discovery` 是分析前那次，`recheck` 是分析后的稳定性复查；
  运行被中断时 `recheck` 为 `null`）。每条异常有相对路径、操作类型（`read`、
  `stat`、`walk`、`gitignore`）、错误码和原因。`manifest.json` 的
  `source_inventory.scope` 只放汇总计数与 `complete` 判定。
- `inputs/sanitizer-map.private.json`：只在私有目录保存，不进入 ZIP。

HTML 最多内嵌 2,000 条发现，按引擎保留配额；关联候选和诊断也各有 2,000 条上限。
列表区分全量、已内嵌和筛选命中的数量。未内嵌的成员以缺项数量和指纹提示，
完整数据仍在对应 JSON 文件中；基于内嵌数据的图表会注明统计范围。
候选和发现分别分页。浏览器打印会展开当前筛选下的全部已内嵌结果及详情，
保留筛选范围和截断说明，结束后恢复原分页和展开状态。

`analyze`、`assess`、`summarize` 和续跑结束后会同步刷新阅读产物。
`rebuild-dashboard` 仍只重建 HTML；历史报告需要同步更新文本时使用 `recover-report`，
该命令从已有证据离线重建，不调用模型或扫描器。共享导出的 HTML 和 Markdown
使用同一份脱敏数据重新生成，未随包提供的证据会标注为省略或不可用。

共享 ZIP 仍可能包含源码片段和业务内容，分享前需要自行评估。

### 代码审查分级参考

报告的代码审查分级参考为
`datas/NXP_iMXRT700-AVA_TP_v1.1 (1).pdf`（SHA-256：
`54c9cff44e72b489ab95f5f309ee9043508cc7657fb662092c6fc57b19540f35`）
第 7 章，重点采用 7.4.1 “Security Levels”和 7.4.2 “Issue
Categorization”（PDF 第 26–29 页）的四级定义：`Information`、`Style`、
`Warning`、`Error`。

`review_level` 只对原生等级名称完全匹配上述四级的 finding 直接映射；
Flawfinder 数值风险等级、Splint 以及其他工具专用等级标为 `unmapped`，并保留
`original_severity` 和既有 normalized `severity`。Dashboard 以参考分级作为
findings 的主要维度（构成图、筛选与列），参考文档本身的元数据只保留在
`review/summary.json` 与内嵌数据中，不在页面显式展示；`--fail-on` 仍使用
normalized severity，以保持现有配置兼容。PDF 明确要求结合人工核验，因此任何
工具等级都不自动等同于已确认漏洞或误报。

### 重建离线 Dashboard

如果现有运行目录中的 `index.html` 缺失或来自旧版本，可只重建 Dashboard，
无需重新执行任何分析器：

```bash
code-analyzer rebuild-dashboard /path/to/report-directory
```

该命令从必需的 `manifest.json` 和可选的 `review/summary.json` 生成新的
`index.html`，并同步 manifest 中该页面的大小和 SHA-256。其他 artifacts、
运行状态、退出码和原生 XML/SARIF/CSV 证据不会改变。参数必须是解压后的完整
运行目录；共享 ZIP 不会被原地修改。

### 恢复完整派生报告

如果旧运行因为单个坏 XML/SARIF/CSV 导致 review、Dashboard 或共享导出缺失，
可执行：

```bash
code-analyzer recover-report /path/to/report-directory
```

恢复只读取 manifest、source inventory 和有效原生 artifacts，不运行分析器、
不修改源码或原生证据。它重建 schema v3 review、Markdown、Dashboard，并创建
带 recovery 时间戳的新共享 ZIP；旧 ZIP 不会覆盖。原扫描的工具状态、整体状态、
退出码及开始/结束时间保持不变，manifest 另记恢复审计和派生文件 SHA-256。
成功时退出 `0`，stdout 只输出恢复后的 `index.html` 绝对路径；无效目录退出 `2`。

## 12. LLM 专家 scanner（第二条检测路径）

LLM 层默认**关闭**：一次可能耗时数小时的扫描，绝不能是 `analyze .` 顺手触发的结果。
启用后，六个专家 scanner 各自独立复审每一个扫描单元——彼此不可见，也看不到静态工具
的结果。它们是**第一层检测器**，不是静态结果的复核者。

| Scanner | 范围 |
|---|---|
| `llm-memory-safety` | 空间/时间：越界、不安全拷贝、空指针、生命周期、未初始化、栈使用 |
| `llm-undefined-behavior` | 算术/语义：整数溢出、符号与宽度转换、对齐与别名、移位与求值顺序 |
| `llm-resource-error` | 资源泄漏、错误路径未清理、未检查返回值、句柄误用 |
| `llm-security` | 认证、输入校验、协议解析、硬编码密钥、信息泄露、固件更新、调试后门、密码学 |
| `llm-firmware-concurrency` | ISR 竞态、`volatile`、原子性、RTOS 同步、看门狗、MMIO、DMA、超时、复位 |
| `llm-logic` | 闭合四类：`state-machine` / `inverted-condition` / `dead-code` / `unreachable-branch` |

### 12.0 选 provider profile

内置三个 profile，各自只提供 `endpoint` / `model` / `api_key_env` 三个默认值，任何显式设置
的同名键都优先于它：

| profile | 端点 | 模型 | 源码离开本机 |
|---|---|---|---|
| `gpu-host`（默认） | 本网段 GPU 主机 `192.168.5.10:11434` | `qwen3.8:27b` | 否 |
| `gpu-host-uncensored` | 同上 | `qwen3_8_uncensored:latest` | 否 |
| `openrouter` | `openrouter.ai/api/v1` | `stealth/ox-alpha` | **是** |

`gpu-host-uncensored` 是同一台机器上换一个未做安全对齐的模型。被扫描的源码按定义就是
「漏洞形状」的——一个写全的缓冲区溢出正是 memory-safety scanner 要看的东西——对齐模型
可能以拒答回应，而拒答在解析层就是一份不可解析的响应，整个单元作废。用哪个模型评审代码
是操作者的决定，每次运行的 `manifest.json` 都记录了实际用的是哪一个。

其它 provider 用 `--llm-endpoint` / `--llm-model` 直接指定即可，不需要新 profile。

### 12.1 先体检，再扫描

```bash
code-analyzer llm-doctor ./project --llm-profile gpu-host
```

它会列出端点上的模型、确认配置的模型确实在其中、核对**回复上盖的模型名**是否就是它
（这两件事不是一回事：端点可能列出 A 却用 B 回答）、比较端点实际提供的 context window
与配置值（更小的窗口会**静默截断** prompt，scanner 会去评审一段被砍掉的代码）、实测一次
请求的 tok/s，并按本次源码树的确定性单元计划估算全扫壁钟。任一项不通过时退出码 `20`。

### 12.2 扫描

```bash
code-analyzer analyze ./project --llm --llm-profile gpu-host
```

预算有四道闸：单元步数、模型往返次数、token 账本、总壁钟 deadline。任何一道用尽时，
剩余单元记为 `unscheduled` 并如实写进覆盖率——**不会**截断上下文去硬塞。
`total_prompt_tokens` / `total_completion_tokens` 是**单个 scanner** 的基数，未显式设置
时按启用 scanner 数线性放大；显式设置则原样使用。

**调度顺序：先按风险层，层内按扫描器分组。** 每个扫描器的每次会话都以同一段技能文本
开头，Ollama 会复用这段共同前缀的 KV cache——在 gpu-host 上实测，与上一请求共享前
4 200 个 token 的请求耗时 4s，不共享的 21s。2026-09-05 之前的顺序是逐单元轮换全部扫描
器，几乎每次请求都打散缓存：Juliet 子集 8 并发只有每分钟 0.7 次会话。同一层内所有单元
排名相同，所以分组不让任何更高风险的单元多等。

### 12.3 续扫与验证

运行**中**，TUI 的 `r` 键（或 `serve` 页面的"重试 LLM"）把未得到模型回答的单元——
断路器或预算未调度的、传输/提供方失败的——作为新一轮在本次运行内重跑，断路器重新
合上，`llm/plan.json` 记一条 `decided_by: "operator"` 的轮次。运行**结束后**同样的
单元交给 `llm-resume`。


```bash
code-analyzer llm-resume ./reports/<run>     # 补扫 unscheduled / interrupted 的单元
code-analyzer assess     ./reports/<run>     # 第二层 validator 对关联候选逐个判定
```

`llm-resume` 重放该次运行**自己存下的 prompt**（`llm/units/<unit_id>.json`），而不是
按今天的源码重新规划——否则同一个 unit_id 下会混进不同的代码。它确实会调用 scanner，
因此在 manifest 里标记 `analyzers_invoked: true`，与永不调用分析器的 `recover-report`
明确区分。

`assess` 产出 `audit/assessment.json` 中的 `verdict`：`CONFIRMED` / `LIKELY` /
`UNCERTAIN` / `FALSE_POSITIVE`。它**永不**改动 `review/summary.json`，也不影响退出码。

### 12.4 门禁与章程

LLM 发现在 `review/summary.json` 中带 `gate_eligible: false`，默认**不影响退出码**——
一条幻觉出来的 critical 不该让任何人的流水线失败。团队若为自己的仓库明确选择了另一种
取舍，可以打开：

```toml
[review]
fail_on = "high"
gate_includes_llm = true
```

### 12.5 源码会离开本机吗？

第三方端点还有两件事要知道：`[llm] reasoning = "low"` 之类的推理档位会作为请求参数
传给 provider（始终思考的模型拒绝 `off`，思考 token 计入 `max_completion_tokens`，
给足 4000 以上）；`jobs` 超过 provider 的并发配额时会收到 HTTP 429，单元以
`provider RATE_LIMIT` 失败，运行中按 `-` 降低并发、按 `r` 重试即可。


用 `gpu-host` 这类本地 profile 时不会。切换到第三方 profile（如 `openrouter`）时，
被扫描的固件源码会发送给该服务商及其背后的模型提供方；CLI 与 `llm-doctor` 都会打印
这条警告。API key 只通过**环境变量名**配置（`api_key_env`），绝不写进 TOML、
`manifest.json`、`inputs/effective-config.toml` 或共享 ZIP。

## 13. 退出码

| 退出码 | 含义 |
|---:|---|
| `0` | 所有请求且适用的工具完成，扫描范围完整，源码稳定，脱敏导出成功或已禁用 |
| `1` | 完整运行命中显式 `--fail-on` severity gate |
| `10` | 至少有一个有效报告，但某些工具、子单元、扫描范围、源码稳定性或导出有问题 |
| `20` | 没有请求且适用的工具产生有效报告 |
| `2` | CLI、配置、输入、compile database 或输出路径错误 |
| `130` | 用户中断：`Ctrl+C`，或监督进程发来的 `SIGTERM`（`systemctl stop`、`tmux kill-pane`）——两者走同一条路，manifest 记为 `interrupted`，各条通道都有交代 |

默认 `--fail-on none`，findings 不影响退出码。只有运行原本完整时才应用显式
severity gate；错误优先级为 `130 > 2 > 20 > 10 > 1 > 0`。可用
`--no-review` 禁用派生层，或用 `--fail-on medium|high|critical` 启用门禁。

扫描范围也参与判定。源码发现期间读不到某个文件、进不去某个目录，或者读不出
某个 `.gitignore`，这次扫描就覆盖了源码树中未知的一部分：还有有效报告时是
`10`，一个有效报告都没有时是 `20`。导出成功不会把它改回 `0`。分析结束后的
稳定性复查也一样：复查读不到的文件记为"无法验证"，不算作被删除，两次发现都
漏掉同一个目录时源码稳定性记为未知而不是稳定。异常逐条记录在
`inputs/source-inventory.json`，CLI、TUI、实时页面和离线报告都会说出同一句
话；此时报告里的覆盖率分母是"已发现的文件"，不是整棵源码树。

"无法验证"是双向的：某个文件只在一次发现里读不到，另一次读到了，既不算被
删除也不算新增——文件一直都在，变的是我们能不能读它。这类路径记在
`changes.unverified` 里，源码稳定性记为未知。
