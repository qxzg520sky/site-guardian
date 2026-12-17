# Site Guardian（AI 站点巡护员）

> 一套常驻服务器的 **AI 人工智能巡护（巡检 + 告警）工具**：像一个 7×24 在岗的保安，自动探测这台机器上所有站点的可用性、证书、整机资源、进程、数据库连通、备份与错误日志，对 PHP 目录做静态 WebShell（恶意脚本）查杀；再把原始采集结果交给 **大模型归纳成中文巡护结论**（没配模型时规则引擎兜底分级），通过 **邮件 / Webhook / 短信 / 本地报告** 推给你。内置带登录的网页面板，状态、站点、配置、历史报告和改密都在网页上点，不用反复敲命令行。

- **AI 人工智能巡护**：接入 OpenAI 兼容大模型（DeepSeek、通义、智谱、Moonshot、本机 Ollama 等），把原始状态与日志归纳成「正常 / 需关注 / 紧急」结论、问题依据和处理建议；未配置模型时由规则引擎兜底，不会空转；
- **AI 日志溯源**：自动采集 Nginx 访问 / 错误日志、MySQL 慢查询 / 错误日志、系统登录日志与系统日志，解析状态码分布、高频路径 / 来源 IP、可疑探测、爆破登录与慢查询；再把线索交给大模型做「现象 → 攻击者 → 根因 → 建议」的精简溯源分析，攻击者段汇总主要来源 IP、行为与频次；区分攻击扫描、业务报错、资源不足、配置缺失与数据库慢查询；哪些日志喂给模型可勾选（默认仅访问/错误/登录三类），未勾选项仍采集展示，喂入先裁剪、对外只发短摘要，控制调用费用；
- **常驻定时巡护**：服务内置后台守护线程，按设定间隔自动巡检，上一轮没跑完不会重复触发；也可在面板一键手动触发，不依赖系统 cron；
- **语言无关**：站点巡检只从外部探测，不耦合站点技术栈；
- **零第三方依赖**：仅用 Python 3.8+ 标准库，小内存服务器也能跑；
- **只读优先**：采集链路不重启服务、不改文件、不动数据库；查杀只读取、不删改；
- **带网页面板**：会话登录、首登强制改密、面板内随时改密、站点与配置可视化编辑；综述按 Markdown 排版渲染；
- **自动发现站点**：自动探测机器上的 Nginx / Apache 与面板环境，从站点配置和网站根目录里把网站找成候选，勾选一键纳管；手动录入只用于少数特殊情况；纳入时站点目录自动加入木马查杀范围；
- **中英双语**：面板中英文一键切换，选择存在浏览器本地，默认跟随系统语言；
- **可插拔通知**：邮件 SMTP、企业微信 / 钉钉 / 飞书 / Server酱 / Bark / Telegram Webhook、短信（预留）、本地 Markdown/JSON 报告；
- **告警去重冷却**：同一问题在冷却时间内不重复轰炸，短信只发紧急级别。

---

## 界面预览

### 登录页

网页表单登录（不是浏览器弹出的那种原生密码框），登录成功后下发 HttpOnly 会话 Cookie。

![登录页](docs/screenshots/login.png)

### 巡检概览

整机状态与每个站点的状态卡片，绿 / 黄 / 红标出 正常 / 需关注 / 紧急，顶部是本轮综述（大模型或规则引擎生成）。

![巡检概览](docs/screenshots/overview.png)

### AI 日志溯源

综述下方是「AI 日志溯源」卡片：模型把访问 / 错误 / 数据库 / 登录各类日志串起来，按 **现象 → 攻击者 → 根因 → 建议** 四段给出溯源结论，攻击者段点明主要来源真实 IP、行为（爆破 / 敏感路径扫描 / 高频访问）与频次；整机条目里可展开看状态码分布、高频路径、来源 IP、可疑探测、爆破登录与慢查询等聚合线索。

![AI 日志溯源](docs/screenshots/trail-ai.png)

### 站点管理

表单增删改要巡检的站点，保存直接回写 `sites.json`，不用手改 JSON。点「扫描发现」会自动探测当前服务器环境（Web 服务器、面板、配置目录、网站根目录），把找到的站点列成候选：已在清单里的标「已纳管」，其余勾选后「纳入选中」即可批量加进来；新站点的根目录会自动补进 WebShell 查杀扫描范围。

![站点管理](docs/screenshots/sites.png)

自动发现候选列表：顶部显示探测到的 Web 服务器与面板，每行标注来源（Nginx 配置 / Apache 配置 / 目录兜底）、站点根目录和是否已纳管。

![自动发现候选](docs/screenshots/sites-discover.png)

### 配置与账户安全

阈值、大模型、通知渠道都能在页面修改，密钥回显打码；底部「账户安全」卡片可随时修改面板密码。

![配置与账户安全](docs/screenshots/config-account.png)

「纳入 AI 分析的日志」按类型勾选：勾上的日志才会喂给大模型做溯源分析，未勾选项仍在面板采集展示。默认只勾访问、错误、登录三类高频线索，其余按需勾回，用来控制模型调用费用。

![日志勾选配置](docs/screenshots/config-trail-checks.png)

### 历史报告

回看每一轮报告的评级、站点数、紧急 / 需关注数量，点「查看」展开检查项详情。**每轮巡检独立留档**，报告按 `YYYY-MM-DD_HHMMSS.json/.md` 命名，同一天多轮互不覆盖，历史记录逐条累加，列表按时间倒序。

![历史报告](docs/screenshots/history.png)

---

## 一、工作流程

```
 sites.json 站点清单 ──┐
                       ├─► 采集层（只读）
 config.json 全局配置 ─┘    ├─ HTTP 状态码 / 耗时 / 重定向
                            ├─ TLS 证书剩余天数
                            ├─ 磁盘 / inode / 内存 / 负载
                            ├─ systemd 服务 / 指定进程 / 连接数
                            ├─ 数据库端口连通探测
                            ├─ 备份目录最新文件年龄与大小
                            ├─ Web 错误日志分级统计
                            ├─ Nginx / MySQL / 登录 / 系统日志溯源采集
                            └─ PHP 目录 WebShell 静态特征查杀
                                   │
                            规则分级（ok / warn / crit）
                                   │
                     可选：OpenAI 兼容大模型综述 + 日志溯源诊断（失败自动回退规则）
                                   │
                     聚合报告 → 去重冷却 → 通知通道
```

## 二、目录结构

```
site-guardian/
├── guardian/
│   ├── main.py               # CLI 入口与编排
│   ├── config.py             # 配置加载与默认阈值
│   ├── discovery.py          # 通用环境探测与站点自动发现
│   ├── models.py             # 统一数据结构与分级
│   ├── report.py             # 报告渲染、标题、异常项收集
│   ├── collectors/            # 采集层（全部只读）
│   │   ├── http_check.py
│   │   ├── cert_check.py
│   │   ├── system_check.py
│   │   ├── process_check.py
│   │   ├── database_check.py
│   │   ├── backup_check.py
│   │   ├── weblog_check.py
│   │   ├── logtrail_check.py  # 多类日志溯源采集与聚合
│   │   └── webshell_check.py  # PHP WebShell 静态查杀
│   ├── analyzer/
│   │   ├── rules.py          # 规则兜底摘要
│   │   ├── ai.py             # OpenAI 兼容接口综述
│   │   └── trail.py          # AI 日志溯源诊断（勾选过滤 + 裁剪）
│   ├── notify/
│   │   ├── dedup.py          # 去重冷却
│   │   ├── email_notify.py
│   │   ├── webhook_notify.py
│   │   ├── sms_notify.py
│   │   └── file_notify.py
│   └── web/
│       ├── server.py         # 网页面板后端（标准库 http.server + 会话登录）
│       ├── passwd.py        # 命令行重置面板密码
│       ├── static/index.html # 控制台主面板前端
│       └── static/login.html # 网页登录页
├── scripts/
│   ├── install-cron.sh       # cron 安装脚本（幂等）
│   ├── install-service.sh    # systemd 常驻服务安装脚本（幂等）
│   ├── site-guardian.service # systemd 单元模板
│   └── start-web.sh          # 前台启动 Web 控制台（调试用）
├── docs/screenshots/         # 界面截图
├── config.example.json        # 全局配置示例
├── sites.example.json         # 站点清单示例
├── reports/                   # 报告输出目录
└── requirements.txt          # 无第三方依赖说明
```

## 三、快速开始

### 1. 环境要求

- Python 3.8+（Linux 一般自带 `python3`）；
- 能访问被巡检站点；整机检查依赖 `systemctl` / `pgrep` / `ss`（缺失时对应检查自动跳过或回退）。

### 2. 安装

```bash
# 拷贝到服务器任意目录
cd /opt
git clone <仓库地址> site-guardian
cd site-guardian

# 复制配置，按自己服务器填写
cp config.example.json config.json
cp sites.example.json sites.json
```

### 3. 先手动跑一轮（dry-run，只落报告不推送）

```bash
python3 -m guardian.main --config config.json --sites sites.json --dry-run
```

查看报告：

```bash
ls -t reports/*.json | head
```

### 4. 定时巡护（两种方式二选一）

**方式一：服务内置定时（推荐）**。常驻服务自带后台守护线程，在「配置」页填「自动巡检间隔（分钟，0 关闭）」即可，保存后生效；不依赖系统 cron，上一轮没跑完不会重复触发。

**方式二：系统 cron**。也可以用脚本挂一条 crontab，由系统定时调命令行一轮：

```bash
# 默认每 5 分钟一轮
./scripts/install-cron.sh

# 或自定义 cron 表达式（如每天 7:30）
./scripts/install-cron.sh "30 7 * * *"
```

脚本是幂等的，重复执行不会叠加重复条目。两种方式不要同时开，避免重复巡检。

### 5. 启动网页面板（可选，但推荐）

不想敲命令行，就起内置网页面板，全部用 Python 标准库实现，零新增依赖：

```bash
./scripts/start-web.sh
# 或
python3 -m guardian.web.server --config config.json --sites sites.json
```

默认监听 `127.0.0.1:8765`。登录与改密说明：

- **首次登录**：默认账号 `admin`、密码 `change-me`；登录后强制改成自己的密码（至少 6 位、两次一致、不能与原密码相同）。
- **面板内改密**：登录后进「配置」页底部的「账户安全」卡片，填原密码和新密码即可随时修改。
- **忘记密码**：走服务器命令行重置（见 [六、命令行操作](#六命令行操作)），不依赖网页。
- **退出登录**：右上角「退出登录」清除会话。

页面提供：

- **概览**：整机与各站点状态卡片，绿 / 黄 / 红标出 正常 / 需关注 / 紧急，顶部是本轮综述；下方「AI 日志溯源」卡片展示模型给出的根因与处置建议，整机条目里可看到状态码分布、高频路径 / IP、可疑探测等聚合线索；
- **站点管理**：表单增删改站点，保存回写 `sites.json`；
- **配置**：阈值、大模型、通知渠道、整机采集项可在页面修改，敏感字段回显打码，留 `***` 保存时不覆盖原值；
- **立即巡检**：后台跑一轮，页面轮询结果，不卡死；
- **历史报告**：回看每一轮报告的检查项详情与日志采样。

> 面板能看到站点状态和配置里的密钥，**不要裸奔到公网**。默认只绑本机；外网访问请走宝塔/Nginx 反代，或用 SSH 隧道转发端口。

### 6. 常驻运行（生产推荐）

`start-web.sh` 只在前台跑，SSH 断开进程就回收。长期挂在服务器上用 systemd 托管：开机自启、崩溃后 5 秒自动拉起。

```bash
sudo ./scripts/install-service.sh
```

脚本会按当前目录和当前用户生成 `/etc/systemd/system/site-guardian.service`，`daemon-reload` 后 enable 并尝试启动；若首次启动失败（端口占用、配置问题）不会中断安装，排查后手动 `systemctl start` 即可。常用命令：

```bash
systemctl status site-guardian      # 看运行状态
journalctl -u site-guardian -f      # 跟实时日志
sudo systemctl restart site-guardian
sudo systemctl stop site-guardian
```

面板默认监听 `127.0.0.1:8765`，外网域名通过 Nginx 反代到这个回环端口，反代示例（`location /`）：

```nginx
location / {
    proxy_pass http://127.0.0.1:8765;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 300s;
}
```

> systemd 负责常驻 Web 面板与内置定时巡护线程；若改用系统 cron 触发命令行巡检，两者互不依赖，不要重复开启。

## 四、配置说明

### 4.1 站点清单 `sites.json`

| 字段 | 说明 |
|---|---|
| `name` | 站点备注名，用于报告标题 |
| `domain` | 域名，必填 |
| `scheme` | `http` / `https`，默认 `https` |
| `path` | 探测路径，默认 `/` |
| `expected_status` | 期望状态码集合，默认 `[200]` |
| `enabled` | 是否参与巡检 |
| `tags` | 自定义标签 |

#### 自动发现路径 `general.discover`

面板「扫描发现」按下面的来源找站点；路径都可在 `config.json` 里覆盖：

| 字段 | 默认 | 说明 |
|---|---|---|
| `nginx_dirs` | 宝塔 vhost、`/etc/nginx/conf.d`、`sites-enabled` 等 | Nginx 站点配置目录，解析 `server_name` 与 `root` |
| `apache_dirs` | `sites-enabled`、`conf.d` 等 | Apache `VirtualHost` 的 `ServerName` / `DocumentRoot` |
| `webroot_dirs` | `/www/wwwroot`、`/var/www/html` 等 | 配置解析不到时的网站根目录兜底 |
| `include_dir_fallback` | `true` | 是否启用根目录兜底扫描 |

- 面板配置目录常只有 root 可读，发现模块会优先用 `sudo -n nginx -T` 只读导出完整 Nginx 配置再按 `server` 块解析；命令不存在或无权限时自动跳过，不报错；
- 已在 `sites.json` 里的域名不会被重复导入，也不会覆盖你手工改好的配置；
- 纳入选中的站点，其根目录会自动追加到 `system.scan_dirs`（去重），纳入 WebShell 查杀范围。

#### 定时巡护 `general.schedule_minutes`

| 字段 | 默认 | 说明 |
|---|---|---|
| `schedule_minutes` | `0` | 常驻服务内自动巡检间隔（分钟）；`0` 表示关闭自动巡护，只在面板点「立即巡检」手动跑；设为 `30` 即每 30 分钟自动一轮。上一轮没跑完不会重复触发，间隔改动保存后下一轮循环即时生效。 |

### 4.2 全局阈值 `general.severity`

| 字段 | 默认 | 含义 |
|---|---|---|
| `disk_warn_percent` / `disk_crit_percent` | 80 / 90 | 磁盘使用率告警 / 紧急阈值 |
| `mem_avail_warn_mb` / `mem_avail_crit_mb` | 300 / 120 | 可用内存告警 / 紧急阈值（MB） |
| `cert_warn_days` / `cert_crit_days` | 30 / 7 | 证书剩余天数告警 / 紧急阈值 |
| `http_slow_seconds` | 3.0 | 响应超过该秒数判慢 |
| `backup_warn_hours` / `backup_crit_hours` | 48 / 168 | 备份年龄告警 / 紧急阈值（小时） |

### 4.3 大模型 `ai`

走 OpenAI 兼容的 `chat/completions`，DeepSeek、通义、智谱、Moonshot、本机 Ollama 均可：

```json
"ai": {
  "enabled": true,
  "base_url": "https://api.deepseek.com",
  "model": "deepseek-chat",
  "api_key": "sk-你的Key",
  "max_tokens": 2048,
  "temperature": 0.3,
  "timeout": 30
}
```

- `api_key` 留空或 `enabled: false` 时，自动改用规则引擎汇总；
- 模型调用失败不会中断巡检，同样回退规则摘要；
- **模型选型**：优先选非推理型对话模型（如 `deepseek-chat`），正文直接落在 `content`，结论干净稳定；推理型模型（reasoner/flash）会先产出思维链，token 容易占满正文被截断，必要时把 `max_tokens` 调高。代码对 `content` 为空的响应会回退读取 `reasoning_content`，避免模型只回思维链时面板空转；
- `max_tokens` 是单次回答的上限，按实际完成 token 计费；综述 + 溯源两段建议给到 2048 左右，避免结论被截断。

### 4.4 通知通道 `notify`

- **邮件 `email`**：填 SMTP 主机、端口、账号、授权码、收发件人；SSL 用 465，STARTTLS 用 587；
- **Webhook `webhook`**：`type` 选 `wecom` / `dingtalk` / `feishu` / `serverchan` / `bark` / `telegram`，填对应 `url`；Telegram 另填 `chat_id`；
- **短信 `sms`**：预留通道，仅在紧急级别触发；需先在云厂商申请签名与模板，按 `provider` 填 AccessKey、签名、模板码、手机号；
- **本地文件 `file`**：默认开启，每轮把 Markdown 报告与结构化 JSON 写入 `reports/`，按 `YYYY-MM-DD_HHMMSS` 命名，逐轮留档互不覆盖；
- `cooldown_minutes`：同一问题告警冷却分钟数，默认 60。

### 4.5 整机采集项 `system`

| 字段 | 说明 |
|---|---|
| `services` | 要检测是否在运行的 systemd / 服务名列表 |
| `php_fpm_processes` | 用 `pgrep` 匹配的 PHP-FPM 进程关键字 |
| `databases` | 要探测端口连通的数据库（`type` / `host` / `port`） |
| `web_error_logs` | Web 错误日志路径列表，读尾部分级统计 |
| `backup_dirs` | 备份目录列表，检查最新文件年龄与大小 |
| `scan_dirs` | **WebShell 查杀**要扫描的站点目录列表（见 4.6） |
| `scan_exclude` | 查杀时跳过的目录名补充列表（与内置排除目录合并） |

### 4.6 PHP WebShell 查杀

在 `system.scan_dirs` 里填上要保护的站点目录，巡检每轮会递归扫描其中的 PHP 文件（`.php` / `.phtml` / `.php3~7` 等），按静态特征加权打分：

| 分数段 | 级别 | 含义 |
|---|---|---|
| ≥ 80 | 紧急 `crit` | 高危可疑脚本，优先备份取证、核对访问日志后再处理 |
| 30 ~ 79 | 需关注 `warn` | 中低危候选，打开人工核对是否为正常业务代码 |
| < 30 | 忽略 | 不计入可疑结果 |

命中的特征包括：一句话木马（`eval($_POST/$_GET/$_REQUEST)`）、解码加壳（`eval(gzinflate/base64_decode/str_rot13...)`）、命令执行函数取请求参数、网页大马文件操作取请求参数、向外建立连接、十六进制混淆、短文件名伪装等。

默认跳过 `vendor`、`runtime`、`cache`、`node_modules`、`.git`、`tests` 等目录；仍有误报时，把对应目录名追加到 `scan_exclude`。

> 静态特征查不出变量拼接函数名这类高级混淆，结果只作「可疑」提示，**不会自动删除或修改任何文件**；是否处理需人工判断。

### 4.7 日志溯源 `system.logtrail`

采集多类日志并交给 AI 溯源分析。路径留空时自动探测宝塔与发行版常见位置（Nginx 站点日志、`/var/log/nginx`、MySQL `data/*.err` 与 `*-slow.log`、`/var/log/auth.log`、`/var/log/syslog` 等），也可在下面字段显式指定。

| 字段 | 说明 |
|---|---|
| `enabled` | 是否开启日志溯源采集，默认 `true` |
| `ai_include` | 纳入 AI 分析的日志类型：`access` 访问 / `error` 错误 / `mysql_slow` 慢查询 / `mysql_error` 数据库错误 / `auth` 登录 / `syslog` 系统；未勾选的仍采集展示，但不喂给模型，省 token。默认只勾选 `access` / `error` / `auth` 三类高频线索，其余按需勾回 |
| `access_logs` / `error_logs` | Nginx 访问 / 错误日志路径列表，留空自动探测 |
| `mysql_slow_logs` / `mysql_error_logs` | MySQL 慢查询 / 错误日志路径列表 |
| `auth_logs` / `system_logs` | 系统登录日志 / 系统日志路径列表 |
| `exclude_ips` | 不计入攻击者画像的来源 IP 列表；回环 `127.0.0.1` / `::1` 与本机网卡地址默认自动排除，本机公网 IP 若未被自动识别，在此显式补上 |
| `thresholds` | 分级阈值覆盖（5xx / 404 / 错误行 / 慢查询 / 爆破次数等），不填用默认 |

采集与分析分工：

- **采集层**：解析访问日志状态码分布、高频路径、来源 IP 与可疑探测；错误日志按站点关联；慢查询取最慢与扫描行数最大的语句；登录日志聚合失败次数与来源；并把高频来源聚合成「攻击者画像」（IP、频次、行为标签、典型路径 / 账号）；
- **AI 诊断**：只把勾选类型的线索（截断条数与字数后）喂给大模型，按「现象 → 关键证据 → 根因 → 建议」四段给出精简结论；模型不可用或未配置时规则兜底列线索；
- **费用控制**：喂入前先把整份报告压成精简异常清单（综述最多 12 条、溯源非 ok 项最多 10 条、每条证据最多 1 个样本、单条约 100 字），不把全量日志或明细灌进模型；不需要的日志类型在面板「纳入 AI 分析的日志」里取消勾选即可。

**通知短摘要**：本地报告保留完整 Markdown 明细；邮件 / Webhook / 短信等对外通道只发短摘要（标题 + 最多 6 条一句话异常，整体约几百字），避免长文挤占短信/邮件字数。**AI 溯源的详细结论只留在面板与本地报告，不推送到短信 / 邮件 / Webhook**。

**攻击者位置口径**：溯源里保留来源真实 IP（不打码），并附行为标签（爆破 / 敏感路径扫描 / 高频访问）与请求频次、典型路径 / 账号，便于直接定位封禁；回环地址与本机网卡地址默认排除在画像之外，本机公网 IP 可在 `exclude_ips` 补充。日志行内的 URL 查询参数（token、密码等）仍会打码。项目默认零第三方依赖，未内置 IP 归属地库，如需省市 / 运营商归属地，可后续接入离线 GeoIP 库。

**日志读权限**：巡检进程的用户必须对日志目录 / 文件有读权限，采不到的日志会在条目里明确标注「不可读（权限不足）」并给出建议，不会静默当成正常。宝塔站点日志常在 `/www/wwwlogs`（属 `www` 组、权限偏紧），MySQL 慢查询 / 错误日志在数据目录（属 `mysql` 组、640）。最小放权做法：把巡检用户加入对应组并放开组读位，例如：

```bash
# 把巡检用户（示例 ubuntu）加入 www、mysql 组
sudo usermod -aG www,mysql ubuntu
# 站点日志目录放开组 r-x，文件放开组 r（owner 权限不变）
sudo chmod 750 /www/wwwlogs
sudo find /www/wwwlogs -type f -exec chmod 640 {} \;
# 重启常驻服务让进程重新加载用户组
sudo systemctl restart site-guardian
```

> MySQL 数据目录含私钥与表文件，不要简单给 others 读位；只对日志文件放开组读即可。若不便放权，也可让巡检服务以 root 运行（读全量日志，但进程权限更大，需自行评估风险）。

### 4.8 Web 控制台 `web`

| 字段 | 默认 | 含义 |
|---|---|---|
| `enabled` | `true` | 是否启用登录校验；关闭后面板不校验（仅限内网调试） |
| `username` | `admin` | 控制台登录账号 |
| `password` | `change-me` | 控制台登录密码；默认初始密码，首次登录强制修改 |
| `host` | `127.0.0.1` | 监听地址，建议保持本机回环 |
| `port` | `8765` | 监听端口 |

> 真实 `config.json`、`sites.json` 已在 `.gitignore` 中忽略，不会随仓库上传；仓库里只放 `*.example.json` 模板。

## 五、命令行操作

### 5.1 巡检参数

| 参数 | 说明 |
|---|---|
| `--config` | 全局配置路径，默认 `config.json` |
| `--sites` | 站点清单路径，默认 `sites.json` |
| `--dry-run` | 只生成报告，不推送任何通知 |
| `--no-ai` | 跳过模型调用，只用规则汇总 |
| `--only <域名>` | 只巡检单个站点 |
| `--report-dir` | 覆盖报告输出目录 |

**退出码**：`0` 全部正常；`1` 存在需关注；`2` 存在紧急项；`3` 配置或运行错误。可对接外部监控按退出码判断。

### 5.2 命令行重置面板密码（忘记密码时用）

网页进不去时，在服务器上直接用命令行重置，无需登录面板：

```bash
# 交互式：回车后两次输入新密码
python3 -m guardian.web.passwd --config config.json

# 非交互（脚本 / 自动化用）
python3 -m guardian.web.passwd --config config.json --new-password 'YourStrong123'

# 同时改登录账号
python3 -m guardian.web.passwd --config config.json --username admin --new-password 'YourStrong123'
```

- 新密码至少 6 位；设置成功后自动清除「首次强制改密」标记，配置文件权限收紧到 600；
- 面板正在运行时，改完执行 `sudo systemctl restart site-guardian`（或重启前台进程）让新密码生效。

## 六、安全边界

- 采集层只做探测与读取：HTTP 请求、读证书、读 `/proc`、`systemctl is-active`、`pgrep`、读日志尾部、扫描 PHP 文件特征；
- 不内置重启、改配置、删文件、动数据库等自愈动作；需要自愈请单独写受控脚本并人工确认；
- 日志是不可信输入：报告与提示词只把日志当数据，不执行其中出现的命令；
- 接第三方模型前想清楚哪些站点数据可以外发，敏感字段先过滤；`config.json` 权限建议设为 `600`；
- 巡检和告警不能代替站点文件与数据库备份，备份需单独安排。

## 七、扩展开发

- **新增采集器**：在 `collectors/` 下加一个模块，返回 `CheckItem` 列表，在 `main.py::_collect_host` 或站点遍历里接入；
- **新增通知通道**：继承 `notify/base.py::BaseNotifier`，实现 `send()`，在 `main.py::_notify` 里注册；
- **新分级规则**：阈值集中在 `config.json -> general.severity`，判断逻辑放在对应采集器内。

## 八、许可证

MIT
