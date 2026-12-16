# Site Guardian

> 通用多站点服务器巡检与告警工具：只读采集整机资源、进程、数据库连通、备份与 Web 日志，逐站探测 HTTP 与证书到期，经规则引擎（可选大模型）汇总分级，再通过邮件 / Webhook / 短信 / 本地报告推送告警。

- **语言无关**：巡检只从外部探测站点，不耦合站点本身是 PHP、Node、Java 还是静态页；
- **零第三方依赖**：仅用 Python 3.8+ 标准库，小内存服务器也能跑；
- **只读优先**：采集链路不重启服务、不改文件、不动数据库；自愈动作不内置在本项目；
- **可插拔通知**：邮件 SMTP、企业微信 / 钉钉 / 飞书 / Server酱 / Bark / Telegram Webhook、短信（预留）、本地 Markdown/JSON 报告；
- **告警去重冷却**：同一问题在冷却时间内不重复轰炸；短信只发紧急级别。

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
                            └─ Web 错误日志分级统计
                                   │
                            规则分级（ok / warn / crit）
                                   │
                     可选：OpenAI 兼容大模型综述（失败自动回退规则）
                                   │
                     聚合报告 → 去重冷却 → 通知通道
```

## 二、目录结构

```
site-guardian/
├── guardian/
│   ├── main.py               # CLI 入口与编排
│   ├── config.py             # 配置加载与默认阈值
│   ├── models.py             # 统一数据结构与分级
│   ├── report.py             # 报告渲染、标题、异常项收集
│   ├── collectors/          # 采集层（全部只读）
│   │   ├── http_check.py
│   │   ├── cert_check.py
│   │   ├── system_check.py
│   │   ├── process_check.py
│   │   ├── database_check.py
│   │   ├── backup_check.py
│   │   └── weblog_check.py
│   ├── analyzer/
│   │   ├── rules.py         # 规则兜底摘要
│   │   └── ai.py            # OpenAI 兼容接口综述
│   ├── notify/
│   │   ├── dedup.py         # 去重冷却
│   │   ├── email_notify.py
│   │   ├── webhook_notify.py
│   │   ├── sms_notify.py
│   │   └── file_notify.py
│   └── web/
│       ├── server.py         # 内置网页面板后端（标准库 http.server + 会话登录）
│       ├── static/index.html # 控制台主面板前端
│       └── static/login.html # 网页登录页
├── scripts/
│   ├── install-cron.sh       # cron 安装脚本（幂等）
│   ├── install-service.sh     # systemd 常驻服务安装脚本（幂等）
│   ├── site-guardian.service  # systemd 单元模板
│   └── start-web.sh          # 前台启动 Web 控制台（调试用）
├── config.example.json       # 全局配置示例
├── sites.example.json        # 站点清单示例
├── reports/                  # 报告输出目录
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

### 3. 手动跑一轮（先 dry-run，只落报告不推送）

```bash
python3 -m guardian.main --config config.json --sites sites.json --dry-run
```

查看报告：

```bash
cat reports/$(date +%F).md
```

### 4. 安装定时任务

```bash
# 默认每 5 分钟一轮
./scripts/install-cron.sh

# 或自定义 cron 表达式（如每天 7:30）
./scripts/install-cron.sh "30 7 * * *"
```

脚本是幂等的，重复执行不会叠加重复条目。

### 5. 启动 Web 控制台（可选）

不想敲命令行，可以起一个内置网页面板，全部用 Python 标准库实现，零新增依赖：

```bash
./scripts/start-web.sh
# 或
python3 -m guardian.web.server --config config.json --sites sites.json
```

默认监听 `127.0.0.1:8765`，用**网页表单**登录（不是浏览器弹窗）：登录成功后下发 `HttpOnly` 会话 Cookie，右上角可退出登录。首次默认账号 `admin`、密码 `change-me`，登录后强制改成自己的密码。页面提供：

- **概览**：整机与各站点状态卡片，绿 / 黄 / 红标出 正常 / 需关注 / 紧急，展示大模型或规则综述；
- **站点管理**：表单增删改站点，保存回写 `sites.json`，不用手改 JSON；
- **配置**：阈值、大模型、通知渠道可在页面修改，敏感字段回显打码，留 `***` 保存时不覆盖原值；
- **立即巡检**：后台跑一轮，页面轮询结果，不卡死；
- **历史报告**：回看每一轮报告的检查项详情与日志采样。

> 面板能看到站点状态和配置里的密钥，**不要裸奔到公网**。默认只绑本机；外网访问请走宝塔/Nginx 反代，或用 SSH 隧道转发端口。

### 6. 常驻运行（生产推荐）

`start-web.sh` 只在前台跑，SSH 断开进程就回收。长期挂在服务器上用 systemd 托管：开机自启、崩溃后 5 秒自动拉起。

```bash
sudo ./scripts/install-service.sh
```

脚本会按当前目录和当前用户生成 `/etc/systemd/system/site-guardian.service`，`daemon-reload` 后 `enable --now` 启动。常用命令：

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

> 巡检本身仍由 cron（见上一节）定时触发；systemd 只负责常驻 Web 面板，两者互不依赖。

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
  "max_tokens": 1024,
  "temperature": 0.3,
  "timeout": 30
}
```

- `api_key` 留空或 `enabled: false` 时，自动改用规则引擎汇总；
- 模型调用失败不会中断巡检，同样回退规则摘要。

### 4.4 通知通道 `notify`

- **邮件 `email`**：填 SMTP 主机、端口、账号、授权码、收发件人；SSL 用 465，STARTTLS 用 587；
- **Webhook `webhook`**：`type` 选 `wecom` / `dingtalk` / `feishu` / `serverchan` / `bark` / `telegram`，填对应 `url`；Telegram 另填 `chat_id`；
- **短信 `sms`**：预留通道，仅在紧急级别触发；需先在云厂商申请签名与模板，按 `provider` 填 AccessKey、签名、模板码、手机号；
- **本地文件 `file`**：默认开启，每轮把 Markdown 报告与结构化 JSON 写入 `reports/`；
- `cooldown_minutes`：同一问题告警冷却分钟数，默认 60。

### 4.5 Web 控制台 `web`

| 字段 | 默认 | 含义 |
|---|---|---|
| `enabled` | `true` | 是否启用登录校验；关闭后面板不校验（仅限内网调试） |
| `username` | `admin` | 控制台登录账号 |
| `password` | `change-me` | 控制台登录密码；默认初始密码，首次登录强制修改 |
| `must_change_password` | `true` | 为 `true` 时登录后强制先改密；改密成功自动写回 `false` |
| `host` | `127.0.0.1` | 监听地址，建议保持本机回环 |
| `port` | `8765` | 监听端口 |

> 真实 `config.json`、`sites.json` 已在 `.gitignore` 中忽略，不会随仓库上传；仓库里只放 `*.example.json` 模板。

## 五、命令行参数

| 参数 | 说明 |
|---|---|
| `--config` | 全局配置路径，默认 `config.json` |
| `--sites` | 站点清单路径，默认 `sites.json` |
| `--dry-run` | 只生成报告，不推送任何通知 |
| `--no-ai` | 跳过模型调用，只用规则汇总 |
| `--only <域名>` | 只巡检单个站点 |
| `--report-dir` | 覆盖报告输出目录 |

**退出码**：`0` 全部正常；`1` 存在需关注；`2` 存在紧急项；`3` 配置或运行错误。可对接外部监控按退出码判断。

## 六、安全边界

- 采集层只做探测与读取：HTTP 请求、读证书、读 `/proc`、`systemctl is-active`、`pgrep`、读日志尾部；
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
