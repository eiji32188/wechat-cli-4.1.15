<div align="center">

# WeChat CLI 4.1.15

**命令行查询本地微信数据，专为 AI 集成设计。**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](https://github.com/eiji32188/wechat-cli-4.1.15)

聊天记录 · 联系人 · 会话 · 收藏 · 统计 · 导出

[English](README.md) · 上游（仅支持微信 4.1.8）[wechat-cli](https://github.com/eiji32188/wechat-cli)

</div>

---

## 🎯 这个分支解决什么问题

上游 [wechat-cli](https://github.com/eiji32188/wechat-cli) 只能处理**微信 4.1.8**。
从微信 **4.1.11** 开始，密钥不再以明文形式躺在内存里，所以老办法会 0 命中：

```
[*] 扫描 PID=12345 (820MB, 142 个区域)
    0 hex 模式          ← 密钥被 XOR 混淆了，搜不到
[!] 未提取到任何密钥
```

本分支重写了密钥提取层，支持**微信 4.1.15.x**（含 4.1.15.53），
同时**保留**对 4.1.8 及更早版本的支持。

| 微信版本 | 密钥存放方式 | 本项目 |
|---|---|---|
| ≤ 4.1.8 | 进程内存里的明文 `x'<key><salt>'` | ✅ 仍然支持 |
| 4.1.11 ~ 4.1.15.x | `com.Tencent.WCDB.Config.Cipher` 对象里 XOR 混淆后的 QByteArray | ✅ 本分支新增支持 |

---

## ✨ 功能亮点

- **📦 11 个命令** — sessions、history、search、contacts、members、stats、export、favorites、unread、new-messages、init
- **🤖 AI 优先** — 默认 JSON 输出，专为 LLM Agent 工具调用设计
- **🔒 全程本地** — SQLCipher 即时解密，数据不出本机
- **🔑 4.1.15 密钥提取** — 纯 Python 实现，不再需要按架构分发二进制
- **📊 丰富统计** — 发言排行、消息类型分布、24 小时活跃图
- **📝 灵活导出** — Markdown 或纯文本，支持时间范围过滤

---

## 📥 安装

需要 Python >= 3.10。

```bash
git clone https://github.com/eiji32188/wechat-cli-4.1.15.git
cd wechat-cli-4.1.15
pip install -e .
```

> **关于 npm**：`@canghe_ai/wechat-cli` 这个 npm 包是上游 4.1.8 线的发布物，
> 依赖预先构建好的各平台二进制；本分支没有发布对应的 npm 包，请用 pip / 源码安装。

如果需要构建独立二进制（PyInstaller，无需 Python 环境）：

```bash
python npm/scripts/build.py          # 构建当前平台
python npm/scripts/build.py darwin-arm64 linux-x64 win32-x64
```

---

## 🚀 快速开始

### 第一步 — 初始化

确保微信**正在运行且已登录**（密钥只存在于已登录进程的内存中），然后：

```bash
# macOS / Linux：读取进程内存需要 root
sudo wechat-cli init

# Windows：在有足够权限的终端中运行
wechat-cli init
```

这一步会自动检测微信数据目录、提取加密密钥，并保存到 `~/.wechat-cli/`。

```
============================================================
  提取所有微信数据库密钥
============================================================

找到 26 个数据库, 26 个不同的 salt
  salt d6d9466e7755b7640a5ce9e82df93555: message/message_0.db
  ...

[*] 扫描 PID=4803
    820MB, 142 个可读区域
[*] 查找 com.Tencent.WCDB.Config.Cipher 对象...
    找到 26 个候选 QByteArray
    解出 26 个密钥候选
  [FOUND] salt=d6d9466e7755b7640a5ce9e82df93555 (derived:32)
    enc_key=cf771ba084a747d0c1176bd4eaa89128f9a234451ddf79654e13e4b9447904f1
    数据库: message/message_0.db
  ...

[+] 校验通过 26/26 个数据库
密钥保存到: /Users/you/.wechat-cli/all_keys.json
```

如果是 mac，需要执行 sudo 命令并输入密码。

如果本地登录了多个微信账号，会让你选择用哪一份数据（默认第一个）。
不确定当前是哪个账号的话，把 `xwechat_files` 下的目录按修改时间排序，最新的那个就是。

#### macOS：提前开启终端的完全磁盘访问权限

在执行 `init` 之前，请确保已为终端开启**完全磁盘访问权限**：

1. 打开 **系统设置 → 隐私与安全性 → 完全磁盘访问权限**
2. 添加你使用的终端应用（如 Terminal、iTerm2 或 IDE 内置终端）
3. 开启后重启终端

未开启此权限会导致工具无法访问微信数据目录，密钥提取将失败。

#### macOS 遇到 `task_for_pid failed` 错误？

在某些 macOS 系统上，即使使用了 `sudo`，`init` 也可能报 `task_for_pid failed`。这是 macOS 的安全策略限制了进程内存访问。

**WeChat CLI 会自动尝试修复此问题**——对微信重新签名以获取必要权限（会保留微信原有权限）。按提示操作即可：

1. 工具会自动对微信重新签名
2. 完全退出微信（不是最小化）
3. 重新打开微信并登录
4. 再次执行 `sudo wechat-cli init`

如果自动签名失败，可以手动执行：

```bash
# 先退出微信，然后：
sudo codesign --force --sign - --entitlements /dev/stdin /Applications/WeChat.app <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
EOF
```

> **温馨提示：** 重新签名是安全的，**不会**导致封号或账号异常。但可能影响微信的部分功能或自动更新。如果发现任何功能异常（如搜一搜无法使用），或想更新到微信最新版，直接从[微信官网](https://mac.weixin.qq.com/)重新下载安装即可，**无需重新执行 init**，已有的配置和密钥不受影响。

### 第二步 — 开始使用

```bash
wechat-cli sessions                        # 最近会话
wechat-cli history "张三" --limit 20       # 聊天记录
wechat-cli search "截止日期" --chat "项目组" # 搜索消息
```

---

## 🤖 AI 工具集成

WeChat CLI 专为 AI Agent 设计，所有命令默认输出结构化 JSON。

### Claude Code

在项目的 `CLAUDE.md` 中添加：

```markdown
## WeChat CLI

你可以使用 `wechat-cli` 查询我的本地微信数据。

常用命令：
- `wechat-cli sessions --limit 10` — 列出最近会话
- `wechat-cli history "名称" --limit 20 --format text` — 读取聊天记录
- `wechat-cli search "关键词" --chat "聊天名"` — 搜索消息
- `wechat-cli contacts --query "名称"` — 搜索联系人
- `wechat-cli unread` — 显示未读会话
- `wechat-cli new-messages` — 获取上次以来的新消息
- `wechat-cli members "群名"` — 列出群成员
- `wechat-cli stats "聊天名" --format text` — 聊天统计
```

然后在对话中可以直接问 Claude：
- "帮我看看微信有没有未读消息"
- "在项目群里搜索关于截止日期的消息"
- "看看这周 AI 群里谁发言最多？"

### OpenClaw / MCP 集成

WeChat CLI 兼容任何能执行 shell 命令的 AI 工具：

```bash
wechat-cli sessions --limit 5
wechat-cli history "张三" --limit 30 --format text
wechat-cli search "报告" --type file --limit 10
wechat-cli new-messages --format text
```

---

## 📖 命令一览

### `sessions` — 最近会话

```bash
wechat-cli sessions                        # 最近 20 个会话
wechat-cli sessions --limit 10             # 最近 10 个
wechat-cli sessions --format text          # 纯文本输出
```

### `history` — 聊天记录

```bash
wechat-cli history "张三"                  # 最近 50 条消息
wechat-cli history "张三" --limit 100 --offset 50
wechat-cli history "交流群" --start-time "2026-04-01" --end-time "2026-04-03"
wechat-cli history "张三" --type link      # 只看链接
wechat-cli history "张三" --format text
```

**选项：** `--limit`、`--offset`、`--start-time`、`--end-time`、`--type`、`--format`

### `search` — 搜索消息

```bash
wechat-cli search "Claude"                 # 全局搜索
wechat-cli search "Claude" --chat "交流群"  # 指定聊天搜索
wechat-cli search "开会" --chat "群A" --chat "群B"  # 多个聊天
wechat-cli search "报告" --type file        # 只搜文件
```

**选项：** `--chat`（可多次指定）、`--start-time`、`--end-time`、`--limit`、`--offset`、`--type`、`--format`

### `contacts` — 联系人搜索与详情

```bash
wechat-cli contacts --query "李"           # 搜索联系人
wechat-cli contacts --detail "张三"        # 查看详情
wechat-cli contacts --detail "wxid_xxx"    # 通过 wxid 查看
```

详情包括：昵称、备注、微信号、个性签名、头像 URL、账号类型。

### `members` — 群成员列表

```bash
wechat-cli members "AI交流群"              # 成员列表
wechat-cli members "AI交流群" --format text
```

### `stats` — 聊天统计

```bash
wechat-cli stats "AI交流群"
wechat-cli stats "张三" --start-time "2026-04-01" --end-time "2026-04-03"
wechat-cli stats "AI交流群" --format text
```

返回：消息总数、类型分布、发言 Top 10、24 小时活跃分布。

### `export` — 导出聊天记录

```bash
wechat-cli export "张三" --format markdown              # 输出到 stdout
wechat-cli export "张三" --format txt --output chat.txt  # 输出到文件
wechat-cli export "群聊" --start-time "2026-04-01" --limit 1000
```

**选项：** `--format markdown|txt`、`--output`、`--start-time`、`--end-time`、`--limit`

### `favorites` — 微信收藏

```bash
wechat-cli favorites                       # 最近收藏
wechat-cli favorites --type article        # 只看文章
wechat-cli favorites --query "计算机网络"    # 搜索收藏
```

**类型：** text、image、article、card、video

### `unread` — 未读会话

```bash
wechat-cli unread                          # 所有未读会话
wechat-cli unread --limit 10 --format text
```

### `new-messages` — 增量新消息

```bash
wechat-cli new-messages                    # 首次: 返回未读消息 + 保存状态
wechat-cli new-messages                    # 后续: 仅返回上次以来的新消息
```

状态保存在 `~/.wechat-cli/last_check.json`，删除此文件可重置。

---

## 🔍 消息类型过滤

`--type` 选项（适用于 `history` 和 `search`）：

| 值 | 说明 |
|---|------|
| `text` | 文本消息 |
| `image` | 图片 |
| `voice` | 语音 |
| `video` | 视频 |
| `sticker` | 表情 |
| `location` | 位置 |
| `link` | 链接/应用消息 |
| `file` | 文件 |
| `call` | 音视频通话 |
| `system` | 系统消息 |

---

## 💻 系统要求

- **Python** >= 3.10
- **微信** 4.1.15.x（推荐）/ 4.1.8 及更早版本
  - macOS 版：4.1.8.100 ~ 4.1.15.x
  - Windows 版：4.1.8 ~ 4.1.15.53
  - Linux 版：4.1.x

> 4.1.9 ~ 4.1.10 未做实测；4.1.11 起启用 XOR 混淆，本项目已适配。

---

## 🖥️ 平台支持

| 平台 | 状态 | 说明 |
|------|------|------|
| macOS | ✅ 支持 | `mach_vm_read` 读进程内存，需要 root 或重新签名微信 |
| Windows | ✅ 支持 | `ReadProcessMemory` 读 Weixin.exe 内存 |
| Linux | ✅ 支持 | 读 `/proc/<pid>/mem`，需要 root 或 CAP_SYS_PTRACE |

三个平台的密钥提取逻辑完全一致，都是纯 Python，不需要按架构分发二进制。

---

## 🔧 工作原理

微信把聊天数据存在本地的 SQLCipher 加密 SQLite 数据库里。WeChat CLI：

1. **提取密钥** — 从微信进程内存里拿到每个数据库的加密密钥（`init`）
2. **即时解密** — 透明页级 AES-256-CBC 解密，带缓存
3. **本地查询** — 所有数据留在本机，无需网络访问

数据库参数（微信 4.x）：

| 参数 | 值 |
|---|---|
| page size | 4096 |
| cipher | AES-256-CBC |
| reserve | **80 字节**（IV 16 + HMAC-SHA512 64） |
| salt | 文件**前 16 字节**（明文，未加密） |
| KDF | 内存里已经是派生后的 `enc_key`，**不需要**再做 PBKDF2 |

---

## 🧪 4.1.15 密钥提取原理

这一节记录 4.1.15 与 4.1.8 的差别，以及本项目是怎么解决的。

### 差别在哪

4.1.8 的密钥就躺在内存里，格式 `x'<64 hex key><32 hex salt>'`，扫内存搜字符串即可。
4.1.11 起，微信把这段字符串 **XOR 混淆**后放进一个 C++ 对象：

```
com.Tencent.WCDB.Config.Cipher
  └── QByteArray → x'<64 hex key><32 hex salt>'   （已 XOR 混淆）
```

于是直接搜 ASCII 的 `x'` 会 0 命中 —— 密钥不再以明文形式存在。

### 提取流程

```
① 全内存搜索 ASCII 串 "com.Tencent.WCDB.Config.Cipher" → needles[]
② 构造 pair = pack("<Q", needle地址) + pack("<Q", 29)
   在内存中找 pair 出现处 qaddr，对象节点 = qaddr - 0x10
③ 读节点 0x50 字节并自校验：
      node[0x10] == needle地址      node[0x18] == 29
④ config_ptr = node[0x28]
⑤ 在 config_ptr 附近扫出 QByteArray 的 (数据指针, 长度)，读出内容 blob
⑥ blob XOR 解码 → 正则 x'([0-9a-f]{96})' → enc_key(64 hex) + salt(32 hex)
⑦ 用 blob 尾部的 salt 跟数据库文件头配对，再做 AES 校验
```

第 ⑤ 步**没有写死** `+0x88` / `+0x8` / `+0x10` 这些偏移：版本或架构变了，
只要扫出来的指针能读出合法密钥就算命中，最终由 AES 校验裁决。

### XOR 掩码不用预先知道

掩码长度是 **32 字节**（注：原始方法文档写的是「40 字节」，按其给出的 64 个
hex 字符实际只有 32 字节）。

长度为 32 时，密钥字面量里 32 个 salt 字符（位置 66..97）恰好覆盖掩码的
**全部 32 个字节**，所以掩码可以直接从「密文 + 已知 salt」反推：

```
mask[r] = blob[i] ^ plaintext[i]      (i ≡ r mod 32)
```

salt 来自数据库文件的前 16 字节，本来就是已知的。于是：

- 掩码与平台、架构**无关**，Windows / macOS / Linux 通用
- 不需要在代码里硬编码任何一段机器码

万一某个版本的掩码长度不是 32（反推不全），还有两条兜底：用已知掩码表直接解，
或者去微信二进制里搜索缺失的那几个字节（掩码本身就是一段代码片段）。

### 校验方式：AES 页头，不是 HMAC

SQLCipher 4 的 HMAC 用独立的 64 字节 `mac_key`，而内存里只有 32 字节
`enc_key`，推不出来 —— **算 HMAC 必然全失败**。正确做法是 AES 解密首页
再校验 SQLite 页头特征：

```python
iv  = page1[4016:4032]          # 4096 - 80
enc = page1[16:4016]            # 跳过 16 字节 salt
dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(enc)
```

⚠️ **致命细节：偏移要前移 16。** `enc` 是从原页 offset 16 开始的，解出来的
`dec` 对应原页的 offset 16 起，所以页头字段在 `dec` 里的下标全部比原页小 16：

| 字段 | 原页偏移 | 在 `dec` 里 |
|---|---|---|
| 页大小（大端，0x10 0x00 = 4096） | 16–17 | `dec[0:2]` |
| write version（1 或 2） | 18 | `dec[2]` |
| read version（1 或 2） | 19 | `dec[3]` |
| **reserved bytes per page（= 80）** | 20 | `dec[4]` |
| max payload fraction（64） | 21 | `dec[5]` |
| min payload fraction（32） | 22 | `dec[6]` |
| leaf payload fraction（32） | 23 | `dec[7]` |

按「完整页」的 `dec[18] / dec[21] / dec[22] / dec[23]` 去判断，**永远匹配不上** ——
这就是多数现成脚本在这台机器上 0 命中的真正原因。

本项目两条校验路都保留：4.1.15 走 AES 页头校验，4.1.8 仍可用 HMAC 校验。

### 踩过的坑

1. **只搜 ASCII 的 `x'` 会 0 命中** —— 4.1.11+ 密钥已被混淆。
2. **HMAC 校验不可用** —— 拿不到 `mac_key`。
3. **偏移错位 16** —— 最隐蔽的一个，症状是「密钥明明对但校验不过」。
4. **reserve 不是 48 而是 80** —— SQLCipher 3 是 48，微信 4.x 是 80。
5. **微信自动更新会换版本目录** —— 依赖固定偏移的工具会突然失效。

---

## 🧰 开发

```bash
pip install -e .
python -m pytest tests/ -v      # 单元测试（不需要微信在运行）
```

测试覆盖 XOR 编解码、掩码反推、二进制掩码搜索、Config.Cipher 对象定位，
以及 AES 页头校验（含「偏移前移 16」的回归测试）。

### 代码结构

```
wechat_cli/
├── keys/
│   ├── cipher_config.py   # Config.Cipher 对象解析 + XOR 掩码处理
│   ├── mem_reader.py      # 跨平台进程内存读取（Win / macOS / Linux）
│   ├── extractor.py       # 提取主流程（Config.Cipher 优先，明文扫描兜底）
│   ├── common.py          # 密钥校验（HMAC + AES 页头）、DB 收集
│   ├── resign.py          # macOS 重新签名微信
│   └── scanner_*.py       # 各平台入口
├── core/crypto.py         # 页级解密
└── commands/              # 11 个子命令
```

---

## 📄 开源协议

[Apache License 2.0](LICENSE)

---

## ⚖️ 免责声明

本项目为个人使用的本地数据查询工具，请注意：

- **只读不写** — 本工具仅读取本地存储的数据，不会发送、修改或删除任何消息
- **数据不出本机** — 所有数据仅在你本机处理，不会上传至任何云端服务器
- **不破坏微信生态** — 本工具不会干扰微信正常运行，不会自动化任何操作，不违反微信使用协议
- **风险自担** — 本项目仅供个人学习研究使用，使用者需确保遵守当地法律法规

---

## 🙏 致谢

- 上游项目 [wechat-cli](https://github.com/eiji32188/wechat-cli)（仅支持微信 4.1.8）
- [wechat-decrypt](https://github.com/ylytdeng/wechat-decrypt) —— 微信数据库解密和数据解析的核心能力
