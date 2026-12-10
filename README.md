<div align="center">

# WeChat CLI 4.1.15

**Query your local WeChat data from the command line.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)](https://github.com/eiji32188/wechat-cli-4.1.15)

Chat history · Contacts · Sessions · Favorites · Statistics · Export

[中文文档](README_CN.md) · Upstream (WeChat 4.1.8 only) [wechat-cli](https://github.com/eiji32188/wechat-cli)

</div>

---

## 🎯 Why this branch

The upstream [wechat-cli](https://github.com/eiji32188/wechat-cli) only handles **WeChat 4.1.8**.
Starting with **WeChat 4.1.11** the key is no longer stored as plaintext in memory, so the old
approach finds nothing:

```
[*] Scanning PID=12345 (820MB, 142 regions)
    0 hex patterns          ← the key is XOR-obfuscated now
[!] No keys extracted
```

This branch rewrites the key-extraction layer to support **WeChat 4.1.15.x** (including
4.1.15.53), while **keeping** support for 4.1.8 and older.

| WeChat version | Where the key lives | This project |
|---|---|---|
| ≤ 4.1.8 | plaintext `x'<key><salt>'` in process memory | ✅ still supported |
| 4.1.11 – 4.1.15.x | XOR-obfuscated QByteArray inside `com.Tencent.WCDB.Config.Cipher` | ✅ new in this branch |

---

## ✨ Highlights

- **📦 11 commands** — sessions, history, search, contacts, members, stats, export, favorites, unread, new-messages, init
- **🤖 AI-first** — JSON output by default, designed for LLM agent tool calls
- **🔒 Fully local** — on-the-fly SQLCipher decryption, data never leaves your machine
- **🔑 4.1.15 key extraction** — pure Python, no per-architecture binaries to ship
- **📊 Rich analytics** — top senders, message type breakdown, 24-hour activity charts
- **📝 Flexible export** — Markdown or plain text, with time range filtering

---

## 📥 Installation

Requires Python >= 3.10.

```bash
git clone https://github.com/eiji32188/wechat-cli-4.1.15.git
cd wechat-cli-4.1.15
pip install -e .
```

> **About npm**: the `@canghe_ai/wechat-cli` npm package is the upstream 4.1.8 release, which
> depends on prebuilt per-platform binaries. This branch publishes no npm package — use pip.

To build a standalone binary (PyInstaller, no Python needed on the target machine):

```bash
python npm/scripts/build.py          # current platform
python npm/scripts/build.py darwin-arm64 linux-x64 win32-x64
```

---

## 🚀 Quick Start

### Step 1 — Initialize

Make sure WeChat is **running and logged in** (the key only exists in the memory of a logged-in
process), then:

```bash
# macOS / Linux: reading process memory needs root
sudo wechat-cli init

# Windows: run in a terminal with sufficient privileges
wechat-cli init
```

This auto-detects your WeChat data directory, extracts the encryption keys, and saves config to
`~/.wechat-cli/`.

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

On macOS you'll need to run the `sudo` command and enter your password.

If you have multiple WeChat accounts logged in locally, you'll be prompted to choose one. If you're
unsure which account is active, sort the folders under `xwechat_files` by modification date — the
most recent one is it.

#### macOS: Grant Full Disk Access to Terminal

Before running `init`, make sure your terminal app has **Full Disk Access**:

1. Open **System Settings → Privacy & Security → Full Disk Access**
2. Add your terminal app (e.g. Terminal, iTerm2, or the terminal in your IDE)
3. Restart the terminal after enabling

Without this permission, the tool cannot access WeChat's data directory and key extraction will fail.

#### macOS: `task_for_pid failed`?

On some macOS versions `init` reports `task_for_pid failed` even under `sudo`, because macOS blocks
process-memory access by policy.

**WeChat CLI tries to fix this automatically** — it re-signs WeChat with the required entitlement
(preserving the original entitlements). Follow the prompts:

1. The tool re-signs WeChat
2. Fully quit WeChat (not minimize)
3. Reopen WeChat and log in
4. Run `sudo wechat-cli init` again

If the automatic re-signing fails, do it manually:

```bash
# quit WeChat first, then:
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

> **Note:** re-signing is safe and will **not** cause account issues or bans. It may affect some
> WeChat features or auto-updates. If anything breaks (e.g. 搜一搜), just re-download WeChat from
> the [official site](https://mac.weixin.qq.com/) — you do **not** need to re-run `init`; your
> existing config and keys keep working.

### Step 2 — Start using it

```bash
wechat-cli sessions                        # recent sessions
wechat-cli history "张三" --limit 20       # chat history
wechat-cli search "deadline" --chat "项目组" # search messages
```

---

## 🤖 AI Tool Integration

All commands output structured JSON by default, designed for agent tool calls.

### Claude Code

Add this to your project's `CLAUDE.md`:

```markdown
## WeChat CLI

你可以使用 `wechat-cli` 查询我的本地微信数据。

常用命令：
- `wechat-cli sessions --limit 10` — list recent sessions
- `wechat-cli history "name" --limit 20 --format text` — read chat history
- `wechat-cli search "keyword" --chat "chat name"` — search messages
- `wechat-cli contacts --query "name"` — search contacts
- `wechat-cli unread` — show unread sessions
- `wechat-cli new-messages` — messages since last check
- `wechat-cli members "group"` — list group members
- `wechat-cli stats "chat name" --format text` — chat statistics
```

### OpenClaw / MCP integration

Works with any AI tool that can run shell commands:

```bash
wechat-cli sessions --limit 5
wechat-cli history "张三" --limit 30 --format text
wechat-cli search "报告" --type file --limit 10
wechat-cli new-messages --format text
```

---

## 📖 Command Reference

### `sessions` — recent sessions

```bash
wechat-cli sessions                        # 20 most recent sessions
wechat-cli sessions --limit 10             # 10 most recent
wechat-cli sessions --format text          # plain text output
```

### `history` — chat history

```bash
wechat-cli history "张三"                  # 50 most recent messages
wechat-cli history "张三" --limit 100 --offset 50
wechat-cli history "交流群" --start-time "2026-04-01" --end-time "2026-04-03"
wechat-cli history "张三" --type link      # links only
wechat-cli history "张三" --format text
```

**Options:** `--limit`, `--offset`, `--start-time`, `--end-time`, `--type`, `--format`

### `search` — search messages

```bash
wechat-cli search "Claude"                 # global search
wechat-cli search "Claude" --chat "交流群"  # search in one chat
wechat-cli search "开会" --chat "群A" --chat "群B"  # multiple chats
wechat-cli search "报告" --type file        # files only
```

**Options:** `--chat` (repeatable), `--start-time`, `--end-time`, `--limit`, `--offset`, `--type`, `--format`

### `contacts` — search and inspect contacts

```bash
wechat-cli contacts --query "李"           # search
wechat-cli contacts --detail "张三"        # details
wechat-cli contacts --detail "wxid_xxx"    # by wxid
```

Details include nickname, remark, WeChat id, signature, avatar URL and account type.

### `members` — group members

```bash
wechat-cli members "AI交流群"
wechat-cli members "AI交流群" --format text
```

### `stats` — chat statistics

```bash
wechat-cli stats "AI交流群"
wechat-cli stats "张三" --start-time "2026-04-01" --end-time "2026-04-03"
wechat-cli stats "AI交流群" --format text
```

Returns total message count, type breakdown, top 10 senders, 24-hour activity distribution.

### `export` — export chat history

```bash
wechat-cli export "张三" --format markdown              # to stdout
wechat-cli export "张三" --format txt --output chat.txt  # to a file
wechat-cli export "群聊" --start-time "2026-04-01" --limit 1000
```

**Options:** `--format markdown|txt`, `--output`, `--start-time`, `--end-time`, `--limit`

### `favorites` — WeChat favorites

```bash
wechat-cli favorites                       # recent favorites
wechat-cli favorites --type article        # articles only
wechat-cli favorites --query "计算机网络"    # search
```

**Types:** text, image, article, card, video

### `unread` — unread sessions

```bash
wechat-cli unread
wechat-cli unread --limit 10 --format text
```

### `new-messages` — incremental messages

```bash
wechat-cli new-messages                    # first run: unread + save state
wechat-cli new-messages                    # later: only what's new
```

State lives in `~/.wechat-cli/last_check.json`; delete it to reset.

---

## 🔍 Message type filters

`--type` applies to `history` and `search`:

| Value | Meaning |
|---|---|
| `text` | text messages |
| `image` | images |
| `voice` | voice messages |
| `video` | video |
| `sticker` | stickers |
| `location` | location |
| `link` | links / app messages |
| `file` | files |
| `call` | voice/video calls |
| `system` | system messages |

---

## 💻 Requirements

- **Python** >= 3.10
- **WeChat** 4.1.15.x (recommended) / 4.1.8 and older
  - macOS: 4.1.8.100 – 4.1.15.x
  - Windows: 4.1.8 – 4.1.15.53
  - Linux: 4.1.x

> 4.1.9 – 4.1.10 were not tested. XOR obfuscation is enabled from 4.1.11 onward and is handled here.

---

## 🖥️ Platform support

| Platform | Status | Notes |
|------|------|------|
| macOS | ✅ | `mach_vm_read`; needs root or a re-signed WeChat |
| Windows | ✅ | `ReadProcessMemory` on Weixin.exe |
| Linux | ✅ | `/proc/<pid>/mem`; needs root or CAP_SYS_PTRACE |

Key extraction logic is identical across all three platforms and is pure Python — no
per-architecture binaries to distribute.

---

## 🔧 How it works

WeChat stores chat data in local SQLCipher-encrypted SQLite databases. WeChat CLI:

1. **Extracts keys** from the WeChat process memory (`init`)
2. **Decrypts on the fly** — transparent page-level AES-256-CBC with caching
3. **Queries locally** — data never leaves your machine

Database parameters (WeChat 4.x):

| Parameter | Value |
|---|---|
| page size | 4096 |
| cipher | AES-256-CBC |
| reserve | **80 bytes** (IV 16 + HMAC-SHA512 64) |
| salt | **first 16 bytes** of the file (plaintext, unencrypted) |
| KDF | the memory-resident `enc_key` is already derived — **no** PBKDF2 needed |

---

## 🧪 How 4.1.15 key extraction works

This section documents the difference between 4.1.15 and 4.1.8 and how this project handles it.

### What changed

In 4.1.8 the key sits in memory as `x'<64 hex key><32 hex salt>'` — scan for the string and
you're done. From 4.1.11 on, WeChat **XOR-obfuscates** that string and stores it inside a C++
object:

```
com.Tencent.WCDB.Config.Cipher
  └── QByteArray → x'<64 hex key><32 hex salt>'   (XOR-obfuscated)
```

Searching for the ASCII `x'` now yields nothing — the key is no longer plaintext.

### Extraction flow

```
① Search all readable memory for "com.Tencent.WCDB.Config.Cipher" → needles[]
② Build pair = pack("<Q", needle_addr) + pack("<Q", 29)
   Find pair occurrences; the object node is at qaddr - 0x10
③ Read 0x50 bytes of the node and self-validate:
      node[0x10] == needle_addr      node[0x18] == 29
④ config_ptr = node[0x28]
⑤ Sweep around config_ptr for a QByteArray (data pointer, length) and read the blob
⑥ XOR-decode the blob → regex x'([0-9a-f]{96})' → enc_key(64 hex) + salt(32 hex)
⑦ Pair the blob's trailing salt with database file headers, then AES-verify
```

Step ⑤ does **not** hardcode the `+0x88` / `+0x8` / `+0x10` offsets: if a version or architecture
shifts them, any pointer that yields a valid key still counts — and AES verification has the final
word.

### The XOR mask doesn't need to be known upfront

The mask is **32 bytes** long (note: the original method doc says "40 bytes", but the 64 hex
characters it lists are actually 32 bytes).

At length 32, the 32 salt characters of the key literal (positions 66..97) cover **every** byte of
the mask, so the mask can be derived straight from ciphertext + known salt:

```
mask[r] = blob[i] ^ plaintext[i]      (i ≡ r mod 32)
```

The salt comes from the first 16 bytes of the database file, which are already known. Therefore:

- The mask is **architecture- and platform-independent** — one implementation for Windows, macOS and Linux
- No machine-code blob has to be hardcoded

If some build uses a mask length other than 32 (so the derivation is incomplete), there are two
fallbacks: a table of known masks, and a search of the WeChat binary for the missing bytes (the
mask is itself a chunk of code).

### Verification: AES page header, not HMAC

SQLCipher 4 computes the HMAC with a separate 64-byte `mac_key`. Only the 32-byte `enc_key` is in
memory, so the `mac_key` cannot be derived — **HMAC verification always fails**. The correct check
is to decrypt page 1 with AES and validate the SQLite header:

```python
iv  = page1[4016:4032]          # 4096 - 80
enc = page1[16:4016]            # skip the 16-byte salt
dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(enc)
```

⚠️ **Critical detail: shift every offset by 16.** `enc` starts at page offset 16, so the header
fields sit 16 bytes earlier in `dec`:

| Field | Page offset | In `dec` |
|---|---|---|
| page size (big endian, 0x10 0x00 = 4096) | 16–17 | `dec[0:2]` |
| write version (1 or 2) | 18 | `dec[2]` |
| read version (1 or 2) | 19 | `dec[3]` |
| **reserved bytes per page (= 80)** | 20 | `dec[4]` |
| max payload fraction (64) | 21 | `dec[5]` |
| min payload fraction (32) | 22 | `dec[6]` |
| leaf payload fraction (32) | 23 | `dec[7]` |

Judging by full-page offsets (`dec[18] / dec[21] / dec[22] / dec[23]`) **never matches** — that's
the real reason most existing scripts find nothing on this machine.

Both verification paths are kept here: 4.1.15 uses the AES header check, 4.1.8 can still use HMAC.

### Gotchas

1. **Searching only for ASCII `x'` finds nothing** from 4.1.11 on.
2. **HMAC verification is unusable** — there's no `mac_key`.
3. **The 16-byte offset shift** — the sneakiest one; symptoms are "the key is right but won't verify".
4. **reserve is 80, not 48** — SQLCipher 3 uses 48; WeChat 4.x uses 80.
5. **WeChat auto-updates change the version directory** — tools with fixed offsets break silently.

---

## 🧰 Development

```bash
pip install -e .
python -m pytest tests/ -v      # unit tests (WeChat need not be running)
```

Tests cover XOR encode/decode, mask derivation, binary mask search, Config.Cipher object
location, and the AES page-header check (including a regression test for the 16-byte offset).

### Layout

```
wechat_cli/
├── keys/
│   ├── cipher_config.py   # Config.Cipher object parsing + XOR mask handling
│   ├── mem_reader.py      # cross-platform process memory (Win / macOS / Linux)
│   ├── extractor.py       # extraction flow (Config.Cipher first, plaintext fallback)
│   ├── common.py          # key verification (HMAC + AES header), DB collection
│   ├── resign.py          # macOS WeChat re-signing
│   └── scanner_*.py       # per-platform entry points
├── core/crypto.py         # page-level decryption
└── commands/              # 11 subcommands
```

---

## 📄 License

[Apache License 2.0](LICENSE)

---

## ⚖️ Disclaimer

This is a personal, read-only tool for local data:

- **Read-only** — it only reads locally stored data; it never sends, modifies or deletes messages
- **Data stays local** — everything is processed on your machine, nothing is uploaded
- **Doesn't interfere with WeChat** — no automation, no disruption, no ToS violation
- **Use at your own risk** — for personal study and research; comply with local laws

---

## 🙏 Credits

- Upstream [wechat-cli](https://github.com/eiji32188/wechat-cli) (WeChat 4.1.8 only)
- [wechat-decrypt](https://github.com/ylytdeng/wechat-decrypt) — the core WeChat database decryption
  and parsing capabilities
