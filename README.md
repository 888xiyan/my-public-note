# my-public-note

基于 GitHub 公共仓库的**零知识（Zero-Knowledge）个人任务面板与便签中心**。  
公共仓库中只保存加密后的 `.enc` 密文，主口令由个人保管，加解密全部在本地（Go 绿色单文件或浏览器 Web Crypto API）完成。

---

## 核心特性

- **双端互通（`HUB1` 格式）**：Go CLI 与单文件网页版使用完全一致的加密格式，任一端加密的文件均可由另一端解密。
  - 算法：`PBKDF2-HMAC-SHA256`（600,000 次迭代）+ `AES-256-GCM`
  - 结构：`[4B 魔数 "HUB1"] + [16B 随机 Salt] + [12B 随机 Nonce] + [密文 + 16B GCM Tag]`
- **按文件增量加密**：`lock` 时逐个对比明文 SHA-256，未改动的文件直接跳过并保留原 `salt`/`nonce`，避免无意义的 Git diff。
- **进度条与变更明细**：批量加/解密时实时展示进度条，区分 `new` / `changed` / `unchanged` / `DECRYPT`，并在结束时汇总变动文件名。
- **内容去重**：支持对 Markdown 任务列表、便签行去重（保留标题 `#`、分隔线 `---` 和空行），以及密文库查重。
- **真·绿色免安装**：Go 端零第三方依赖（仅标准库），可静态编译为无头 Linux / Windows / macOS 单文件；网页端为单文件 HTML，离线双击即可运行。

---

## 目录结构

```text
.
├── .gitignore              # 屏蔽 workspace/、*.key、dist/，防止明文误提交
├── README.md               # 本使用指南
├── env/                    # 密文存储目录（同步到 GitHub 的 *.enc 文件）
├── workspace/              # 本地明文编辑区（仅本地存在，已被 .gitignore 忽略）
└── src/
    ├── greensoft/          # Go 绿色 CLI 工具源码与编译脚本
    │   ├── build.sh        # 一键静态交叉编译脚本
    │   └── ...
    └── web/
        └── index.html      # 单文件浏览器版（离线 / GitHub Pages 均可）
```

---

## 方式一：Go 绿色软件（终端 / 无头 Linux）

### 1. 编译绿色单文件

需要 Go 1.24+（本地已验证 Go 1.26.4），无需联网下载任何第三方依赖：

```bash
# 编译当前平台单文件
cd src/greensoft
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o hub .

# 或一键交叉编译 Linux / Windows / macOS 全平台二进制到 src/greensoft/dist/
./build.sh
```

### 2. 口令传入方式（适配无头 Linux 与脚本）

程序按以下优先级获取主口令：
1. `--key-stdin`：从标准输入读取（适合管道）
2. `--key-file <path>`：从指定密钥文件读取
3. `HUB_KEY` 环境变量
4. 交互式终端盲输（无回显）

### 3. 常用命令

```bash
# 1) 解密 env/ 到 workspace/
HUB_KEY="你的主口令" ./hub unlock -vault env -dst workspace

# 2) 在 workspace/ 中编辑任务面板或便签，如有需要可先去重
./hub dedup -file workspace/board.md -inplace

# 3) 增量加密 workspace/ 到 env/（未改动文件会自动跳过）
HUB_KEY="你的主口令" ./hub lock -src workspace -vault env

# 临时机器使用完可加 -clean，加密后自动清空 workspace/ 明文
HUB_KEY="你的主口令" ./hub lock -src workspace -vault env -clean

# 4) 无痕查看：直接解密单个文件到标准输出（不在磁盘落明文）
HUB_KEY="你的主口令" ./hub cat env/board.md.enc

# 5) 密文库查重（检查是否有内容完全相同的 .enc 文件）
HUB_KEY="你的主口令" ./hub dedup -vault env

# 6) 单文件加解密
HUB_KEY="你的主口令" ./hub enc -in note.md -out note.md.enc
HUB_KEY="你的主口令" ./hub dec -in note.md.enc -out note.md
```

### 4. 输出示例

```text
[######--------------]  33% (1/3) ENCRYPT (changed): board.md -> board.md.enc
[#############-------]  66% (2/3) SKIP (unchanged) : ideas.md
[####################] 100% (3/3) SKIP (unchanged) : notes.md

Summary: encrypted=1 (new=0, changed=1), skipped=2
  Changed files : [board.md]
  Skipped files : [ideas.md notes.md]
```

---

## 方式二：浏览器单文件版（`src/web/index.html`）

1. **离线本地使用**：直接用浏览器打开 `src/web/index.html`，输入主口令，将本地 `.enc` 文件拖入左侧即可解密查看/勾选任务/编辑，完成后点击 **「💾 加密下载 .enc」**。
2. **GitHub 在线使用**：
   - 将仓库开启 GitHub Pages（或本地打开页面），在顶部栏填写 `owner/repo`、分支（如 `main`）和密文目录（如 `env` 或 `vault`）。
   - 点击 **「☁️ 从 GitHub 拉取并解密」** 即可在浏览器内存里查看任务看板。
   - 如需在网页端直接修改并提交回仓库，可填入一个仅授权该仓库 `Contents: Read and write` 的 Fine-grained PAT，点击 **「⬆️ 增量加密推送到 GitHub」**（未修改的文件会自动跳过）。

---

## 日常同步建议与安全提示

1. **日常流程**：`git pull` → `hub unlock` → 编辑文档 → `hub lock` → `git add env/ && git commit -m "sync" && git push`。
2. **严禁提交明文**：由于是公共仓库，一旦将明文或密钥推上 Git 历史将无法彻底抹除。务必确保 `workspace/` 与 `*.key` 留在 `.gitignore` 中，提交前可用 `git status` 确认只包含 `.enc` 文件。
3. **公共电脑注意**：在他人电脑使用后，命令行加 `-clean` 清理 `workspace/`，网页版用完直接关闭标签页（口令与 PAT 仅保存在页面内存中）。

---

## Base64 Armor 容器（`.enc.b64`）

密文字节不变，只换容器：`.enc.b64` 是原 `HUB1` 二进制字节的 base64 文本（76 列折行）。
加密格式零改动，体积约 +33%。好处是密文变成 UTF-8 文本文件，可以走只接受文本的通道
（例如 agent 通过 GitHub 连接器开分支提 PR），git diff 也能看到行数变化。

- `hub lock -armor`：写 `.enc.b64`；增量跳过逻辑不变，切换容器时也会对照旧容器判断未改动。
- `hub unlock` / `hub cat` / `hub dec` / 网页版：同时认 `.enc` 与 `.enc.b64`；同名两容器并存时 armor 优先。
- **临时传输与自动剥壳**：`.enc.b64` 仅作 PR 传输阶段的临时文本壳；PR 合并到 `main` 后，GitHub Actions（`.github/workflows/unarmor.yml`）会自动将其解码回 `.enc` 并删除 `.enc.b64`，`main` 分支长期只保留二进制 `.enc`（无需主口令）。
- Agent 协作流程：agent 读取 `env/<name>.enc` → 改明文 → 加密 → base64 → 提 PR 写 `.enc.b64` → 仓库主人本地 `hub cat env/<name>.enc.b64` 解密核对 → Merge → Actions 自动剥壳清理。无需 SSH、无需 PAT、无需本地手动 push。
