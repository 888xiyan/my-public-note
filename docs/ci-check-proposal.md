# CI 校验提案：PR 阶段校验（check.yml）

## 为什么需要

`unarmor.yml` 在合并**之后**才运行：`.enc.b64` 若有问题（base64 损坏、不是 HUB1 格式），
失败会落在 main 上、合并之后才暴露。且该 workflow 至今还没真正跑过——
`notes.md.enc.b64` 是加 workflow 的同一提交里手动清理的。

把校验前移到 PR 阶段，合并前就能拦住坏容器。

## 为什么这个 PR 不直接加 workflow 文件

Agent 的 GitHub 连接器没有 workflows 权限，推送 `.github/workflows/` 下的文件被
GitHub 以 403 拒绝。所以本 PR 只放提案文档；合并后请仓库主人把下方 YAML
原样保存为 `.github/workflows/check.yml` 并提交一次即可启用。

## 校验内容

两个 job（`pull_request` 触发，`contents: read` 最小权限）：

1. `go-test`：setup-go 读取 `src/greensoft/go.mod` 版本，跑 `go test ./...`
2. `armor-check`：严格校验 `env/**/*.enc.b64`——base64 必须完整解码、
   解出至少 48 字节（4B magic + 16B salt + 12B nonce + 16B tag）且带 `HUB1` 头。
   校验脚本已本地实测：好文件通过、坏 base64 被拦。

## 边界

CI 里不放口令，验不了「能不能解密、内容对不对」，那步仍是合并前本地
`hub cat env/<name>.md.enc.b64` 核对。它只保证合并进 main 的 `.enc.b64`
一定能被 unarmor 顺利拆壳。

## check.yml 全文

```yaml
name: PR checks

on:
  pull_request:

permissions:
  contents: read

jobs:
  go-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: src/greensoft/go.mod
      - name: go test
        working-directory: src/greensoft
        run: go test ./...

  armor-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Validate .enc.b64 containers (strict base64, HUB1 header)
        run: |
          set -o pipefail
          shopt -s globstar nullglob
          fail=0
          for f in env/**/*.enc.b64; do
            if ! decoded=$(tr -d '[:space:]' < "$f" | base64 -d 2>/dev/null | od -v -An -tx1 | tr -d ' \n'); then
              echo "::error file=$f::not valid base64"
              fail=1
              continue
            fi
            bytes=$(( ${#decoded} / 2 ))
            # HUB1 layout: 4B magic + 16B salt + 12B nonce + ciphertext + 16B GCM tag
            if [ "$bytes" -lt 48 ] || [ "${decoded:0:8}" != "48554231" ]; then
              echo "::error file=$f::decoded $bytes bytes, missing HUB1 header"
              fail=1
              continue
            fi
            echo "ok: $f -> $bytes bytes, HUB1 header present"
          done
          exit $fail
```
