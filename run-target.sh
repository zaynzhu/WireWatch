#!/usr/bin/env bash
# 跨平台启动辅助：带 WireWatch 代理 + CA 启动一个 Node 编码工具（macOS / Linux）
# 用法: ./run-target.sh <node 脚本或命令> [参数...]
# 例:   ./run-target.sh npx claude
#       ./run-target.sh node ./your-tool.js

set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
CA="$HERE/.mitm-ca/certs/ca.pem"

if [ ! -f "$CA" ]; then
  echo "CA 不存在: $CA"
  echo "请先启动代理 (npm run dev) 让其生成 CA。"
  exit 1
fi

export HTTP_PROXY="http://localhost:18888"
export HTTPS_PROXY="http://localhost:18888"
export NODE_EXTRA_CA_CERTS="$CA"

echo "已设置代理: $HTTP_PROXY / $HTTPS_PROXY"
echo "NODE_EXTRA_CA_CERTS=$NODE_EXTRA_CA_CERTS"
echo "启动: $*"
echo "----------------------------------------"
exec "$@"