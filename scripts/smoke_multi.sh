#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.
#
# 端到端冒烟测试: 用真实二进制跑通多客户端 / 多服务 / 每客户端口令 / 隧道表绑定 /
# 证书指纹固定这几条关键路径, 与 go test 互补(go test 覆盖逻辑, 这里覆盖"配置怎么装载、
# 运维看到的日志与现象对不对").
#
# 用法:
#     bash scripts/smoke_multi.sh
#
# 依赖: go / python3(http.server 当作被代理的目标服务) / curl
# 工作目录: ${SMOKE_DIR:-$TMPDIR/tcptunnel-smoke}, 每次运行前重建
#
# 覆盖场景:
#   1. 命令行驱动      --expose x2 + --service x2, 一个客户端代理两个服务
#   2. 配置文件驱动    tunnel.tunnels 按 client 绑定, 两个客户端各一个服务;
#                      绑定不在线客户端的隧道应直接断开用户连接
#   3. 每客户端独立口令 拿别人的 token 接入必须 unauthorized, 且不影响真客户端
#   4. 指纹固定         错误 tls-pin 必须 fingerprint mismatch, 不影响已有隧道
#
# 退出码 = 失败断言数, 0 表示全部通过.

set -u

REPO=$(cd "$(dirname "$0")/.." && pwd)
S=${SMOKE_DIR:-${TMPDIR:-/tmp}/tcptunnel-smoke}
PASS=0
FAIL=0

ok()  { echo "  [PASS] $*"; PASS=$((PASS+1)); }
bad() { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }

expect_contains() { # <描述> <文件> <正则>
  if grep -qE "$3" "$2"; then ok "$1"; else bad "$1 (缺少匹配: $3)"; tail -5 "$2"; fi
}
expect_missing() { # <描述> <文件> <正则>
  if grep -qE "$3" "$2"; then bad "$1 (不该出现: $3)"; else ok "$1"; fi
}
expect_body() { # <描述> <url> <期望内容>
  local got
  got=$(curl -s -m 10 "$2")
  if [ "$got" = "$3" ]; then ok "$1 -> $got"; else bad "$1 got='$got' want='$3'"; fi
}
expect_closed() { # <描述> <host:port>  连上后应被立刻断开且读不到数据
  local out
  out=$(timeout 5 bash -c "exec 3<>/dev/tcp/${2%:*}/${2##*:}; head -c 16 <&3" 2>&1)
  if [ -z "$out" ]; then ok "$1 (连接被拒/立即断开)"; else bad "$1 却收到: $out"; fi
}
expect_count() { # <描述> <文件> <正则> <期望次数>
  local n
  n=$(grep -cE "$3" "$2")
  if [ "$n" -eq "$4" ]; then ok "$1 (出现 $n 次)"; else bad "$1 出现 $n 次, 期望 $4 次"; fi
}
port_busy() { # <host:port>  能连通就说明端口已被占用
  timeout 2 bash -c "exec 3<>/dev/tcp/${1%:*}/${1##*:}" 2>/dev/null
}

kill_all() {
  local f
  for f in $(find "$S" -maxdepth 3 -type f \( -name pid -o -name 'p[0-9]*' \) 2>/dev/null); do
    kill "$(cat "$f")" 2>/dev/null
  done
  pkill -f "$S/bin/tunnel-" 2>/dev/null
  sleep 0.6
}
trap kill_all EXIT

for tool in go python3 curl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "缺少依赖: $tool"; exit 1; }
done

# 本脚本会占用的端口, 先确认都空闲, 否则报错比让断言莫名失败好查
PORTS="20022 20080 21022 21080 21122 21133 21199 29901 29911"
for p in $PORTS; do
  if port_busy "127.0.0.1:$p"; then
    echo "端口 127.0.0.1:$p 已被占用, 请先释放(或用 SMOKE_DIR 换目录并调整端口)"
    exit 1
  fi
done

kill_all
rm -rf "$S"
mkdir -p "$S"/{bin,wwwA,wwwB,httpd,srv,srv2,clia,clia2,clib2,badcli,pincli}
mkdir -p "$S"/{srv2,clia2,clib2,badcli}/.conf
printf 'AAA-content\n' > "$S/wwwA/index.txt"
printf 'BBB-content\n' > "$S/wwwB/index.txt"

echo "=== 0. 准备环境(工作目录 $S) ==="
(cd "$REPO" && go build -o "$S/bin/tunnel-server" ./cmd/tunnel-server \
  && go build -o "$S/bin/tunnel-client" ./cmd/tunnel-client) || exit 1
echo "  编译完成"

python3 -m http.server 20022 --bind 127.0.0.1 --directory "$S/wwwA" >/dev/null 2>&1 &
echo $! > "$S/httpd/p20022"
python3 -m http.server 20080 --bind 127.0.0.1 --directory "$S/wwwB" >/dev/null 2>&1 &
echo $! > "$S/httpd/p20080"
sleep 1.2
expect_body "直连 20022(应为 AAA)" http://127.0.0.1:20022/index.txt "AAA-content"
expect_body "直连 20080(应为 BBB)" http://127.0.0.1:20080/index.txt "BBB-content"

echo
echo "=== 1. 命令行驱动: --expose 两条隧道, --service 两个服务 ==="
(cd "$S/srv" && "$S/bin/tunnel-server" --tunnel=127.0.0.1:29901 \
  --expose=127.0.0.1:21022@cli1/ssh --expose=127.0.0.1:21080@cli1/http \
  --token=cli1-token-00001 --debug > "$S/srv.log" 2>&1 &
  echo $! > "$S/srv/pid")
sleep 1.5
FP=$(grep -oE 'SPKI\) = [0-9a-f:]+' "$S/srv.log" | head -1 | awk '{print $3}')
[ -n "$FP" ] || { echo "取不到证书指纹, 中止"; tail -10 "$S/srv.log"; exit 1; }
expect_contains "服务端启用 TLS 并打印指纹" "$S/srv.log" "TLS 已启用"

(cd "$S/clia" && "$S/bin/tunnel-client" --server=127.0.0.1:29901 --client-id=cli1 \
  --service=ssh@127.0.0.1:20022 --service=http@127.0.0.1:20080 \
  --token=cli1-token-00001 --tls-pin="$FP" --debug > "$S/clia.log" 2>&1 &
  echo $! > "$S/clia/pid")
sleep 2
expect_contains "客户端上报两个服务" "$S/clia.log" "services=\[ssh http\]"
expect_contains "服务端装载命令行隧道" "$S/srv.log" "隧道 ssh.*21022"
expect_body "隧道 21022 命中 cli1 的 ssh(20022)" http://127.0.0.1:21022/index.txt "AAA-content"
expect_body "隧道 21080 命中 cli1 的 http(20080)" http://127.0.0.1:21080/index.txt "BBB-content"
expect_count "同一客户端并发多服务" "$S/srv.log" "开始转发: tunnel=(ssh|http) client=cli1" 2

echo
echo "=== 2. 配置文件驱动: 隧道表按客户端绑定 ==="
cat > "$S/srv2/.conf/tunnel-server.json" << 'EOF'
{
  "tunnel": {
    "tunnel-listen": "127.0.0.1:29911",
    "tunnels": [
      {"name": "a-ssh", "listen": "127.0.0.1:21122", "client": "cli-a", "service": "ssh", "token": "token-alice-000001"},
      {"name": "b-web", "listen": "127.0.0.1:21133", "client": "cli-b", "service": "web", "token": "token-bob-0000002"},
      {"name": "ghost", "listen": "127.0.0.1:21199", "client": "ghost", "service": "ssh", "token": "token-alice-000001"}
    ]
  }
}
EOF
(cd "$S/srv2" && "$S/bin/tunnel-server" --debug > "$S/srv2.log" 2>&1 & echo $! > "$S/srv2/pid")
sleep 1.5
FP2=$(grep -oE 'SPKI\) = [0-9a-f:]+' "$S/srv2.log" | head -1 | awk '{print $3}')
expect_contains "服务端装载 3 条隧道" "$S/srv2.log" "隧道表共 3 条"

cat > "$S/clia2/.conf/tunnel-client.json" << EOF
{ "tunnel": { "server": "127.0.0.1:29911", "client-id": "cli-a", "token": "token-alice-000001",
  "tls-pin": "$FP2", "services": [{"name": "ssh", "target": "127.0.0.1:20022"}] } }
EOF
cat > "$S/clib2/.conf/tunnel-client.json" << EOF
{ "tunnel": { "server": "127.0.0.1:29911", "client-id": "cli-b", "token": "token-bob-0000002",
  "tls-pin": "$FP2", "services": [{"name": "web", "target": "127.0.0.1:20080"}] } }
EOF
(cd "$S/clia2" && "$S/bin/tunnel-client" --debug > "$S/clia2.log" 2>&1 & echo $! > "$S/clia2/pid")
(cd "$S/clib2" && "$S/bin/tunnel-client" --debug > "$S/clib2.log" 2>&1 & echo $! > "$S/clib2/pid")
sleep 2.5
expect_contains "cli-a 已接入" "$S/srv2.log" "客户端已接入.*id=cli-a"
expect_contains "cli-b 已接入" "$S/srv2.log" "客户端已接入.*id=cli-b"
expect_body "隧道 a-ssh 命中 cli-a 的目标(AAA)" http://127.0.0.1:21122/index.txt "AAA-content"
expect_body "隧道 b-web 命中 cli-b 的目标(BBB)" http://127.0.0.1:21133/index.txt "BBB-content"
expect_closed "隧道 ghost 绑定的客户端不存在, 用户连接被拒" 127.0.0.1:21199

echo
echo "=== 3. 每客户端独立口令: 拿 alice 的口令冒充 cli-b 应连不上 ==="
cat > "$S/badcli/.conf/tunnel-client.json" << EOF
{ "tunnel": { "server": "127.0.0.1:29911", "client-id": "cli-b", "token": "token-alice-000001",
  "tls-pin": "$FP2", "services": [{"name": "web", "target": "127.0.0.1:20080"}] } }
EOF
(cd "$S/badcli" && "$S/bin/tunnel-client" --debug > "$S/badcli.log" 2>&1 & echo $! > "$S/badcli/pid")
sleep 3
expect_contains "假客户端握手被拒" "$S/badcli.log" "unauthorized"
expect_missing "假客户端没有建立控制连接" "$S/badcli.log" "控制连接已建立"
expect_count "cli-b 只接入过一次(冒名者没顶掉真客户端)" "$S/srv2.log" "客户端已接入.*id=cli-b" 1
expect_body "cli-b 的正常隧道不受影响" http://127.0.0.1:21133/index.txt "BBB-content"

echo
echo "=== 4. 指纹固定(fail-closed): 用错误指纹接入必须失败 ==="
BOGUS=$(python3 -c "print(':'.join('%02x' % i for i in range(32)))")
(cd "$S/pincli" && "$S/bin/tunnel-client" --server=127.0.0.1:29911 --client-id=cli-a \
  --token=token-alice-000001 --service=ssh@127.0.0.1:20022 \
  --tls-pin="$BOGUS" --debug > "$S/pincli.log" 2>&1 & echo $! > "$S/pincli/pid")
sleep 3
expect_contains "错误指纹被拒绝" "$S/pincli.log" "fingerprint mismatch"
expect_missing "错误指纹没有建立控制连接" "$S/pincli.log" "控制连接已建立"
expect_body "已有隧道不受影响" http://127.0.0.1:21122/index.txt "AAA-content"

echo
echo "======================================"
echo "日志保留在 $S/*.log 便于排查"
echo "通过 $PASS 项, 失败 $FAIL 项"
[ "$FAIL" -eq 0 ] && echo "全部通过" || echo "存在失败项"
exit "$FAIL"
