export B_HOME=$(cd "$(dirname "$0")" && pwd)
export B_BIN=$B_HOME/bin

echo build for linux

go build -o $B_BIN/tunnel-client ./cmd/tunnel-client
go build -o $B_BIN/tunnel-server ./cmd/tunnel-server

echo build succeed
