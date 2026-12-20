echo off
set B_HOME=%~dp0
set B_BIN=%B_HOME%bin

echo build for windows

cd /d %B_HOME%
go build -o %B_BIN%/tunnel-client.exe ./cmd/tunnel-client
go build -o %B_BIN%/tunnel-server.exe ./cmd/tunnel-server

echo build succeed
