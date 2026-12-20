// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// TestForwardEndToEnd 用户 -> 服务端 -> 客户端 -> 目标服务 的完整转发链路
func TestForwardEndToEnd(t *testing.T) {
	target := startEchoTarget(t)
	svc := startService(t, ServerConfig{})
	cli := startClient(t, ClientConfig{Server: svc.TunnelAddr().String(), Target: target})

	waitUntil(t, 3*time.Second, func() bool { return svc.Stats().Ready }, "控制连接未就绪")
	echoThrough(t, svc.UserAddr().String(), "hello-tunnel")

	if stats := cli.Stats(); !stats.Ready {
		t.Fatal("客户端未处于已连接状态")
	}
}

// TestForwardMultipleSessions 多个用户会话并发转发
func TestForwardMultipleSessions(t *testing.T) {
	target := startEchoTarget(t)
	svc := startService(t, ServerConfig{})
	startClient(t, ClientConfig{Server: svc.TunnelAddr().String(), Target: target})

	waitUntil(t, 3*time.Second, func() bool { return svc.Stats().Ready }, "控制连接未就绪")

	const workers = 8
	done := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			done <- callAndVerify(svc.UserAddr().String(), string([]byte{byte('A' + i)})+"-payload")
		}(i)
	}
	for i := 0; i < workers; i++ {
		if err := <-done; nil != err {
			t.Error(err)
		}
	}
}

// TestRejectWithoutClient 没有客户端接入时用户请求应被直接拒绝
func TestRejectWithoutClient(t *testing.T) {
	svc := startService(t, ServerConfig{})
	conn, err := net.DialTimeout("tcp", svc.UserAddr().String(), 2*time.Second)
	if nil != err {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err = conn.Write([]byte("data")); nil != err {
		return // 连接已被关闭, 符合预期
	}
	if _, err = conn.Read(make([]byte, 4)); err == nil {
		t.Fatal("没有客户端时不应该读到任何数据")
	}
}

// TestSessionNotFound 数据连接携带未知会话ID时必须被关闭
func TestSessionNotFound(t *testing.T) {
	svc := startService(t, ServerConfig{})
	conn, err := net.DialTimeout("tcp", svc.TunnelAddr().String(), 2*time.Second)
	if nil != err {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err = conn.Write([]byte("not-a-frame")); nil != err {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = conn.Read(make([]byte, 4)); err == nil {
		t.Fatal("非法首帧的连接应该被关闭")
	}
}

// TestForwardWithToken 开启认证后, 口令一致的客户端才能提供服务
func TestForwardWithToken(t *testing.T) {
	target := startEchoTarget(t)
	svc := startService(t, ServerConfig{Token: "shared-secret"})
	startClient(t, ClientConfig{Server: svc.TunnelAddr().String(), Target: target, Token: "shared-secret"})

	waitUntil(t, 3*time.Second, func() bool { return svc.Stats().Ready }, "控制连接未就绪")
	echoThrough(t, svc.UserAddr().String(), "authorized")
}

// TestRejectWrongToken 口令不一致时控制连接无法建立, 用户请求也无法转发
func TestRejectWrongToken(t *testing.T) {
	target := startEchoTarget(t)
	svc := startService(t, ServerConfig{Token: "right-token", SessionTTLSec: 2})
	startClient(t, ClientConfig{Server: svc.TunnelAddr().String(), Target: target, Token: "wrong-token", ReconnectSec: 1})

	time.Sleep(time.Second)
	if svc.Stats().Ready {
		t.Fatal("口令错误的客户端不应该接入成功")
	}

	conn, err := net.DialTimeout("tcp", svc.UserAddr().String(), 2*time.Second)
	if nil != err {
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = conn.Read(make([]byte, 4)); err == nil {
		t.Fatal("没有可用客户端时不应该转发成功")
	}
}

// TestSpeedLimit 限速会话仍然能够完整传输数据
func TestSpeedLimit(t *testing.T) {
	target := startEchoTarget(t)
	svc := startService(t, ServerConfig{SpeedLimitKB: 64})
	startClient(t, ClientConfig{Server: svc.TunnelAddr().String(), Target: target})

	waitUntil(t, 3*time.Second, func() bool { return svc.Stats().Ready }, "控制连接未就绪")

	payload := make([]byte, 32*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	conn, err := net.DialTimeout("tcp", svc.UserAddr().String(), 2*time.Second)
	if nil != err {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	go func() {
		if _, err := conn.Write(payload); nil != err {
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	got, err := io.ReadAll(conn)
	if nil != err {
		t.Fatalf("read echoed payload: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("payload length mismatch: got=%d want=%d", len(got), len(payload))
	}
}

// TestStopAndRestart 停止后可以重新绑定并再次工作
func TestStopAndRestart(t *testing.T) {
	target := startEchoTarget(t)
	conf := ServerConfig{}
	svc := NewService(conf)
	svc.conf.UserListen, svc.conf.TunnelListen = "127.0.0.1:0", "127.0.0.1:0"
	if err := svc.Start(); nil != err {
		t.Fatal(err)
	}
	userAddr := svc.UserAddr().String()
	tunnelAddr := svc.TunnelAddr().String()
	startClient(t, ClientConfig{Server: tunnelAddr, Target: target, ReconnectSec: 1})
	waitUntil(t, 3*time.Second, func() bool { return svc.Stats().Ready }, "控制连接未就绪")
	if err := svc.Stop(context.Background()); nil != err {
		t.Fatal(err)
	}
	if svc.Stats().Running {
		t.Fatal("停止后状态应该不再是运行中")
	}

	// 重新绑定同一组地址进行验证
	svc2 := NewService(conf)
	svc2.conf.UserListen, svc2.conf.TunnelListen = userAddr, tunnelAddr
	if err := svc2.Start(); nil != err {
		t.Fatal(err)
	}
	defer svc2.Stop(context.Background())

	waitUntil(t, 5*time.Second, func() bool { return svc2.Stats().Ready }, "重启后控制连接未就绪")
	echoThrough(t, svc2.UserAddr().String(), "restarted")
}

// startEchoTarget 启动一个把收到的数据原样返回的目标服务
func startEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if nil != err {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if nil != err {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// startService 使用较短的超时参数启动隧道服务端
func startService(t *testing.T, conf ServerConfig) *Service {
	t.Helper()
	conf.TunnelListen = "127.0.0.1:0"
	conf.UserListen = "127.0.0.1:0"
	conf.HandshakeSec = 2
	conf.HeartbeatSec = 1
	if conf.SessionTTLSec <= 0 {
		conf.SessionTTLSec = 3
	}
	svc := NewService(conf)
	if err := svc.Start(); nil != err {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Stop(context.Background()) })
	return svc
}

// startClient 启动隧道客户端并指向给定服务端
func startClient(t *testing.T, conf ClientConfig) *Client {
	t.Helper()
	conf.HeartbeatSec = 1
	if conf.DialSec <= 0 {
		conf.DialSec = 2
	}
	if conf.ReconnectSec <= 0 {
		conf.ReconnectSec = 1
	}
	cli := NewClient(conf)
	if err := cli.Start(); nil != err {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Stop(context.Background()) })
	return cli
}

// echoThrough 通过隧道写入并读回同样的数据
func echoThrough(t *testing.T, userAddr string, message string) {
	t.Helper()
	if err := callAndVerify(userAddr, message); nil != err {
		t.Fatal(err)
	}
}

// callAndVerify 连接用户侧地址, 发送数据并校验回显
func callAndVerify(userAddr string, message string) error {
	conn, err := net.DialTimeout("tcp", userAddr, 3*time.Second)
	if nil != err {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); nil != err {
		return err
	}
	if _, err = conn.Write([]byte(message)); nil != err {
		return err
	}
	got := make([]byte, len(message))
	if _, err = io.ReadFull(conn, got); nil != err {
		return err
	}
	if string(got) != message {
		return fmt.Errorf("echo mismatch: got=%q want=%q", string(got), message)
	}
	return nil
}

// TestExpireSessionsKeepsFreshPending pending 表里放的都是"正被 routeToTunnel 等待"的会话,
// 回收器只能摘除真正过期的那部分. 曾经的写法是"先 Cut 再判断是否过期", 而 Cut 取值即删除,
// 于是每 tick 一次就把全部在等的会话清空, 表现为: 客户端回连报"会话不存在或已超时", 用户侧
// 还要白等满一个 SessionTTL 才失败(线上表现为百分之几的请求偶发 502, 且耗时恰好等于 TTL).
func TestExpireSessionsKeepsFreshPending(t *testing.T) {
	svc := NewService(ServerConfig{SessionTTLSec: 30})
	for _, sess := range []*userSession{
		{id: "fresh", created: time.Now()},
		{id: "old", created: time.Now().Add(-2 * time.Minute)},
	} {
		sess.connCh = make(chan net.Conn, sessionQueueSize)
		if err := svc.pending.PutX(sess.id, sess); nil != err {
			t.Fatal(err)
		}
	}

	svc.expireSessions()

	if _, ok := svc.pending.Get("fresh"); !ok {
		t.Fatal("未过期的会话被回收了: 客户端回连必然报会话不存在")
	}
	if _, ok := svc.pending.Get("old"); ok {
		t.Fatal("已过期的会话应当被回收")
	}
}

// waitUntil 在超时时间内等待条件成立
func waitUntil(t *testing.T, timeout time.Duration, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(message)
}
