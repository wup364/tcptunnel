// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 多客户端 / 多服务路由的测试: 隧道表绑定、服务名隔离、按客户端独立口令、
// 以及"客户端只肯连自己声明过的服务"这条安全边界.

package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"tcptunnel/internal/protocol"
	"tcptunnel/itunnel"
)

// TestMultiClientRouting 一个服务端同时服务两个客户端, 各自代理不同目标
func TestMultiClientRouting(t *testing.T) {
	targetA := startPrefixTarget(t, "A:")
	targetB := startPrefixTarget(t, "B:")

	svc := startService(t, ServerConfig{
		Token: "multi-token-0001",
		Tunnels: []TunnelDef{
			{Name: "to-a", Listen: "127.0.0.1:0", Client: "client-a", Service: "svc-a"},
			{Name: "to-b", Listen: "127.0.0.1:0", Client: "client-b", Service: "svc-b"},
		},
	})

	startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "client-a",
		Token:    "multi-token-0001",
		Services: []ServiceDef{{Name: "svc-a", Target: targetA}},
	})
	startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "client-b",
		Token:    "multi-token-0001",
		Services: []ServiceDef{{Name: "svc-b", Target: targetB}},
	})

	waitUntil(t, 3*time.Second, func() bool { return len(svc.Stats().Clients) == 2 }, "两个客户端都应在线")

	addrs := svc.UserAddrs()
	expectPrefix(t, addrs["to-a"], "A:")
	expectPrefix(t, addrs["to-b"], "B:")
}

// TestOneClientManyServices 单个客户端代理多个服务, 由隧道表按服务名分流
func TestOneClientManyServices(t *testing.T) {
	targetSSH := startPrefixTarget(t, "ssh-")
	targetWeb := startPrefixTarget(t, "web-")

	svc := startService(t, ServerConfig{
		Tunnels: []TunnelDef{
			{Name: "ssh", Listen: "127.0.0.1:0", Client: "solo", Service: "ssh"},
			{Name: "web", Listen: "127.0.0.1:0", Client: "solo", Service: "web"},
		},
	})
	startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "solo",
		Services: []ServiceDef{{Name: "ssh", Target: targetSSH}, {Name: "web", Target: targetWeb}},
	})

	waitUntil(t, 3*time.Second, func() bool { return len(svc.Stats().Clients) == 1 }, "客户端应在线")

	addrs := svc.UserAddrs()
	expectPrefix(t, addrs["ssh"], "ssh-")
	expectPrefix(t, addrs["web"], "web-")
}

// TestBoundClientMustDeclareService 隧道绑定的客户端没声明该服务时, 用户接入被拒
func TestBoundClientMustDeclareService(t *testing.T) {
	target := startPrefixTarget(t, "ok-")
	svc := startService(t, ServerConfig{
		Tunnels: []TunnelDef{{Name: "t", Listen: "127.0.0.1:0", Client: "cli", Service: "wanted"}},
	})
	// 客户端只声明了另一个服务
	startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "cli",
		Services: []ServiceDef{{Name: "other", Target: target}},
	})

	waitUntil(t, 3*time.Second, func() bool { return len(svc.Stats().Clients) == 1 }, "客户端应在线")

	addr := svc.UserAddrs()["t"]
	if err := expectClosed(t, addr); nil != err {
		t.Fatalf("未声明服务的隧道应直接断开用户连接: %s", err.Error())
	}
}

// TestPickClientBindingAndBalance 直接验证选路规则: 指定 client 就必须是它,
// 未指定时在该服务的所有客户端里挑会话最少的
func TestPickClientBindingAndBalance(t *testing.T) {
	svc := NewService(ServerConfig{})

	newCLI := func(id string, service string, sessions int64) *clientConn {
		cli := &clientConn{id: id, services: map[string]struct{}{service: {}}}
		cli.sessions.Store(sessions)
		return cli
	}
	svc.clients.Put("busy", newCLI("busy", "http", 9))
	svc.clients.Put("idle", newCLI("idle", "http", 0))
	svc.clients.Put("other", newCLI("other", "ssh", 0))

	// 绑定了具体客户端
	bound, err := svc.pickClient(&tunnelEndpoint{def: TunnelDef{Name: "b", Client: "busy", Service: "http"}})
	if nil != err || bound.id != "busy" {
		t.Fatalf("绑定的客户端应被选中, got=%v err=%v", bound, err)
	}
	// 绑了但客户端不在线
	if _, err = svc.pickClient(&tunnelEndpoint{def: TunnelDef{Name: "x", Client: "ghost", Service: "http"}}); nil == err {
		t.Fatal("客户端不在线时应报错")
	} else if !isErrClientNotFound(err) {
		t.Fatalf("应返回 ErrClientNotFound, got=%v", err)
	}
	// 绑了但没声明服务
	if _, err = svc.pickClient(&tunnelEndpoint{def: TunnelDef{Name: "x", Client: "other", Service: "http"}}); nil == err {
		t.Fatal("客户端未声明服务时应报错")
	} else if !isErrServiceNotDeclared(err) {
		t.Fatalf("应返回 ErrServiceNotDeclared, got=%v", err)
	}
	// 未绑定 -> 选会话最少的
	any, err := svc.pickClient(&tunnelEndpoint{def: TunnelDef{Name: "a", Service: "http"}})
	if nil != err || any.id != "idle" {
		t.Fatalf("应选会话最少的 idle, got=%v err=%v", any, err)
	}
	// 该服务无人声明
	if _, err = svc.pickClient(&tunnelEndpoint{def: TunnelDef{Name: "n", Service: "nobody"}}); nil == err {
		t.Fatal("没有任何客户端声明该服务时应报错")
	} else if !isErrNoTunnel(err) {
		t.Fatalf("应返回 ErrNoTunnel, got=%v", err)
	}
}

// TestPerClientToken 不同客户端用不同口令, 拿别人的口令连不上
func TestPerClientToken(t *testing.T) {
	target := startPrefixTarget(t, "p-")
	const tokenA = "token-alice-00001"
	const tokenB = "token-bob-000002"

	svc := startService(t, ServerConfig{
		Tunnels: []TunnelDef{
			{Name: "a", Listen: "127.0.0.1:0", Client: "alice", Service: "svc", Token: tokenA},
			{Name: "b", Listen: "127.0.0.1:0", Client: "bob", Service: "svc", Token: tokenB},
		},
	})

	// alice 用自己的口令, 正常接入
	startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "alice",
		Token:    tokenA,
		Services: []ServiceDef{{Name: "svc", Target: target}},
	})
	waitUntil(t, 3*time.Second, func() bool { return len(svc.Stats().Clients) == 1 }, "alice 应接入")

	// bob 拿 alice 的口令, 永远接入不了
	imp := startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "bob",
		Token:    tokenA,
		Services: []ServiceDef{{Name: "svc", Target: target}},
	})
	time.Sleep(1200 * time.Millisecond)
	if imp.Stats().Ready {
		t.Fatal("用别人口令的客户端不应接入成功")
	}
	if len(svc.Stats().Clients) != 1 {
		t.Fatalf("只应有 alice 在线, got=%d", len(svc.Stats().Clients))
	}
	expectPrefix(t, svc.UserAddrs()["a"], "p-")
}

// TestClientRefusesUndeclaredService 被攻陷的服务端下发未声明的服务名时,
// 客户端必须拒绝拨号 —— 这条边界决定了服务端沦陷后能不能把客户端当跳板.
func TestClientRefusesUndeclaredService(t *testing.T) {
	// 客户端唯一声明过的服务指向这个端口, 记有没有人连过
	bait, hit := startCountingTarget(t)

	srv, err := net.Listen("tcp", "127.0.0.1:0")
	if nil != err {
		t.Fatal(err)
	}
	defer srv.Close()

	go func() { // 冒充服务端: 完成握手后下发一个客户端没声明的服务
		conn, err := srv.Accept()
		if nil != err {
			return
		}
		defer conn.Close()
		frame, err := protocol.Recv(conn, 3*time.Second)
		if nil != err {
			return
		}
		if _, err = protocol.ServerHandshake(conn, frame, "evil-server", func(string) string { return "" }, 3*time.Second); nil != err {
			return
		}
		_ = protocol.Send(conn, itunnel.MsgNewSession, 1, &itunnel.NewSessionPayload{SessionID: "sid-evil", Service: "evil-service"})
		time.Sleep(800 * time.Millisecond)
	}()

	cli := startClient(t, ClientConfig{
		Server:   srv.Addr().String(),
		ClientID: "victim",
		Services: []ServiceDef{{Name: "only-this", Target: bait}},
	})
	waitUntil(t, 3*time.Second, func() bool { return cli.Stats().Ready }, "客户端应与假服务端建立控制连接")

	time.Sleep(600 * time.Millisecond)
	if hit.Load() > 0 {
		t.Fatal("客户端不应去连它没有声明过的服务")
	}
}

// TestSameClientIDReplacesOldControlConn 同一 client-id 重复接入时后来的替换先前的;
// 已建立的数据会话不受影响 —— 数据连接不依附控制连接, 这是"客户端重启不掉线"的前提.
func TestSameClientIDReplacesOldControlConn(t *testing.T) {
	ticking := startTickerTarget(t)
	fresh := startPrefixTarget(t, "NEW:")

	svc := startService(t, ServerConfig{
		Tunnels: []TunnelDef{{Name: "t", Listen: "127.0.0.1:0", Client: "dup", Service: "svc"}},
	})

	// 第一个客户端: 服务指向持续吐数据的 target
	oldCLI := startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "dup",
		// 被替换后不要马上抢回来, 否则两边来回顶, 测试无法判断
		ReconnectSec: 3600,
		Services:     []ServiceDef{{Name: "svc", Target: ticking}},
	})
	waitUntil(t, 3*time.Second, func() bool { return oldCLI.Stats().Ready }, "第一个客户端应接入")

	addr := svc.UserAddrs()["t"]
	user, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if nil != err {
		t.Fatal(err)
	}
	defer user.Close()
	reader := bufio.NewReader(user)
	first, err := reader.ReadString('\n')
	if nil != err {
		t.Fatalf("旧会话应能读到数据: %s", err.Error())
	}

	// 同名客户端接入, 目标换成另一个服务
	newCLI := startClient(t, ClientConfig{
		Server:   svc.TunnelAddr().String(),
		ClientID: "dup",
		Services: []ServiceDef{{Name: "svc", Target: fresh}},
	})
	waitUntil(t, 3*time.Second, func() bool { return newCLI.Stats().Ready }, "同名客户端应接入")
	waitUntil(t, 3*time.Second, func() bool { return !oldCLI.Stats().Ready }, "被替换的客户端控制连接应断开")
	if got := svc.Stats().Clients; len(got) != 1 {
		t.Fatalf("同名客户端接入后仍应只有一个在线, got=%d", len(got))
	}

	// 旧会话必须继续吐数据(替换不应波及已在转发的连接)
	second, err := reader.ReadString('\n')
	if nil != err {
		t.Fatalf("替换客户端后旧会话应继续转发: %s", err.Error())
	}
	if second == first {
		t.Fatalf("旧会话应在持续接收数据, 两次读到同一个 %q", first)
	}

	// 新会话由替换进来的客户端承接
	expectPrefix(t, addr, "NEW:")
}

// startTickerTarget 启动一个持续吐数据的 TCP 服务, 用于观察数据会话是否被打断
func startTickerTarget(t *testing.T) string {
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
				for i := 0; i < 1000; i++ {
					if _, err = conn.Write([]byte(fmt.Sprintf("tick-%d\n", i))); nil != err {
						return
					}
					time.Sleep(60 * time.Millisecond)
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// startPrefixTarget 启动一个先吐出 prefix 再回显数据的目标服务, 用于区分命中了哪个目标
func startPrefixTarget(t *testing.T, prefix string) string {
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
				if _, err := conn.Write([]byte(prefix)); nil != err {
					return
				}
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// startCountingTarget 启动一个记录被连接次数的目标服务
func startCountingTarget(t *testing.T) (addr string, hits *atomic.Int64) {
	t.Helper()
	counter := &atomic.Int64{}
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
			counter.Add(1)
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), counter
}

// expectPrefix 连接 addr 并校验前 wantLen 个字节, 用于确认命中了哪个目标
func expectPrefix(t *testing.T, addr string, want string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if nil != err {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); nil != err {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err = io.ReadFull(conn, got); nil != err {
		t.Fatalf("读取 %s 的前缀失败: %s", addr, err.Error())
	}
	if string(got) != want {
		t.Fatalf("隧道 %s 命中了错误的目标: got=%q want=%q", addr, string(got), want)
	}
}

// expectClosed 连接 addr 后应当被对端立刻断开, 且读不到数据
func expectClosed(t *testing.T, addr string) error {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if nil != err {
		return err
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); nil != err {
		return err
	}
	buf := make([]byte, 1)
	if _, err = conn.Read(buf); nil == err {
		return fmt.Errorf("expected connection closed, but read %q", string(buf))
	}
	return nil
}

// isErr* 便捷判断, 让上面的用例读起来更直接
func isErrClientNotFound(err error) bool     { return errors.Is(err, itunnel.ErrClientNotFound) }
func isErrServiceNotDeclared(err error) bool { return errors.Is(err, itunnel.ErrServiceNotDeclared) }
func isErrNoTunnel(err error) bool           { return errors.Is(err, itunnel.ErrNoTunnel) }
