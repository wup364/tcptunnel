// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

package protocol

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"tcptunnel/itunnel"
)

// TestFrameRoundTrip 帧编解码应能无损还原
func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := &Frame{Type: itunnel.MsgNewSession, Seq: 9, Payload: []byte(`{"session_id":"abc"}`)}
	if err := WriteFrame(&buf, want); nil != err {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buf)
	if nil != err {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.Seq != want.Seq || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("frame mismatch: got %+v want %+v", got, want)
	}

	payload := &itunnel.NewSessionPayload{}
	if err := got.Scan(payload); nil != err {
		t.Fatal(err)
	}
	if payload.SessionID != "abc" {
		t.Fatalf("payload scan failed: %+v", payload)
	}
}

// TestFrameTooLarge 超过上限的载荷必须被拒绝
func TestFrameTooLarge(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, &Frame{Type: itunnel.MsgError, Payload: make([]byte, itunnel.FrameMaxPayload+1)}); !errors.Is(err, itunnel.ErrFrameTooLarge) {
		t.Fatalf("want ErrFrameTooLarge, got %v", err)
	}
}

// TestReadFrameInvalidHeader 非法魔数与不支持的版本都要报错
func TestReadFrameInvalidHeader(t *testing.T) {
	head := make([]byte, itunnel.FrameHeaderSize)
	if _, err := ReadFrame(bytes.NewReader(head)); !errors.Is(err, itunnel.ErrProtocol) {
		t.Fatalf("want ErrProtocol for bad magic, got %v", err)
	}

	var buf bytes.Buffer
	_ = WriteFrame(&buf, &Frame{Type: itunnel.MsgAck})
	good := buf.Bytes()
	good[2] = itunnel.ProtocolVersion + 1
	if _, err := ReadFrame(bytes.NewReader(good)); !errors.Is(err, itunnel.ErrUnsupportedVersion) {
		t.Fatalf("want ErrUnsupportedVersion, got %v", err)
	}
}

// TestDigest 摘要必须稳定, 且不同输入产生不同结果
func TestDigest(t *testing.T) {
	if ControlDigest("token", "nonce", "client") != ControlDigest("token", "nonce", "client") {
		t.Fatal("control digest is not stable")
	}
	if ControlDigest("token", "nonce", "client") == ControlDigest("token", "nonce", "other") {
		t.Fatal("control digest ignores client id")
	}
	if SessionDigest("token", "session", "client") == SessionDigest("token", "session2", "client") {
		t.Fatal("session digest ignores session id")
	}
	if ControlDigest("token", "nonce", "client") == ControlDigest("other", "nonce", "client") {
		t.Fatal("digest ignores token")
	}
}

// pipePair 创建一对内存连接, 便于在无端口占用的情况下测试握手
func pipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() {
		left.Close()
		right.Close()
	})
	return left, right
}

// TestHandshakeWithoutToken 未配置口令时握手应直接完成
func TestHandshakeWithoutToken(t *testing.T) {
	client, server := pipePair(t)
	hello := serveHandshake(server, "", "server-id")
	if err := ClientHandshake(client, "client-id", "", nil, 2*time.Second); nil != err {
		t.Fatalf("client handshake: %v", err)
	}
	if got := <-hello; nil != got {
		t.Fatalf("server handshake: %v", got)
	}
}

// TestHandshakeWithToken 配置口令后, 口令正确才能握手成功
func TestHandshakeWithToken(t *testing.T) {
	client, server := pipePair(t)
	hello := serveHandshake(server, "right-token", "server-id")
	if err := ClientHandshake(client, "client-id", "right-token", nil, 2*time.Second); nil != err {
		t.Fatalf("client handshake: %v", err)
	}
	if got := <-hello; nil != got {
		t.Fatalf("server handshake: %v", got)
	}
}

// TestHandshakeWrongToken 口令错误时服务端必须拒绝
func TestHandshakeWrongToken(t *testing.T) {
	client, server := pipePair(t)
	hello := serveHandshake(server, "right-token", "server-id")
	if err := ClientHandshake(client, "client-id", "wrong-token", nil, 2*time.Second); !errors.Is(err, itunnel.ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
	if got := <-hello; !errors.Is(got, itunnel.ErrUnauthorized) {
		t.Fatalf("server side want ErrUnauthorized, got %v", got)
	}
}

// TestSessionOpenAccept 数据连接首帧校验
func TestSessionOpenAccept(t *testing.T) {
	client, server := pipePair(t)
	accepted := make(chan error, 1)
	go func() {
		frame, err := Recv(server, 2*time.Second)
		if nil != err {
			accepted <- err
			return
		}
		open, err := AcceptSession(server, frame, func(string) string { return "token" }, 2*time.Second)
		if nil != err {
			accepted <- err
			return
		}
		if open.SessionID != "sid" || open.ClientID != "client-id" {
			accepted <- errors.New("session payload mismatch")
			return
		}
		accepted <- nil
	}()
	if err := OpenSession(client, "sid", "client-id", "token", 2*time.Second); nil != err {
		t.Fatalf("open session: %v", err)
	}
	if err := <-accepted; nil != err {
		t.Fatalf("accept session: %v", err)
	}
}

// serveHandshake 在协程中完成服务端握手(读取 HELLO 首帧 -> 认证 -> ACK), 返回错误结果通道
func serveHandshake(conn net.Conn, token string, serverID string) <-chan error {
	result := make(chan error, 1)
	go func() {
		frame, err := ReadFrame(conn)
		if nil != err {
			result <- err
			return
		}
		_, err = ServerHandshake(conn, frame, serverID, func(string) string { return token }, 2*time.Second)
		result <- err
	}()
	return result
}

// TestHandshakePerClientToken 服务端按 client-id 分发口令: 各客户端只能用各自的口令
func TestHandshakePerClientToken(t *testing.T) {
	tokens := map[string]string{"alice": "token-alice-0001", "bob": "token-bob-0002"}
	lookup := func(id string) string { return tokens[id] }

	// 各用各的口令都通过
	for id, token := range tokens {
		client, server := pipePair(t)
		hello := make(chan error, 1)
		go func() {
			frame, err := ReadFrame(server)
			if nil != err {
				hello <- err
				return
			}
			_, err = ServerHandshake(server, frame, "server-id", lookup, 2*time.Second)
			hello <- err
		}()
		if err := ClientHandshake(client, id, token, nil, 2*time.Second); nil != err {
			t.Fatalf("%s handshake: %v", id, err)
		}
		if err := <-hello; nil != err {
			t.Fatalf("%s server side: %v", id, err)
		}
	}

	// 拿 alice 的口令冒充 bob 必须被拒
	client, server := pipePair(t)
	hello := make(chan error, 1)
	go func() {
		frame, err := ReadFrame(server)
		if nil != err {
			hello <- err
			return
		}
		_, err = ServerHandshake(server, frame, "server-id", lookup, 2*time.Second)
		hello <- err
	}()
	if err := ClientHandshake(client, "bob", tokens["alice"], nil, 2*time.Second); !errors.Is(err, itunnel.ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
	if err := <-hello; !errors.Is(err, itunnel.ErrUnauthorized) {
		t.Fatalf("server side want ErrUnauthorized, got %v", err)
	}
}

// TestHandshakeCarriesServices HELLO 应把客户端声明的服务名带到服务端
func TestHandshakeCarriesServices(t *testing.T) {
	client, server := pipePair(t)
	got := make(chan []string, 1)
	go func() {
		frame, err := ReadFrame(server)
		if nil != err {
			got <- nil
			return
		}
		hello := &itunnel.HelloPayload{}
		if nil != frame.Scan(hello) {
			got <- nil
			return
		}
		_ = Send(server, itunnel.MsgAck, frame.Seq, nil)
		got <- hello.Services
	}()
	if err := ClientHandshake(client, "client-id", "", []string{"ssh", "rdp"}, 2*time.Second); nil != err {
		t.Fatalf("handshake: %v", err)
	}
	services := <-got
	if len(services) != 2 || services[0] != "ssh" || services[1] != "rdp" {
		t.Fatalf("services not carried: %v", services)
	}
}
