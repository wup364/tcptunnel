// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// TLS 辅助函数与证书指纹固定的单元测试

package protocol

import (
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tcptunnel/itunnel"
)

// TestParsePins 指纹解析应容忍大小写/冒号/多种分隔符, 拒绝非法长度与非十六进制
func TestParsePins(t *testing.T) {
	const good = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"
	pins, err := ParsePins(" " + strings.ToUpper(good) + " , " + good + " ")
	if nil != err {
		t.Fatal(err)
	}
	if len(pins) != 2 {
		t.Fatalf("want 2 pins, got %d", len(pins))
	}
	for _, p := range pins {
		if p != good {
			t.Fatalf("pin not normalized: %s", p)
		}
	}

	if _, err := ParsePins("deadbeef"); !errors.Is(err, itunnel.ErrTLSConfig) {
		t.Fatalf("短指纹应报 ErrTLSConfig, got=%v", err)
	}
	if _, err := ParsePins(strings.Repeat("z", 64)); !errors.Is(err, itunnel.ErrTLSConfig) {
		t.Fatalf("非十六进制应报 ErrTLSConfig, got=%v", err)
	}
	if empty, err := ParsePins("  "); nil != err || len(empty) != 0 {
		t.Fatalf("空白列表应返回空且无错误, got=%v err=%v", empty, err)
	}
}

// TestFormatFingerprint 冒号分组便于人工核对
func TestFormatFingerprint(t *testing.T) {
	got := FormatFingerprint("ab12CD34")
	if got != "ab:12:cd:34" {
		t.Fatalf("unexpected format: %s", got)
	}
}

// TestEnsureServerTLSGeneratesAndReuses 首次生成, 二次加载指纹稳定
func TestEnsureServerTLSGeneratesAndReuses(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "s.crt")
	key := filepath.Join(dir, "s.key")

	conf1, pin1, generated1, err := EnsureServerTLS(cert, key)
	if nil != err {
		t.Fatal(err)
	}
	if !generated1 {
		t.Fatal("首次应标记为新生成")
	}
	if conf1 == nil || len(pin1) != 64 {
		t.Fatalf("bad result conf=%v pin=%s", conf1, pin1)
	}

	_, pin2, generated2, err := EnsureServerTLS(cert, key)
	if nil != err {
		t.Fatal(err)
	}
	if generated2 {
		t.Fatal("二次不应再生成")
	}
	if pin2 != pin1 {
		t.Fatalf("复用证书时指纹应一致: got=%s want=%s", pin2, pin1)
	}
}

// TestEnsureServerTLSHalfMissing 只缺一个文件时必须报错而不是悄悄换指纹
func TestEnsureServerTLSHalfMissing(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "s.crt")
	key := filepath.Join(dir, "s.key")
	if _, _, _, err := EnsureServerTLS(cert, key); nil != err {
		t.Fatal(err)
	}
	if _, _, _, err := EnsureServerTLS(cert, filepath.Join(dir, "missing.key")); !errors.Is(err, itunnel.ErrTLSConfig) {
		t.Fatalf("缺私钥应报 ErrTLSConfig, got=%v", err)
	}
}

// TestPinnedHandshake 正确指纹握手成功, 错误指纹报 ErrTLSVerify
func TestPinnedHandshake(t *testing.T) {
	dir := t.TempDir()
	serverConf, pin, _, err := EnsureServerTLS(filepath.Join(dir, "s.crt"), filepath.Join(dir, "s.key"))
	if nil != err {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverConf)
	if nil != err {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if nil != err {
				return
			}
			go func() {
				tlsConn := tls.Server(conn, serverConf)
				_ = tlsConn.Handshake()
				tlsConn.Close()
			}()
		}
	}()

	// 固定正确指纹 -> 成功
	if err := dialWithPin(t, ln.Addr().String(), pin); nil != err {
		t.Fatalf("正确指纹应握手成功: %v", err)
	}

	// 固定错误指纹 -> ErrTLSVerify
	wrong := strings.Repeat("0a", 32)
	if err := dialWithPin(t, ln.Addr().String(), wrong); !errors.Is(err, itunnel.ErrTLSVerify) {
		t.Fatalf("错误指纹应报 ErrTLSVerify, got=%v", err)
	}
}

// dialWithPin 用固定指纹的客户端配置拨号并完成一次 TLS 握手
func dialWithPin(t *testing.T, addr string, pin string) error {
	t.Helper()
	pins, err := ParsePins(pin)
	if nil != err {
		return err
	}
	clientConf, err := NewClientTLSConfig(pins, "", false)
	if nil != err {
		return err
	}
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if nil != err {
		return err
	}
	_, err = HandshakeClient(raw, clientConf, 2*time.Second)
	return err
}

// TestClientHelloSNI 默认不发 SNI(服务端收到空主机名), 配置了 tls-sni 才上报对应主机名.
// 这条测试锁住的是"链路上不再出现固定标识"这一行为, 改动 SNI 逻辑时不能被悄悄退化.
func TestClientHelloSNI(t *testing.T) {
	dir := t.TempDir()
	serverConf, pin, _, err := EnsureServerTLS(filepath.Join(dir, "s.crt"), filepath.Join(dir, "s.key"))
	if nil != err {
		t.Fatal(err)
	}
	pins, err := ParsePins(pin)
	if nil != err {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		sni  string
		want string
	}{
		{"默认不发 SNI", "", ""},
		{"配置后原样上报", "tunnel.example.com", "tunnel.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(chan string, 1)
			conf := serverConf.Clone()
			conf.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
				select {
				case seen <- info.ServerName:
				default:
				}
				return nil, nil // 返回 nil 表示沿用服务端原配置
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if nil != err {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					conn, err := ln.Accept()
					if nil != err {
						return
					}
					go func() {
						tlsConn := tls.Server(conn, conf)
						_ = tlsConn.Handshake()
						tlsConn.Close()
					}()
				}
			}()

			clientConf, err := NewClientTLSConfig(pins, tc.sni, false)
			if nil != err {
				t.Fatal(err)
			}
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if nil != err {
				t.Fatal(err)
			}
			conn, err := HandshakeClient(raw, clientConf, 2*time.Second)
			if nil != err {
				t.Fatalf("握手应成功, got=%v", err)
			}
			defer conn.Close()

			select {
			case got := <-seen:
				if got != tc.want {
					t.Fatalf("服务端看到的 SNI 不符: got=%q want=%q", got, tc.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("服务端没有收到 ClientHello")
			}
		})
	}
}

// TestCheckSNI 空值合法(不发 SNI); 端口/IP/路径/非法字符这类"填了也不生效"的写法必须当场报错
func TestCheckSNI(t *testing.T) {
	for _, sni := range []string{
		"", "tunnel.example.com", "a", "Tunnel.Example.COM", "tunnel_1.example.cn", "1tunnel.example.com",
	} {
		if err := CheckSNI(sni); nil != err {
			t.Errorf("合法 SNI %q 被拒: %v", sni, err)
		}
	}
	for _, sni := range []string{
		"127.0.0.1", "::1", "10.0.0.8", "tunnel.example.com:8101",
		"http://tunnel.example.com", "tunnel.example.com/path",
		"bad..example.com", "-bad.example.com", "bad-.example.com",
		"tun nel.example.com", strings.Repeat("a", 254),
	} {
		if err := CheckSNI(sni); !errors.Is(err, itunnel.ErrTLSConfig) {
			t.Errorf("非法 SNI %q 应报 ErrTLSConfig, got=%v", sni, err)
		}
	}
}

// TestNormalizeSNI 统一去空白转小写, 保证配置写法不影响线上内容
func TestNormalizeSNI(t *testing.T) {
	if got := NormalizeSNI(" Tunnel.Example.COM "); got != "tunnel.example.com" {
		t.Errorf("规范化结果不符: got=%q", got)
	}
}
