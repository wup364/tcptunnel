// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 握手与认证
//
// 控制连接: 服务端下发一次性随机数, 客户端用共享口令做 HMAC-SHA256 应答,
// 摘要中包含随机数, 因此不能被重放.
//
// 数据连接: 会话ID由服务端随机生成且只使用一次, 直接充当挑战值,
// 因此首帧即可完成认证, 不需要额外往返.

package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"time"

	"tcptunnel/itunnel"
)

// NewNonce 生成一次性随机数
func NewNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); nil != err {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// ControlDigest 控制连接认证摘要: HMAC-SHA256(key = token, msg = nonce|control|clientID)
func ControlDigest(token string, nonce string, clientID string) string {
	return hmacHex(token, nonce+"|control|"+clientID)
}

// SessionDigest 数据连接认证摘要: HMAC-SHA256(key = token, msg = sessionID|session|clientID)
func SessionDigest(token string, sessionID string, clientID string) string {
	return hmacHex(token, sessionID+"|session|"+clientID)
}

// hmacHex 计算 HMAC-SHA256 并输出十六进制
func hmacHex(token string, message string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

// equalDigest 常量时间比较, 避免时序侧信道
func equalDigest(want string, got string) bool {
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// Hostname 当前主机名, 仅用于日志展示
func Hostname() string {
	if name, err := os.Hostname(); nil == err {
		return name
	}
	return ""
}

// ClientHandshake 客户端侧控制连接握手, 拨号成功后立即调用
//
// services 为客户端自愿声明的服务名, 服务端只能引用这些名字.
func ClientHandshake(conn net.Conn, clientID string, token string, services []string, timeout time.Duration) error {
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); nil != err {
		return err
	}
	hello := &itunnel.HelloPayload{Version: itunnel.ProtocolVersion, ClientID: clientID, Hostname: Hostname(), Services: services}
	if err := Send(conn, itunnel.MsgHello, 1, hello); nil != err {
		return err
	}

	frame, err := Recv(conn, timeout)
	if nil != err {
		return err
	}
	switch frame.Type {
	case itunnel.MsgChallenge: // 服务端要求认证
		challenge := &itunnel.ChallengePayload{}
		if err := frame.Scan(challenge); nil != err {
			return err
		}
		if err := conn.SetWriteDeadline(time.Now().Add(timeout)); nil != err {
			return err
		}
		auth := &itunnel.AuthPayload{ClientID: clientID, Digest: ControlDigest(token, challenge.Nonce, clientID)}
		if err := Send(conn, itunnel.MsgAuth, 2, auth); nil != err {
			return err
		}
		if _, err := Expect(conn, itunnel.MsgAck, timeout); nil != err {
			return err
		}
	case itunnel.MsgAck: // 服务端未开启认证
	default:
		return fmt.Errorf("%w: unexpected %s after HELLO", itunnel.ErrProtocol, frame.Type)
	}
	return ClearDeadline(conn)
}

// ServerHandshake 服务端侧控制连接握手, 返回客户端身份
//
// helloFrame 为调用方已经读取到的首帧, 传入类型必须是 HELLO.
// tokenFor 按 client-id 返回该客户端应使用的认证口令(支持每条隧道/每个客户端独立口令).
func ServerHandshake(conn net.Conn, helloFrame *Frame, serverID string, tokenFor func(clientID string) string, timeout time.Duration) (*itunnel.HelloPayload, error) {
	if helloFrame.Type != itunnel.MsgHello {
		return nil, fmt.Errorf("%w: the first frame must be HELLO, got %s", itunnel.ErrProtocol, helloFrame.Type)
	}
	hello := &itunnel.HelloPayload{}
	if err := helloFrame.Scan(hello); nil != err {
		return nil, err
	}
	if hello.Version != itunnel.ProtocolVersion {
		_ = SendError(conn, "version", fmt.Sprintf("unsupported protocol version %d", hello.Version))
		return nil, itunnel.ErrUnsupportedVersion
	}
	if len(hello.ClientID) == 0 {
		_ = SendError(conn, "client", "client_id is required")
		return nil, itunnel.ErrProtocol
	}

	token := ""
	if nil != tokenFor {
		token = tokenFor(hello.ClientID)
	}
	if len(token) > 0 { // 开启认证
		nonce, err := NewNonce()
		if nil != err {
			return nil, err
		}
		if err := conn.SetWriteDeadline(time.Now().Add(timeout)); nil != err {
			return nil, err
		}
		if err := Send(conn, itunnel.MsgChallenge, helloFrame.Seq, &itunnel.ChallengePayload{Nonce: nonce, ServerID: serverID}); nil != err {
			return nil, err
		}
		authFrame, err := Expect(conn, itunnel.MsgAuth, timeout)
		if nil != err {
			return nil, err
		}
		auth := &itunnel.AuthPayload{}
		if err := authFrame.Scan(auth); nil != err {
			return nil, err
		}
		if !equalDigest(ControlDigest(token, nonce, hello.ClientID), auth.Digest) {
			_ = SendError(conn, "unauthorized", "authentication failed")
			return nil, itunnel.ErrUnauthorized
		}
	}

	if err := Send(conn, itunnel.MsgAck, helloFrame.Seq, nil); nil != err {
		return nil, err
	}
	return hello, ClearDeadline(conn)
}

// OpenSession 客户端在新建的数据连接上声明会话并完成认证, 成功后连接用于裸数据透传
func OpenSession(conn net.Conn, sessionID string, clientID string, token string, timeout time.Duration) error {
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); nil != err {
		return err
	}
	open := &itunnel.SessionOpenPayload{
		SessionID: sessionID,
		ClientID:  clientID,
		Digest:    SessionDigest(token, sessionID, clientID),
	}
	if err := Send(conn, itunnel.MsgSessionOpen, 1, open); nil != err {
		return err
	}
	if _, err := Expect(conn, itunnel.MsgAck, timeout); nil != err {
		return err
	}
	return ClearDeadline(conn)
}

// AcceptSession 服务端在数据连接上校验会话声明, 成功后连接用于裸数据透传
//
// openFrame 为调用方已经读取到的首帧, 传入类型必须是 SESSION-OPEN.
// tokenFor 按声明的 client-id 返回认证口令, 与控制连接保持一致.
func AcceptSession(conn net.Conn, openFrame *Frame, tokenFor func(clientID string) string, timeout time.Duration) (*itunnel.SessionOpenPayload, error) {
	if openFrame.Type != itunnel.MsgSessionOpen {
		return nil, fmt.Errorf("%w: the first frame must be SESSION-OPEN, got %s", itunnel.ErrProtocol, openFrame.Type)
	}
	open := &itunnel.SessionOpenPayload{}
	if err := openFrame.Scan(open); nil != err {
		return nil, err
	}
	token := ""
	if nil != tokenFor {
		token = tokenFor(open.ClientID)
	}
	if len(token) > 0 && !equalDigest(SessionDigest(token, open.SessionID, open.ClientID), open.Digest) {
		_ = SendError(conn, "unauthorized", "invalid session digest")
		return nil, itunnel.ErrUnauthorized
	}

	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); nil != err {
		return nil, err
	}
	if err := Send(conn, itunnel.MsgAck, openFrame.Seq, nil); nil != err {
		return nil, err
	}
	return open, ClearDeadline(conn)
}
