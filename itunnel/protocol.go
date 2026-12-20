// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 隧道控制协议 v3
//
// 连接分两类, 都由客户端主动发起(内网穿透只需要出站端口):
//
//	控制连接 : 客户端常驻一条, 承载认证、心跳和会话派发
//	数据连接 : 每个用户会话一条, 建立后立即切换为裸 TCP 透传
//
// 帧格式(大端序, 14 字节帧头 + 变长 JSON 载荷):
//
//	 0      2      3      4      5      6     10    14
//	+------+------+------+------+------+------+------+
//	| magic| ver  | type |flags|rsvd  | seq  | len  |
//	+------+------+------+------+------+------+------+
//
//	magic : 0x5454 ("TT")
//	ver   : 协议版本, 当前为 3
//	type  : 消息类型, 见 MsgType
//	flags : 保留, 当前为 0
//	rsvd  : 保留, 当前为 0
//	seq   : 序列号, 响应回填请求的 seq 便于关联
//	len   : 载荷字节数, 最大 64KB
//
// 一次会话的时序:
//
//	用户 --> 服务端            服务端 --> 客户端(控制连接)        客户端 --> 服务端(新数据连接)
//	          |  建立会话 sid       |   NEW_SESSION{sid}              |  SESSION_OPEN{sid,digest}
//	数据连接与 SESSION_OPEN 在会话有效期内配对成功之后, 该连接上不再带帧头, 直接透传字节流.
package itunnel

// 协议常量
const (
	// ProtocolVersion 当前协议版本
	ProtocolVersion uint8 = 3
	// DefaultService 未显式命名服务时使用的服务名, 单服务客户端与旧配置都落到这个名字上
	DefaultService = "default"
	// FrameMagic 帧魔数 "TT"
	FrameMagic uint16 = 0x5454
	// FrameHeaderSize 帧头长度
	FrameHeaderSize = 14
	// FrameMaxPayload 单帧最大载荷
	FrameMaxPayload = 64 * 1024
)

// MsgType 控制消息类型
type MsgType uint8

const (
	// MsgHello 控制连接握手, 客户端声明协议版本与身份
	MsgHello MsgType = 1
	// MsgChallenge 服务端下发的认证挑战(一次性随机数)
	MsgChallenge MsgType = 2
	// MsgAuth 客户端提交的认证应答(HMAC 摘要)
	MsgAuth MsgType = 3
	// MsgAck 通用应答, 表示上一步骤被接受
	MsgAck MsgType = 10
	// MsgPing 心跳探测
	MsgPing MsgType = 11
	// MsgPong 心跳应答
	MsgPong MsgType = 12
	// MsgNewSession 服务端在控制连接上通知客户端: 有一个新会话等待接入
	MsgNewSession MsgType = 20
	// MsgSessionOpen 客户端在新建的数据连接上声明它要承接哪个会话
	MsgSessionOpen MsgType = 21
	// MsgBye 优雅关闭连接
	MsgBye MsgType = 30
	// MsgError 错误通知, 发送方随后会关闭连接
	MsgError MsgType = 60
)

// String 消息类型的可读名称
func (t MsgType) String() string {
	switch t {
	case MsgHello:
		return "HELLO"
	case MsgChallenge:
		return "CHALLENGE"
	case MsgAuth:
		return "AUTH"
	case MsgAck:
		return "ACK"
	case MsgPing:
		return "PING"
	case MsgPong:
		return "PONG"
	case MsgNewSession:
		return "NEW-SESSION"
	case MsgSessionOpen:
		return "SESSION-OPEN"
	case MsgBye:
		return "BYE"
	case MsgError:
		return "ERROR"
	default:
		return "UNKNOWN"
	}
}

// HelloPayload MsgHello 载荷
//
// Services 只携带客户端自愿声明的服务名(不含地址), 服务端只能按名字引用.
type HelloPayload struct {
	Version  uint8    `json:"version"`
	ClientID string   `json:"client_id"`
	Hostname string   `json:"hostname,omitempty"`
	Services []string `json:"services,omitempty"`
}

// ChallengePayload MsgChallenge 载荷
type ChallengePayload struct {
	Nonce    string `json:"nonce"`
	ServerID string `json:"server_id"`
}

// AuthPayload MsgAuth 载荷
type AuthPayload struct {
	ClientID string `json:"client_id"`
	Digest   string `json:"digest"`
}

// NewSessionPayload MsgNewSession 载荷, 服务端 -> 客户端
//
// Service 为隧道表里配置的服务名, 客户端据此在本地解析出真实目标地址.
type NewSessionPayload struct {
	SessionID string `json:"session_id"`
	Service   string `json:"service,omitempty"`
}

// SessionOpenPayload MsgSessionOpen 载荷, 客户端 -> 服务端(数据连接首帧)
type SessionOpenPayload struct {
	SessionID string `json:"session_id"`
	ClientID  string `json:"client_id"`
	Digest    string `json:"digest"`
}

// ErrorPayload MsgError 载荷
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
