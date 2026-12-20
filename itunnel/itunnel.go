// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// Package itunnel 定义隧道组件之间的公共契约: 控制协议、运行状态和错误.
//
// 本包只有接口与值类型, 实现位于 internal 目录:
//
//	internal/protocol  控制帧编解码、握手与认证
//	internal/tunnel    隧道服务端与客户端
//	internal/modules   把隧道组件封装成 pakku 模块, 由 cmd 下的入口加载
package itunnel

import (
	"context"
	"errors"
	"net"
	"time"
)

// Component 隧道组件(服务端或客户端)的运行控制
type Component interface {
	// Start 启动组件, 绑定失败立即返回错误, 成功后在后台运行
	Start() error
	// Stop 停止组件并等待后台协程退出, ctx 超时后强制返回
	Stop(ctx context.Context) error
}

// Stats 组件运行状态
type Stats struct {
	Running  bool          // 是否运行中
	Ready    bool          // 服务端: 至少一条客户端控制连接在线; 客户端: 已连上服务端
	Peer     string        // 对端地址或服务端地址
	Sessions int64         // 正在转发的会话数量
	Uptime   time.Duration // 已运行时长
	TLS      bool          // 传输是否启用了 TLS 加密
	Clients  []ClientStat  // 服务端: 各客户端在线状态
	Tunnels  []TunnelStat  // 服务端: 各隧道定义的对外状态
}

// ClientStat 单个客户端的在线状态
type ClientStat struct {
	ClientID string   // 客户端身份
	Hostname string   // 客户端主机名
	Addr     string   // 控制连接来源地址
	Services []string // 客户端声明的服务名
	Sessions int64    // 该客户端当前转发中的会话数
}

// TunnelStat 单条隧道定义的对外状态
type TunnelStat struct {
	Name     string // 隧道名
	Listen   string // 对外监听地址
	Client   string // 绑定的客户端 client-id
	Service  string // 引用的服务名
	Ready    bool   // 绑定的客户端是否在线
	Sessions int64  // 该隧道当前转发中的会话数
}

var (
	// ErrNotRunning 组件未运行
	ErrNotRunning = errors.New("tunnel: component is not running")
	// ErrAlreadyRunning 组件已在运行
	ErrAlreadyRunning = errors.New("tunnel: component is already running")
	// ErrUnauthorized 认证失败
	ErrUnauthorized = errors.New("tunnel: unauthorized")
	// ErrProtocol 协议格式或时序错误
	ErrProtocol = errors.New("tunnel: protocol violation")
	// ErrFrameTooLarge 消息帧超过最大长度
	ErrFrameTooLarge = errors.New("tunnel: frame too large")
	// ErrUnsupportedVersion 协议版本不受支持
	ErrUnsupportedVersion = errors.New("tunnel: unsupported protocol version")
	// ErrSessionNotFound 会话不存在、已过期或已被使用
	ErrSessionNotFound = errors.New("tunnel: session not found")
	// ErrNoTunnel 用户侧没有匹配的隧道定义(端口未配置或客户端未声明该服务)
	ErrNoTunnel = errors.New("tunnel: no matching tunnel")
	// ErrClientNotFound 隧道定义指定的客户端当前不在线
	ErrClientNotFound = errors.New("tunnel: client is not online")
	// ErrServiceNotDeclared 客户端未声明隧道所引用的服务名
	ErrServiceNotDeclared = errors.New("tunnel: service is not declared by client")
	// ErrTLSConfig TLS 配置无效(缺指纹、证书加载失败等)
	ErrTLSConfig = errors.New("tunnel: tls configuration error")
	// ErrTLSVerify 服务端证书指纹与固定的指纹不匹配
	ErrTLSVerify = errors.New("tunnel: server certificate fingerprint mismatch")
)

// CloserConn 优先半关闭连接, 不支持时退化为 Close
func CloserConn(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}
