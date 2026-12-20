// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 隧道客户端: 主动向服务端发起一条常驻控制连接, 收到会话派发后
// 连接本地(或内网)目标服务, 再回连一条数据连接完成配对与转发.
//
// 整个过程只用到出站连接, 内网机器不需要开放任何端口.

package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wup364/pakku/pkg/logs"

	"tcptunnel/internal/protocol"
	"tcptunnel/itunnel"
)

// NewClient 实例化隧道客户端
func NewClient(conf ClientConfig) *Client {
	conf.Normalize()
	return &Client{
		conf:     conf,
		cid:      conf.ClientID,
		forwards: NewConnSet(),
	}
}

// Client 隧道客户端
type Client struct {
	conf ClientConfig
	cid  string

	forwards *ConnSet // 正在转发的连接

	tlsConf *tls.Config // 连接服务端的 TLS 配置, nil 表示明文

	lock      sync.RWMutex // 保护 running / control
	control   net.Conn     // 控制连接
	controlWt sync.Mutex   // 控制连接同一时刻只允许一个写者
	running   bool

	transfers atomic.Int64
	startedAt time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Start 启动客户端, 后台维持控制连接并在断线时自动重连
func (c *Client) Start() error {
	var tlsConf *tls.Config
	if c.conf.TLSEnable {
		pins, err := c.conf.TLSPins()
		if nil != err {
			return err
		}
		if c.conf.TLSInsecure {
			logs.Warn("已跳过服务端证书指纹校验(tls-insecure), 存在中间人风险, 仅可用于测试")
		}
		if tlsConf, err = protocol.NewClientTLSConfig(pins, c.conf.TLSSNI, c.conf.TLSInsecure); nil != err {
			return err
		}
		if len(c.conf.TLSSNI) > 0 {
			logs.Infof("客户端 TLS 将发送 SNI=%s(默认不发 SNI, 只在服务端前面有按 SNI 路由的终结器时才需要配置)", c.conf.TLSSNI)
		}
	}

	c.lock.Lock()
	if c.running {
		c.lock.Unlock()
		return itunnel.ErrAlreadyRunning
	}
	c.tlsConf = tlsConf
	c.running = true
	c.lock.Unlock()

	c.startedAt = time.Now()
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.wg.Add(1)
	go c.runLoop()
	return nil
}

// Stop 停止客户端, 关闭控制连接与所有进行中的会话
func (c *Client) Stop(ctx context.Context) error {
	c.lock.Lock()
	if !c.running {
		c.lock.Unlock()
		return nil
	}
	c.running = false
	control := c.control
	c.control = nil
	c.lock.Unlock()

	if nil != c.cancel {
		c.cancel()
	}
	if nil != control {
		_ = c.writeControl(control, itunnel.MsgBye, 0, nil)
		control.Close()
	}
	c.forwards.CloseAll()

	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats 运行状态
func (c *Client) Stats() itunnel.Stats {
	c.lock.RLock()
	ready, running, secure := c.control != nil, c.running, nil != c.tlsConf
	c.lock.RUnlock()

	stats := itunnel.Stats{
		Running:  running,
		Ready:    ready,
		Peer:     c.conf.Server,
		Sessions: c.transfers.Load(),
		TLS:      secure,
	}
	if running {
		stats.Uptime = time.Since(c.startedAt)
	}
	return stats
}

// ClientID 客户端实例ID
func (c *Client) ClientID() string { return c.cid }

// Services 客户端代理的服务清单, 形如 "ssh -> 127.0.0.1:22"
func (c *Client) Services() []string {
	res := make([]string, 0, len(c.conf.Services))
	for _, def := range c.conf.Services {
		res = append(res, def.Name+" -> "+def.Target)
	}
	return res
}

// runLoop 控制连接循环, 断开后按指数退避重连
func (c *Client) runLoop() {
	defer c.wg.Done()
	backoff := c.conf.Reconnect()
	for {
		started := time.Now()
		err := c.runOnce()
		if nil != c.ctx.Err() {
			return
		}
		if time.Since(started) > 2*backoff { // 连接曾经稳定过, 重置退避
			backoff = c.conf.Reconnect()
		}
		logs.Warnf("控制连接已断开(%s), %s 后重连 %s", err.Error(), backoff, c.conf.Server)

		select {
		case <-c.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > MaxReconnect() {
			backoff = MaxReconnect()
		}
	}
}

// runOnce 建立一次控制连接并处理服务端下发的消息
func (c *Client) runOnce() error {
	conn, err := net.DialTimeout("tcp", c.conf.Server, c.conf.Dial())
	if nil != err {
		return err
	}
	conn, err = c.secureServerSide(conn)
	if nil != err {
		return err // 握手失败时底层连接已被关闭
	}
	if err := protocol.ClientHandshake(conn, c.cid, c.conf.Token, c.conf.ServiceNames(), c.conf.Handshake()); nil != err {
		conn.Close()
		return err
	}
	c.setControl(conn)
	defer func() {
		c.clearControl(conn)
		conn.Close()
	}()
	logs.Infof("控制连接已建立: server=%s client_id=%s services=%v", c.conf.Server, c.cid, c.conf.ServiceNames())

	for {
		frame, err := protocol.Recv(conn, c.conf.IdleTimeout())
		if nil != err {
			return err
		}
		switch frame.Type {
		case itunnel.MsgPing:
			_ = c.writeControl(conn, itunnel.MsgPong, frame.Seq, nil)
		case itunnel.MsgNewSession:
			payload := &itunnel.NewSessionPayload{}
			if err := frame.Scan(payload); nil != err || len(payload.SessionID) == 0 {
				logs.Debugf("NEW-SESSION 载荷无效: %v", err)
				continue
			}
			c.wg.Add(1)
			go c.handleSession(payload.SessionID, payload.Service)
		case itunnel.MsgBye:
			return fmt.Errorf("服务端关闭了控制连接")
		case itunnel.MsgError:
			return protocol.ErrorFrom(frame)
		default:
			logs.Debugf("忽略控制消息 %s", frame.Type)
		}
	}
}

// handleSession 承接一个会话: 解析服务名 -> 连接目标服务 -> 回连服务端数据端口 -> 双向透传
//
// 目标地址只从本地服务表解析, 服务端只能按名字引用; 没声明过的服务直接拒绝,
// 这样即使服务端被攻陷也无法把客户端当成连任意地址的跳板.
func (c *Client) handleSession(sessionID string, service string) {
	defer c.wg.Done()

	targetAddr, ok := c.conf.ServiceTarget(service)
	if !ok {
		logs.Warnf("会话 %s 引用了未声明的服务 %q, 拒绝接入", sessionID, service)
		return
	}

	target, err := net.DialTimeout("tcp", targetAddr, c.conf.Dial())
	if nil != err {
		logs.Warnf("会话 %s 连接目标服务 %s 失败: %s", sessionID, targetAddr, err.Error())
		return
	}
	defer target.Close()

	forward, err := net.DialTimeout("tcp", c.conf.Server, c.conf.Dial())
	if nil != err {
		logs.Warnf("会话 %s 回连服务端 %s 失败: %s", sessionID, c.conf.Server, err.Error())
		return
	}
	forward, err = c.secureServerSide(forward)
	if nil != err {
		logs.Warnf("会话 %s 与服务端 TLS 握手失败: %s", sessionID, err.Error())
		return
	}
	defer forward.Close()

	if err := protocol.OpenSession(forward, sessionID, c.cid, c.conf.Token, c.conf.Handshake()); nil != err {
		logs.Warnf("会话 %s 接入服务端失败: %s", sessionID, err.Error())
		return
	}

	c.transfers.Add(1)
	defer c.transfers.Add(-1)
	targetID := c.forwards.Add(target)
	forwardID := c.forwards.Add(forward)
	defer c.forwards.Remove(targetID)
	defer c.forwards.Remove(forwardID)

	logs.Debugf("会话 %s 开始转发: service=%s target=%s", sessionID, service, target.RemoteAddr())
	Transfer(c.ctx, target, forward, 0)
	logs.Debugf("会话 %s 转发结束", sessionID)
}

// setControl 登记控制连接
func (c *Client) setControl(conn net.Conn) {
	c.lock.Lock()
	c.control = conn
	c.lock.Unlock()
}

// secureServerSide 对面向服务端的连接做 TLS 握手, 未启用时原样返回
func (c *Client) secureServerSide(conn net.Conn) (net.Conn, error) {
	if nil == c.tlsConf {
		return conn, nil
	}
	return protocol.HandshakeClient(conn, c.tlsConf, c.conf.Handshake())
}

// clearControl 注销控制连接
func (c *Client) clearControl(conn net.Conn) {
	c.lock.Lock()
	if c.control == conn {
		c.control = nil
	}
	c.lock.Unlock()
}

// writeControl 串行化控制连接写入
func (c *Client) writeControl(conn net.Conn, msgType itunnel.MsgType, seq uint32, payload any) error {
	return sendFrame(&c.controlWt, conn, msgType, seq, payload, c.conf.Handshake())
}
