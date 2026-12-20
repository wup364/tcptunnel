// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wup364@outlook.com>.

// 隧道服务端: 一面监听用户访问, 一面等待内网客户端接入.
//
// 一张隧道表驱动全部路由: 每条隧道定义"对外监听地址 -> 某个客户端的某个服务",
// 因此一个服务端实例可以同时服务多个客户端、每个客户端也可以代理多个服务.
//
// 用户接入时服务端通过该客户端的控制连接通知它, 客户端回连一条数据连接,
// 两条连接配对成功后直接透传字节流, 因此转发路径上没有额外的协议开销.

package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wup364/pakku/pkg/logs"
	"github.com/wup364/pakku/pkg/strutil"
	"github.com/wup364/pakku/pkg/utypes"

	"tcptunnel/internal/protocol"
	"tcptunnel/itunnel"
)

// 编译期保证两个组件都满足 itunnel.Component 契约
var (
	_ itunnel.Component = (*Service)(nil)
	_ itunnel.Component = (*Client)(nil)
)

// NewService 实例化隧道服务端
func NewService(conf ServerConfig) *Service {
	conf.Normalize()
	svc := &Service{
		conf:     conf,
		sid:      strutil.GetUUID(),
		clients:  utypes.NewSafeMap[string, *clientConn](),
		pending:  utypes.NewSafeMap[string, *userSession](),
		forwards: NewConnSet(),
	}
	svc.speedKB.Store(conf.SpeedLimitKB)
	return svc
}

// Service 隧道服务端
type Service struct {
	conf ServerConfig
	sid  string

	tunnelLn  net.Listener      // 客户端接入(控制连接与数据连接)
	endpoints []*tunnelEndpoint // 每条隧道一个对外监听

	clients  *utypes.SafeMap[string, *clientConn]  // 在线客户端, key = client-id
	pending  *utypes.SafeMap[string, *userSession] // 等待客户端回连的会话
	forwards *ConnSet                              // 正在转发的连接

	tlsConf *tls.Config // 接入端口 TLS 配置, nil 表示明文传输
	tlsPin  string      // 服务端证书指纹(SHA-256/SPKI), 供客户端固定

	lock    sync.RWMutex // 保护 running
	regLock sync.Mutex   // 串行化客户端表的换入/摘除
	running bool

	transfers atomic.Int64
	seq       atomic.Uint64
	speedKB   atomic.Int64
	startedAt time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// tunnelEndpoint 一条隧道的运行态: 定义 + 对外监听器 + 活跃会话数
type tunnelEndpoint struct {
	def    TunnelDef
	ln     net.Listener
	active atomic.Int64
}

// clientConn 一个已接入客户端的控制连接
type clientConn struct {
	id       string
	hostname string
	addr     string
	conn     net.Conn
	wt       sync.Mutex // 同一条控制连接同一时刻只允许一个写者
	services map[string]struct{}
	since    time.Time
	sessions atomic.Int64 // 该客户端正在转发的会话数
}

// declares 客户端是否声明了某个服务
func (c *clientConn) declares(service string) bool {
	_, ok := c.services[service]
	return ok
}

// Start 绑定监听端口并启动后台协程, 绑定失败时立即返回错误
func (s *Service) Start() error {
	s.lock.Lock()
	if s.running {
		s.lock.Unlock()
		return itunnel.ErrAlreadyRunning
	}
	s.running = true
	s.lock.Unlock()

	if s.conf.TLSEnable {
		tlsConf, pin, generated, err := protocol.EnsureServerTLS(s.conf.TLSCertPath(), s.conf.TLSKeyPath())
		if nil != err {
			s.setRunning(false)
			return err
		}
		s.tlsConf, s.tlsPin = tlsConf, pin
		if generated {
			logs.Infof("首次运行, 已生成自签名证书: %s (私钥 %s, 权限 0600)", s.conf.TLSCertPath(), s.conf.TLSKeyPath())
		}
		logs.Infof("TLS 已启用: 服务端证书指纹(SHA-256/SPKI) = %s", protocol.FormatFingerprint(pin))
		logs.Infof("客户端必须固定该指纹接入: --tls-pin=%s", protocol.FormatFingerprint(pin))
	}

	// 逐条隧道建监听, 任意一条失败就回收已建的监听, 避免半启动状态
	endpoints := make([]*tunnelEndpoint, 0, len(s.conf.Tunnels))
	for i := range s.conf.Tunnels {
		def := s.conf.Tunnels[i]
		ln, err := net.Listen("tcp", def.Listen)
		if nil != err {
			for _, ep := range endpoints {
				ep.ln.Close()
			}
			s.setRunning(false)
			return err
		}
		endpoints = append(endpoints, &tunnelEndpoint{def: def, ln: ln})
	}

	tunnelLn, err := net.Listen("tcp", s.conf.TunnelListen)
	if nil != err {
		for _, ep := range endpoints {
			ep.ln.Close()
		}
		s.setRunning(false)
		return err
	}

	s.endpoints, s.tunnelLn = endpoints, tunnelLn
	s.startedAt = time.Now()
	s.ctx, s.cancel = context.WithCancel(context.Background())

	s.wg.Add(len(endpoints) + 2)
	for _, ep := range endpoints {
		go s.acceptLoop(ep.def.Name, ep.ln, func(raw net.Conn) { s.routeToTunnel(ep, raw) })
	}
	go s.acceptLoop("tunnel", tunnelLn, s.handleClientConn)
	go s.heartbeatLoop()

	for _, ep := range endpoints {
		target := ep.def.Client
		if len(target) == 0 {
			target = "<任意>"
		}
		logs.Infof("隧道 %s: %s -> 客户端 %s 的服务 %s", ep.def.Name, ep.ln.Addr(), target, ep.def.Service)
	}
	logs.Infof("客户端接入地址: %s", tunnelLn.Addr())
	return nil
}

// Stop 停止服务, 关闭监听与所有会话, 等待后台协程退出
func (s *Service) Stop(ctx context.Context) error {
	s.lock.Lock()
	if !s.running {
		s.lock.Unlock()
		return nil
	}
	s.running = false
	s.lock.Unlock()

	if nil != s.cancel {
		s.cancel()
	}
	for _, ep := range s.endpoints {
		ep.ln.Close()
	}
	if nil != s.tunnelLn {
		s.tunnelLn.Close()
	}
	// 通知所有在线客户端后关闭它们的控制连接
	for _, cli := range s.clients.Values() {
		_ = cli.write(itunnel.MsgBye, 0, nil, s.conf.Handshake())
		cli.conn.Close()
	}
	s.clients.Clear()
	s.pending.Clear()
	s.forwards.CloseAll()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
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
func (s *Service) Stats() itunnel.Stats {
	s.lock.RLock()
	running := s.running
	s.lock.RUnlock()

	stats := itunnel.Stats{
		Running:  running,
		Ready:    s.clients.Size() > 0,
		Sessions: s.transfers.Load(),
		TLS:      nil != s.tlsConf,
	}
	if running {
		stats.Uptime = time.Since(s.startedAt)
	}

	for _, cli := range s.clients.Values() {
		names := make([]string, 0, len(cli.services))
		for name := range cli.services {
			names = append(names, name)
		}
		sort.Strings(names)
		stats.Clients = append(stats.Clients, itunnel.ClientStat{
			ClientID: cli.id,
			Hostname: cli.hostname,
			Addr:     cli.addr,
			Services: names,
			Sessions: cli.sessions.Load(),
		})
	}
	sort.Slice(stats.Clients, func(i, j int) bool { return stats.Clients[i].ClientID < stats.Clients[j].ClientID })

	for _, ep := range s.endpoints {
		online := false
		if len(ep.def.Client) > 0 {
			_, online = s.clients.Get(ep.def.Client)
		} else {
			online = s.clients.Size() > 0
		}
		stats.Tunnels = append(stats.Tunnels, itunnel.TunnelStat{
			Name:     ep.def.Name,
			Listen:   ep.listen(),
			Client:   ep.def.Client,
			Service:  ep.def.Service,
			Ready:    online,
			Sessions: ep.active.Load(),
		})
	}
	return stats
}

// UserAddr 第一条隧道的对外监听地址(单隧道场景的便捷访问), 未启动时返回 nil
func (s *Service) UserAddr() net.Addr {
	if len(s.endpoints) == 0 {
		return nil
	}
	return s.endpoints[0].ln.Addr()
}

// UserAddrs 各隧道的对外监听地址, key 为隧道名
func (s *Service) UserAddrs() map[string]string {
	res := make(map[string]string, len(s.endpoints))
	for _, ep := range s.endpoints {
		res[ep.def.Name] = ep.listen()
	}
	return res
}

// TunnelAddr 客户端侧监听地址, 未启动时返回 nil
func (s *Service) TunnelAddr() net.Addr {
	if nil == s.tunnelLn {
		return nil
	}
	return s.tunnelLn.Addr()
}

// TLSPin 服务端证书指纹(SHA-256/SPKI), 未启用 TLS 时为空
func (s *Service) TLSPin() string { return s.tlsPin }

// SpeedLimitKB 当前单会话限速, 单位 KB/S
func (s *Service) SpeedLimitKB() int64 { return s.speedKB.Load() }

// SetSpeedLimitKB 设置全局单会话限速, 单位 KB/S; 显式配置了限速的隧道不受影响,
// 已建立的会话也不受影响
func (s *Service) SetSpeedLimitKB(limit int64) {
	if limit < 0 {
		limit = 0
	}
	s.speedKB.Store(limit)
}

// listen 监听的地址字符串, 监听已关闭时退回配置值
func (ep *tunnelEndpoint) listen() string {
	if nil != ep.ln && nil != ep.ln.Addr() {
		return ep.ln.Addr().String()
	}
	return ep.def.Listen
}

// setRunning 设置运行状态
func (s *Service) setRunning(running bool) {
	s.lock.Lock()
	s.running = running
	s.lock.Unlock()
}

// acceptLoop 接收连接并交给 handler 处理
func (s *Service) acceptLoop(name string, ln net.Listener, handler func(net.Conn)) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if nil != err {
			s.lock.RLock()
			running := s.running
			s.lock.RUnlock()
			if !running {
				return
			}
			logs.Warnf("accept on %s listener failed: %s", name, err.Error())
			time.Sleep(time.Second)
			continue
		}
		go handler(conn)
	}
}

// secureTunnel 对客户端接入连接做 TLS 握手, 未启用时原样返回
func (s *Service) secureTunnel(conn net.Conn) (net.Conn, error) {
	if nil == s.tlsConf {
		return conn, nil
	}
	return protocol.HandshakeServer(conn, s.tlsConf, s.conf.Handshake())
}

// secureUser 对用户接入连接做 TLS 握手, 未启用用户侧加密时原样返回
func (s *Service) secureUser(conn net.Conn) (net.Conn, error) {
	if nil == s.tlsConf || !s.conf.UserTLS {
		return conn, nil
	}
	return protocol.HandshakeServer(conn, s.tlsConf, s.conf.Handshake())
}

// handleClientConn 处理客户端接入, 首帧决定它是控制连接还是数据连接
func (s *Service) handleClientConn(raw net.Conn) {
	conn, err := s.secureTunnel(raw)
	if nil != err {
		logs.Debugf("客户端侧 TLS 握手失败 %s: %s", raw.RemoteAddr(), err.Error())
		return // 握手失败时连接已被关闭
	}
	frame, err := protocol.Recv(conn, s.conf.Handshake())
	if nil != err {
		logs.Debugf("读取客户端首帧失败 %s: %s", conn.RemoteAddr(), err.Error())
		conn.Close()
		return
	}
	switch frame.Type {
	case itunnel.MsgHello:
		s.handleControlConn(conn, frame)
	case itunnel.MsgSessionOpen:
		s.handleDataConn(conn, frame)
	default:
		logs.Debugf("不支持的首帧类型 %s, 来自 %s", frame.Type, conn.RemoteAddr())
		_ = protocol.SendError(conn, "protocol", "unexpected first frame")
		conn.Close()
	}
}

// handleControlConn 处理控制连接: 认证通过后登记进客户端表并接管同名旧连接
func (s *Service) handleControlConn(conn net.Conn, helloFrame *protocol.Frame) {
	hello, err := protocol.ServerHandshake(conn, helloFrame, s.sid, s.conf.TokenForClient, s.conf.Handshake())
	if nil != err {
		logs.Warnf("控制连接握手失败 %s: %s", conn.RemoteAddr(), err.Error())
		conn.Close()
		return
	}

	cli := &clientConn{
		id:       hello.ClientID,
		hostname: hello.Hostname,
		addr:     conn.RemoteAddr().String(),
		conn:     conn,
		services: make(map[string]struct{}, len(hello.Services)),
		since:    time.Now(),
	}
	for _, name := range hello.Services {
		cli.services[name] = struct{}{}
	}

	// 换入过程要串行, 否则两条同名连接并发注册会留下没人管的僵尸连接
	s.regLock.Lock()
	old, _ := s.clients.Get(cli.id)
	s.clients.Put(cli.id, cli)
	s.regLock.Unlock()
	if nil != old && old.conn != conn {
		logs.Warnf("客户端 %s 重新接入, 断开旧连接 %s", cli.id, old.addr)
		old.conn.Close()
	}
	logs.Infof("客户端已接入: id=%s hostname=%s addr=%s services=%v", cli.id, cli.hostname, cli.addr, hello.Services)

	s.serveControl(cli)

	// 只有表中仍是本连接时才摘除, 避免误删同期换入的新连接
	s.regLock.Lock()
	mine := false
	if cur, ok := s.clients.Get(cli.id); ok && cur == cli {
		s.clients.Delete(cli.id)
		mine = true
	}
	s.regLock.Unlock()
	if mine {
		logs.Infof("客户端已断开: id=%s addr=%s", cli.id, cli.addr)
	}
	conn.Close()
}

// serveControl 控制连接读循环, 只处理心跳与优雅关闭
func (s *Service) serveControl(cli *clientConn) {
	for {
		frame, err := protocol.Recv(cli.conn, s.conf.IdleTimeout())
		if nil != err {
			logs.Debugf("控制连接读取结束: %s", err.Error())
			return
		}
		switch frame.Type {
		case itunnel.MsgPing:
			_ = cli.write(itunnel.MsgPong, frame.Seq, nil, s.conf.Handshake())
		case itunnel.MsgBye:
			return
		case itunnel.MsgError:
			body := &itunnel.ErrorPayload{}
			_ = frame.Scan(body)
			logs.Warnf("客户端 %s 上报错误: %s", cli.id, body.Message)
			return
		default:
			logs.Debugf("忽略控制消息 %s", frame.Type)
		}
	}
}

// handleDataConn 处理客户端回连的数据连接, 与等待中的用户会话配对
func (s *Service) handleDataConn(conn net.Conn, openFrame *protocol.Frame) {
	open, err := protocol.AcceptSession(conn, openFrame, s.conf.TokenForClient, s.conf.Handshake())
	if nil != err {
		logs.Debugf("数据连接认证失败 %s: %s", conn.RemoteAddr(), err.Error())
		conn.Close()
		return
	}

	sess, ok := s.pending.Cut(open.SessionID)
	if !ok {
		logs.Warnf("会话 %s 不存在或已超时, 来自 %s", open.SessionID, conn.RemoteAddr())
		_ = protocol.SendError(conn, "session", itunnel.ErrSessionNotFound.Error())
		conn.Close()
		return
	}
	if sess.clientID != open.ClientID {
		// 会话是发给特定客户端的, 别的客户端拿 sid 也接不上
		logs.Warnf("会话 %s 的客户端身份不匹配: got=%s want=%s", open.SessionID, open.ClientID, sess.clientID)
		conn.Close()
		return
	}

	select {
	case sess.connCh <- conn:
	default:
		logs.Warnf("会话 %s 已无人等待, 丢弃数据连接 %s", open.SessionID, conn.RemoteAddr())
		conn.Close()
	}
}

// routeToTunnel 处理某个隧道的用户接入: 选客户端 -> 派发会话 -> 等数据连接 -> 双向透传
func (s *Service) routeToTunnel(ep *tunnelEndpoint, raw net.Conn) {
	userConn, err := s.secureUser(raw)
	if nil != err {
		logs.Debugf("用户侧 TLS 握手失败 %s: %s", raw.RemoteAddr(), err.Error())
		return
	}
	defer userConn.Close()

	cli, err := s.pickClient(ep)
	if nil != err {
		logs.Warnf("隧道 %s 拒绝用户 %s: %s", ep.def.Name, userConn.RemoteAddr(), err.Error())
		return
	}

	sessionID, err := protocol.NewNonce()
	if nil != err {
		logs.Error(err)
		return
	}
	sess := &userSession{id: sessionID, clientID: cli.id, created: time.Now(), connCh: make(chan net.Conn, sessionQueueSize)}
	if err := s.pending.PutX(sessionID, sess); nil != err {
		logs.Error(err)
		return
	}
	defer s.pending.Delete(sessionID)

	payload := &itunnel.NewSessionPayload{SessionID: sessionID, Service: ep.def.Service}
	if err := cli.write(itunnel.MsgNewSession, uint32(s.seq.Add(1)), payload, s.conf.Handshake()); nil != err {
		logs.Warnf("派发会话 %s 到客户端 %s 失败: %s", sessionID, cli.id, err.Error())
		return
	}

	var dataConn net.Conn
	select {
	case <-s.ctx.Done():
		return
	case dataConn = <-sess.connCh:
	case <-time.After(s.conf.SessionTTL()):
		logs.Warnf("会话 %s 等待客户端 %s 接入超时(%s)", sessionID, cli.id, s.conf.SessionTTL())
		return
	}

	ep.active.Add(1)
	cli.sessions.Add(1)
	s.transfers.Add(1)
	defer ep.active.Add(-1)
	defer cli.sessions.Add(-1)
	defer s.transfers.Add(-1)
	uid := s.forwards.Add(userConn)
	did := s.forwards.Add(dataConn)
	defer s.forwards.Remove(uid)
	defer s.forwards.Remove(did)

	speed := ep.def.EffectiveSpeedKB(s.SpeedLimitKB())
	logs.Debugf("会话 %s 开始转发: tunnel=%s client=%s user=%s client-addr=%s",
		sessionID, ep.def.Name, cli.id, userConn.RemoteAddr(), dataConn.RemoteAddr())
	Transfer(s.ctx, userConn, dataConn, speed)
	logs.Debugf("会话 %s 转发结束", sessionID)
}

// pickClient 为隧道挑选一个可用的客户端
//
// 隧道指定了 client 就必须是它; 未指定时在该服务的所有可用客户端里选会话最少的一个,
// 相当于按服务粒度做最浅负载的负载均衡.
func (s *Service) pickClient(ep *tunnelEndpoint) (*clientConn, error) {
	def := &ep.def
	if len(def.Client) > 0 {
		cli, ok := s.clients.Get(def.Client)
		if !ok {
			return nil, fmt.Errorf("%w: %s", itunnel.ErrClientNotFound, def.Client)
		}
		if !cli.declares(def.Service) {
			return nil, fmt.Errorf("%w: 客户端 %s 未声明服务 %s", itunnel.ErrServiceNotDeclared, def.Client, def.Service)
		}
		return cli, nil
	}

	var best *clientConn
	for _, cli := range s.clients.Values() {
		if !cli.declares(def.Service) {
			continue
		}
		if nil == best || cli.sessions.Load() < best.sessions.Load() {
			best = cli
		}
	}
	if nil == best {
		return nil, fmt.Errorf("%w: 没有客户端声明服务 %s", itunnel.ErrNoTunnel, def.Service)
	}
	return best, nil
}

// heartbeatLoop 维持心跳并回收过期会话
func (s *Service) heartbeatLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.conf.Heartbeat())
	defer ticker.Stop()
	cleaner := time.NewTicker(s.conf.SessionTTL())
	defer cleaner.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			for _, cli := range s.clients.Values() {
				if err := cli.write(itunnel.MsgPing, uint32(s.seq.Add(1)), nil, s.conf.Handshake()); nil != err {
					logs.Debugf("向客户端 %s 发心跳失败: %s", cli.id, err.Error())
				}
			}
			logs.Debugf("stats: clients=%d sessions=%d pending=%d uptime=%s",
				s.clients.Size(), s.transfers.Load(), s.pending.Size(), time.Since(s.startedAt))
		case <-cleaner.C:
			s.expireSessions()
		}
	}
}

// expireSessions 回收长时间未被接入的会话.
//
// pending 里放的都是"正被 routeToTunnel 等待"的会话, 正常情况下由它的持有者自己摘除
// (见 routeToTunnel 的 defer), 这里只是兜底. 因此必须先看年龄再决定删不删:
// pending.Cut 是取值即删除, 若先 Cut 再判过期, 每次 tick 都会把全部在等的会话清空,
// 客户端回连就成了"会话不存在或已超时", 用户侧还要白等满一个 SessionTTL 才失败.
func (s *Service) expireSessions() {
	deadline := time.Now().Add(-s.conf.SessionTTL())
	for _, id := range s.pending.Keys() {
		sess, ok := s.pending.Get(id)
		if !ok || !sess.created.Before(deadline) {
			continue
		}
		if _, ok := s.pending.Cut(id); ok {
			logs.Debugf("会话 %s 已过期", id)
		}
	}
}

// write 串行化本控制连接的写入
func (c *clientConn) write(msgType itunnel.MsgType, seq uint32, payload any, timeout time.Duration) error {
	return sendFrame(&c.wt, c.conn, msgType, seq, payload, timeout)
}

// userSession 等待客户端回连的用户会话
type userSession struct {
	id       string
	clientID string // 派发给了哪个客户端, 数据连接必须来自它
	created  time.Time
	connCh   chan net.Conn
}
