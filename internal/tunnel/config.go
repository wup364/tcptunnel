// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 隧道组件配置
//
// @value 标签由 pakku 的 AppConfig 模块自动填充, 配置前缀为 "tunnel",
// 取值优先级: 默认值 -> .conf/<应用名>.json -> 命令行参数.

package tunnel

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/wup364/pakku/pkg/strutil"

	"tcptunnel/internal/protocol"
	"tcptunnel/itunnel"
)

// 固定参数
const (
	defHeartbeat     = 15 * time.Second
	defHandshake     = 10 * time.Second
	defDial          = 5 * time.Second
	defSessionTTL    = 10 * time.Second
	defReconnect     = 3 * time.Second
	maxReconnect     = time.Minute
	copyBufferSize   = 2048
	sessionQueueSize = 1
	minTokenLength   = 8 // 认证口令的最小长度, 太短的口令可被离线爆破
)

// TunnelDef 服务端的一条隧道定义: 对外监听一个端口, 绑定到某个客户端的某个服务.
// 这里只引用"客户端声明过的服务名", 不出现任何目标地址(为什么这样设计见 ServiceDef).
//
// 通过配置文件 tunnel.tunnels 数组下发, 例如:
//
//	"tunnels": [
//	  {"name": "rdp",  "listen": "0.0.0.0:3389", "client": "office-pc", "service": "rdp"},
//	  {"name": "ssh",  "listen": "0.0.0.0:2222", "client": "lab-host",  "service": "ssh"},
//	  {"name": "web",  "listen": "0.0.0.0:8080", "client": "lab-host",  "service": "http", "token": "other-token"}
//	]
type TunnelDef struct {
	Name         string `json:"name"`              // 隧道名, 日志与状态展示用
	Listen       string `json:"listen"`            // 对外(用户侧)监听地址
	Client       string `json:"client,omitempty"`  // 绑定的客户端 client-id, 空表示任意声明了该服务的客户端
	Service      string `json:"service,omitempty"` // 客户端声明的服务名, 空表示 default
	Token        string `json:"token,omitempty"`   // 覆盖全局 token, 便于不同客户端用不同口令
	SpeedLimitKB int64  `json:"speed-limit-kb,omitempty"`
}

// ServerConfig 隧道服务端配置
type ServerConfig struct {
	TunnelListen  string      `@value:"tunnel-listen:0.0.0.0:8101"` // 客户端接入地址(控制连接与数据连接)
	UserListen    string      `@value:"user-listen:0.0.0.0:8080"`   // 单隧道模式的用户接入地址, tunnels 为空时生效
	Token         string      `@value:"token:"`                     // 认证口令, 为空表示不认证
	SpeedLimitKB  int64       `@value:"speed-limit-kb:0"`           // 单会话限速, 单位 KB/S, 0 表示不限速
	HeartbeatSec  int         `@value:"heartbeat-sec:15"`           // 心跳周期, 单位秒
	HandshakeSec  int         `@value:"handshake-sec:10"`           // 握手/认证超时, 单位秒
	SessionTTLSec int         `@value:"session-ttl-sec:10"`         // 等待客户端回连数据连接的时限, 单位秒
	TLSEnable     bool        `@value:"tls:true"`                   // 客户端接入端口启用 TLS 加密(强烈建议保持开启)
	TLSCert       string      `@value:"tls-cert:"`                  // 服务端证书文件(PEM), 为空时自动生成自签名证书
	TLSKey        string      `@value:"tls-key:"`                   // 服务端证书私钥文件(PEM), 为空时自动生成
	TLSCertDir    string      `@value:"tls-cert-dir:.conf"`         // 自动生成证书的存放目录
	UserTLS       bool        `@value:"user-tls:false"`             // 用户接入端口也启用 TLS(用户端必须是 TLS 客户端)
	Tunnels       []TunnelDef // 隧道表; pakku 的 @autoConfig 不支持结构体切片, 由模块用 AppConfig.Scan 装载
}

// ServiceDef 客户端的一个被代理服务: 只对外暴露"服务名", 真实地址不出现在服务端配置里.
//
// 服务端隧道表按名字引用它, 客户端收到 NEW_SESSION 后在本地把名字解析成地址;
// 没声明过的服务一律拒绝, 这使配置即使被错误下发也无法把客户端变成任意地址的跳板.
type ServiceDef struct {
	Name   string `json:"name"`   // 服务名, 供服务端隧道表引用; 空表示 default
	Target string `json:"target"` // 被代理的目标服务地址
}

// ClientConfig 隧道客户端配置
type ClientConfig struct {
	Server       string       `@value:"server:127.0.0.1:8101"` // 隧道服务端地址
	ClientID     string       `@value:"client-id:"`            // 客户端身份, 服务端隧道表按此绑定; 为空时用主机名
	Target       string       `@value:"target:127.0.0.1:80"`   // 单服务模式的目标地址, services 为空时生效
	Token        string       `@value:"token:"`                // 认证口令, 需与服务端一致
	ReconnectSec int          `@value:"reconnect-sec:3"`       // 断线重连的基础退避时间, 单位秒
	HeartbeatSec int          `@value:"heartbeat-sec:15"`      // 服务端心跳周期, 单位秒
	DialSec      int          `@value:"dial-sec:5"`            // 拨号超时(目标服务与服务端), 单位秒
	TLSEnable    bool         `@value:"tls:true"`              // 与服务端的连接启用 TLS(强烈建议保持开启)
	TLSPin       string       `@value:"tls-pin:"`              // 服务端证书指纹(SHA-256/SPKI), 多个用逗号分隔, TLS 启用时必填
	TLSSNI       string       `@value:"tls-sni:"`              // ClientHello 的 SNI(server_name), 空表示不发 SNI, 仅服务端前面有按 SNI 路由的终结器时才填
	TLSInsecure  bool         `@value:"tls-insecure:false"`    // 跳过服务端证书校验, 仅用于测试
	Services     []ServiceDef // 多服务列表; pakku 的 @autoConfig 不支持结构体切片, 由模块用 AppConfig.Scan 装载
}

// Normalize 把非法配置修正为默认值
func (c *ServerConfig) Normalize() {
	if len(c.TunnelListen) == 0 {
		c.TunnelListen = "0.0.0.0:8101"
	}
	if len(c.UserListen) == 0 {
		c.UserListen = "0.0.0.0:8080"
	}
	if c.HeartbeatSec <= 0 {
		c.HeartbeatSec = int(defHeartbeat / time.Second)
	}
	if c.HandshakeSec <= 0 {
		c.HandshakeSec = int(defHandshake / time.Second)
	}
	if c.SessionTTLSec <= 0 {
		c.SessionTTLSec = int(defSessionTTL / time.Second)
	}
	if c.SpeedLimitKB < 0 {
		c.SpeedLimitKB = 0
	}
	if c.TLSEnable && len(c.TLSCertDir) == 0 {
		c.TLSCertDir = ".conf"
	}
	// 没有配置隧道表时退化为单隧道模式: 用 user-listen 对外, 接受任意客户端的 default 服务,
	// 这样只写 user-listen 的旧配置依然可用, 多客户端场景再显式配置 tunnels
	if len(c.Tunnels) == 0 {
		c.Tunnels = []TunnelDef{{Name: itunnel.DefaultService, Listen: c.UserListen, Service: itunnel.DefaultService}}
	}
	for i := range c.Tunnels {
		def := &c.Tunnels[i]
		if len(def.Service) == 0 {
			def.Service = itunnel.DefaultService
		}
		if len(def.Name) == 0 {
			def.Name = def.Service
		}
	}
}

// Validate 检查配置是否可以安全使用, 返回的错误都应在启动时终止程序
func (c *ServerConfig) Validate() error {
	if err := checkToken(c.Token); nil != err {
		return err
	}
	if c.UserTLS && !c.TLSEnable {
		return fmt.Errorf("user-tls 依赖 tls(客户端接入加密), 请同时启用")
	}
	names := make(map[string]struct{}, len(c.Tunnels))
	listens := make(map[string]struct{}, len(c.Tunnels))
	clientTokens := make(map[string]string, len(c.Tunnels))
	for i := range c.Tunnels {
		def := &c.Tunnels[i]
		if len(def.Listen) == 0 {
			return fmt.Errorf("隧道 %s 缺少 listen(对外监听地址)", def.Name)
		}
		if err := checkToken(def.Token); nil != err {
			return fmt.Errorf("隧道 %s: %w", def.Name, err)
		}
		// 控制连接是按客户端认证的, 一条隧道一个连接; 所以单独口令必须绑定到具体客户端,
		// 否则"任意客户端"的隧道无法确定该用哪个口令校验
		if len(def.Token) > 0 && len(def.Client) == 0 {
			return fmt.Errorf("隧道 %s 配置了 token 但没有指定 client: 单独口令必须绑定到具体客户端", def.Name)
		}
		if _, ok := names[def.Name]; ok {
			return fmt.Errorf("隧道名重复: %s", def.Name)
		}
		names[def.Name] = struct{}{}
		if _, ok := listens[def.Listen]; ok {
			return fmt.Errorf("隧道监听地址重复: %s", def.Listen)
		}
		listens[def.Listen] = struct{}{}
		if len(def.Client) > 0 && len(def.Token) > 0 { // 同一客户端的多条隧道必须用同一个口令
			if other, ok := clientTokens[def.Client]; ok && other != def.Token {
				return fmt.Errorf("客户端 %s 在各隧道中的 token 不一致: 控制连接只认证一次, 无法区分", def.Client)
			}
			clientTokens[def.Client] = def.Token
		}
	}
	return nil
}

// TokenForClient 某个客户端接入控制连接时应使用的认证口令
func (c *ServerConfig) TokenForClient(clientID string) string {
	for i := range c.Tunnels {
		if def := &c.Tunnels[i]; def.Client == clientID && len(def.Token) > 0 {
			return def.Token
		}
	}
	return c.Token
}

// HasAnyToken 全局或任一隧道是否配置了口令; 一条都没有才需要告警
func (c *ServerConfig) HasAnyToken() bool {
	if len(c.Token) > 0 {
		return true
	}
	for i := range c.Tunnels {
		if len(c.Tunnels[i].Token) > 0 {
			return true
		}
	}
	return false
}

// EffectiveSpeedKB 隧道生效的限速, 隧道未单独指定时继承全局限速
func (t *TunnelDef) EffectiveSpeedKB(global int64) int64 {
	if t.SpeedLimitKB > 0 {
		return t.SpeedLimitKB
	}
	return global
}

// TLSCertPath 服务端证书文件路径
func (c *ServerConfig) TLSCertPath() string {
	if len(c.TLSCert) > 0 {
		return c.TLSCert
	}
	return filepath.Join(c.TLSCertDir, "server-tls.crt")
}

// TLSKeyPath 服务端证书私钥文件路径
func (c *ServerConfig) TLSKeyPath() string {
	if len(c.TLSKey) > 0 {
		return c.TLSKey
	}
	return filepath.Join(c.TLSCertDir, "server-tls.key")
}

// Normalize 把非法配置修正为默认值
func (c *ClientConfig) Normalize() {
	if len(c.Server) == 0 {
		c.Server = "127.0.0.1:8101"
	}
	if len(c.Target) == 0 {
		c.Target = "127.0.0.1:80"
	}
	if c.ReconnectSec <= 0 {
		c.ReconnectSec = int(defReconnect / time.Second)
	}
	if c.HeartbeatSec <= 0 {
		c.HeartbeatSec = int(defHeartbeat / time.Second)
	}
	if c.DialSec <= 0 {
		c.DialSec = int(defDial / time.Second)
	}
	// SNI 默认留空(不发), 填了就统一成小写纯主机名
	c.TLSSNI = protocol.NormalizeSNI(c.TLSSNI)
	if len(c.ClientID) == 0 {
		// 身份要稳定, 服务端隧道表才能长期绑定它; 优先用主机名, 取不到才退化为随机值
		c.ClientID = protocol.Hostname()
	}
	if len(c.ClientID) == 0 {
		c.ClientID = strutil.GetUUID()
	}
	// 没有配置服务列表时退化为单服务模式: target 作为 default 服务
	if len(c.Services) == 0 {
		c.Services = []ServiceDef{{Name: itunnel.DefaultService, Target: c.Target}}
	}
	for i := range c.Services {
		if len(c.Services[i].Name) == 0 {
			c.Services[i].Name = itunnel.DefaultService
		}
	}
}

// Validate 检查配置是否可以安全使用, 返回的错误都应在启动时终止程序
func (c *ClientConfig) Validate() error {
	if err := checkToken(c.Token); nil != err {
		return err
	}
	names := make(map[string]struct{}, len(c.Services))
	for i := range c.Services {
		def := &c.Services[i]
		if len(def.Target) == 0 {
			return fmt.Errorf("服务 %s 缺少 target(被代理的目标地址)", def.Name)
		}
		if _, ok := names[def.Name]; ok {
			return fmt.Errorf("服务名重复: %s", def.Name)
		}
		names[def.Name] = struct{}{}
	}
	if c.TLSEnable {
		if _, err := c.TLSPins(); nil != err {
			return err
		}
	}
	// SNI 默认为空(不发); 填了必须是合法主机名, 否则 Go 会静默忽略, 排查起来很费解
	if err := protocol.CheckSNI(c.TLSSNI); nil != err {
		return err
	}
	return nil
}

// TLSPins 解析客户端要固定的服务端证书指纹. 启用 TLS 又没有固定任何指纹时直接报错,
// 绝不静默退化成"不校验"; 校验与 Client.Start 共用这一处, 避免两份文案漂移
func (c *ClientConfig) TLSPins() ([]string, error) {
	pins, err := protocol.ParsePins(c.TLSPin)
	if nil != err {
		return nil, err
	}
	if len(pins) == 0 && !c.TLSInsecure {
		return nil, fmt.Errorf("%w: 已启用 TLS 但未固定服务端证书指纹, 请配置 tls-pin(服务端启动日志会打印)或 tls-insecure(仅测试)", itunnel.ErrTLSConfig)
	}
	return pins, nil
}

// ServiceNames 客户端声明的服务名列表, 随 HELLO 上报给服务端
func (c *ClientConfig) ServiceNames() []string {
	names := make([]string, 0, len(c.Services))
	for i := range c.Services {
		names = append(names, c.Services[i].Name)
	}
	return names
}

// ServiceTarget 按服务名解析目标地址, 未声明的服务名一律拒绝
func (c *ClientConfig) ServiceTarget(name string) (string, bool) {
	if len(name) == 0 {
		name = itunnel.DefaultService
	}
	for i := range c.Services {
		if c.Services[i].Name == name {
			return c.Services[i].Target, true
		}
	}
	return "", false
}

// checkToken 口令不为空时长度必须达标, 否则可被离线字典攻击还原
func checkToken(token string) error {
	if len(token) > 0 && len(token) < minTokenLength {
		return fmt.Errorf("认证口令过短: 至少需要 %d 位(当前 %d 位), 短口令可被离线爆破", minTokenLength, len(token))
	}
	return nil
}

// Heartbeat 心跳周期
func (c *ServerConfig) Heartbeat() time.Duration { return time.Duration(c.HeartbeatSec) * time.Second }

// Handshake 握手与认证超时
func (c *ServerConfig) Handshake() time.Duration { return time.Duration(c.HandshakeSec) * time.Second }

// SessionTTL 等待客户端回连数据连接的时限
func (c *ServerConfig) SessionTTL() time.Duration {
	return time.Duration(c.SessionTTLSec) * time.Second
}

// IdleTimeout 控制连接的空闲读超时, 允许连续丢失两次心跳
func (c *ServerConfig) IdleTimeout() time.Duration { return c.Heartbeat() * 3 }

// Heartbeat 心跳周期
func (c *ClientConfig) Heartbeat() time.Duration { return time.Duration(c.HeartbeatSec) * time.Second }

// Dial 拨号超时
func (c *ClientConfig) Dial() time.Duration { return time.Duration(c.DialSec) * time.Second }

// Handshake 握手与认证超时
func (c *ClientConfig) Handshake() time.Duration { return defHandshake }

// Reconnect 重连退避
func (c *ClientConfig) Reconnect() time.Duration { return time.Duration(c.ReconnectSec) * time.Second }

// IdleTimeout 控制连接的空闲读超时, 允许连续丢失两次心跳
func (c *ClientConfig) IdleTimeout() time.Duration { return c.Heartbeat() * 3 }

// MaxReconnect 重连退避上限
func MaxReconnect() time.Duration { return maxReconnect }

// CopyBufferSize 数据转发缓冲区大小
func CopyBufferSize() int { return copyBufferSize }
