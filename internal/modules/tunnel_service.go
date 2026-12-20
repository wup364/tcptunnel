// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 隧道服务端模块: 把隧道服务端封装成 pakku 模块, 由应用引导启动

package modules

import (
	"context"

	"github.com/wup364/pakku/ipakku"
	"github.com/wup364/pakku/pkg/logs"

	"tcptunnel/internal/tunnel"
	"tcptunnel/itunnel"
)

// ModuleTunnelService 隧道服务端模块ID
const ModuleTunnelService = "TunnelService"

// NewTunnelServiceModule 创建隧道服务端模块
func NewTunnelServiceModule() *TunnelServiceModule {
	return &TunnelServiceModule{}
}

// TunnelServiceModule 隧道服务端模块
type TunnelServiceModule struct {
	config ipakku.AppConfig    `@autowired:""` // 配置模块, 同时决定模块加载顺序
	conf   tunnel.ServerConfig `@autoConfig:"tunnel"`
	svc    *tunnel.Service
}

// AsModule 作为 pakku 模块加载
func (m *TunnelServiceModule) AsModule() ipakku.Opts {
	return ipakku.Opts{
		Name:        ModuleTunnelService,
		Version:     2.0,
		Description: "TCP 隧道服务端: 接收内网客户端接入, 将用户侧请求转交给客户端",
		OnReady: func(app ipakku.Application) {
			params := app.Params()
			overrideString(params, "tunnel-listen", &m.conf.TunnelListen)
			overrideString(params, "user-listen", &m.conf.UserListen)
			overrideString(params, "token", &m.conf.Token)
			overrideInt64(params, "speed", &m.conf.SpeedLimitKB)
			overrideInt(params, "heartbeat", &m.conf.HeartbeatSec)
			overrideInt(params, "session-ttl", &m.conf.SessionTTLSec)
			overrideString(params, "tls-cert", &m.conf.TLSCert)
			overrideString(params, "tls-key", &m.conf.TLSKey)
			overrideString(params, "tls-cert-dir", &m.conf.TLSCertDir)
			overrideBool(params, "tls", &m.conf.TLSEnable)
			overrideBool(params, "user-tls", &m.conf.UserTLS)

			// 隧道表是结构体切片, @autoConfig 处理不了, 这里显式从配置文件装载
			if err := LoadList(m.config, "tunnel.tunnels", &m.conf.Tunnels); nil != err {
				logs.Panicf("读取隧道表(tunnel.tunnels)失败: %s", err.Error())
			}
			// --expose 可以重复指定, 出现即整体取代配置文件里的隧道表
			if fromCLI, err := ParseTunnelFlags(listParam(params, "expose")); nil != err {
				logs.Panicf("命令行隧道定义无效: %s", err.Error())
			} else if len(fromCLI) > 0 {
				m.conf.Tunnels = fromCLI
			}
			explicitTunnels := len(m.conf.Tunnels) > 0
			m.conf.Normalize()

			if err := m.conf.Validate(); nil != err {
				logs.Panicf("隧道服务端配置无效: %s", err.Error())
			}
			if !m.conf.HasAnyToken() {
				logs.Warn("未配置任何认证口令(tunnel.token 或隧道级 token), 任何客户端都能接入隧道")
			}
			if !m.conf.TLSEnable {
				logs.Warn("已关闭 TLS(tunnel.tls), 隧道与认证数据将以明文传输, 不建议公网使用")
			}
			if explicitTunnels && !params.GetParam("cli.user-listen").IsNill() {
				logs.Warn("已配置 tunnel.tunnels, 命令行 --listen 不再生效(它只用于单隧道模式)")
			}
			if explicitTunnels {
				// 逐条隧道由 Service 在绑定监听后打印(那里才有真实落地地址)
				logs.Infof("隧道表共 %d 条", len(m.conf.Tunnels))
			}
		},
		OnInit: func() {
			m.svc = tunnel.NewService(m.conf)
			if err := m.svc.Start(); nil != err {
				logs.Panicf("隧道服务端启动失败: %s", err.Error())
			}
		},
	}
}

// Stop 停止隧道服务端
func (m *TunnelServiceModule) Stop(ctx context.Context) error {
	if nil == m.svc {
		return itunnel.ErrNotRunning
	}
	return m.svc.Stop(ctx)
}
