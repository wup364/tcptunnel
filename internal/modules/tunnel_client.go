// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 隧道客户端模块: 把隧道客户端封装成 pakku 模块, 由应用引导启动

package modules

import (
	"context"

	"github.com/wup364/pakku/ipakku"
	"github.com/wup364/pakku/pkg/logs"

	"tcptunnel/internal/tunnel"
	"tcptunnel/itunnel"
)

// ModuleTunnelClient 隧道客户端模块ID
const ModuleTunnelClient = "TunnelClient"

// NewTunnelClientModule 创建隧道客户端模块
func NewTunnelClientModule() *TunnelClientModule {
	return &TunnelClientModule{}
}

// TunnelClientModule 隧道客户端模块
type TunnelClientModule struct {
	config ipakku.AppConfig    `@autowired:""` // 配置模块, 同时决定模块加载顺序
	conf   tunnel.ClientConfig `@autoConfig:"tunnel"`
	cli    *tunnel.Client
}

// AsModule 作为 pakku 模块加载
func (m *TunnelClientModule) AsModule() ipakku.Opts {
	return ipakku.Opts{
		Name:        ModuleTunnelClient,
		Version:     2.0,
		Description: "TCP 隧道客户端: 连接隧道服务端, 把用户请求转发到本地(内网)目标服务",
		OnReady: func(app ipakku.Application) {
			params := app.Params()
			overrideString(params, "server", &m.conf.Server)
			overrideString(params, "client-id", &m.conf.ClientID)
			overrideString(params, "target", &m.conf.Target)
			overrideString(params, "token", &m.conf.Token)
			overrideString(params, "tls-pin", &m.conf.TLSPin)
			overrideString(params, "tls-sni", &m.conf.TLSSNI)
			overrideInt(params, "reconnect", &m.conf.ReconnectSec)
			overrideInt(params, "heartbeat", &m.conf.HeartbeatSec)
			overrideInt(params, "dial", &m.conf.DialSec)
			overrideBool(params, "tls", &m.conf.TLSEnable)
			overrideBool(params, "tls-insecure", &m.conf.TLSInsecure)

			// 服务表是结构体切片, @autoConfig 处理不了, 这里显式从配置文件装载
			if err := LoadList(m.config, "tunnel.services", &m.conf.Services); nil != err {
				logs.Panicf("读取服务表(tunnel.services)失败: %s", err.Error())
			}
			// --service 可以重复指定, 出现即整体取代配置文件里的服务表
			if fromCLI, err := ParseServiceFlags(listParam(params, "service")); nil != err {
				logs.Panicf("命令行服务定义无效: %s", err.Error())
			} else if len(fromCLI) > 0 {
				m.conf.Services = fromCLI
			}
			explicitServices := len(m.conf.Services) > 0
			m.conf.Normalize()

			if err := m.conf.Validate(); nil != err {
				logs.Panicf("隧道客户端配置无效: %s", err.Error())
			}
			if len(m.conf.Token) == 0 {
				logs.Warn("未配置认证口令(tunnel.token), 隧道传输不携带身份信息")
			}
			if !m.conf.TLSEnable {
				logs.Warn("已关闭 TLS(tunnel.tls), 隧道与认证数据将以明文传输, 不建议公网使用")
			}
			if explicitServices && !params.GetParam("cli.target").IsNill() {
				logs.Warn("已配置 tunnel.services, 命令行 --target 不再生效(它只用于单服务模式)")
			}
		},
		OnInit: func() {
			m.cli = tunnel.NewClient(m.conf)
			if err := m.cli.Start(); nil != err {
				logs.Panicf("隧道客户端启动失败: %s", err.Error())
			}
			logs.Infof("客户端身份: %s", m.cli.ClientID())
			for _, item := range m.cli.Services() {
				logs.Infof("代理: %s", item)
			}
		},
	}
}

// Stop 停止隧道客户端
func (m *TunnelClientModule) Stop(ctx context.Context) error {
	if nil == m.cli {
		return itunnel.ErrNotRunning
	}
	return m.cli.Stop(ctx)
}
