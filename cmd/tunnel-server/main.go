// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// tunnel-server 隧道服务端入口
//
// 面向公网部署: 一面接受用户访问, 一面等待内网 tunnel-client 接入,
// 用户请求通过客户端转发到内网目标服务.

package main

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wup364/pakku"
	"github.com/wup364/pakku/pkg/logs"

	"tcptunnel/internal/modules"
)

// 配置文件路径: .conf/tunnel-server.json
const appName = "tunnel-server"

func main() {
	var (
		listen     = flag.String("listen", "", "用户访问监听地址, 覆盖配置中的 tunnel.user-listen")
		tunnelAddr = flag.String("tunnel", "", "客户端接入监听地址, 覆盖配置中的 tunnel.tunnel-listen")
		token      = flag.String("token", "", "客户端认证口令, 覆盖配置中的 tunnel.token")
		speed      = flag.Int64("speed", -1, "单会话限速(KB/S), -1 表示使用配置中的值")
		heartbeat  = flag.Int("heartbeat", -1, "心跳周期(秒), -1 表示使用配置中的值")
		sessionTTL = flag.Int("session-ttl", -1, "等待客户端回连数据连接的时限(秒), -1 表示使用配置中的值")
		tlsCert    = flag.String("tls-cert", "", "服务端证书文件(PEM), 为空时自动生成自签名证书")
		tlsKey     = flag.String("tls-key", "", "服务端证书私钥文件(PEM), 为空时自动生成")
		tlsCertDir = flag.String("tls-cert-dir", "", "自动生成证书的存放目录, 覆盖配置中的 tunnel.tls-cert-dir")
		tlsEnable  = flag.Bool("tls", true, "启用 TLS 传输加密(强烈建议保持开启)")
		userTLS    = flag.Bool("user-tls", false, "用户接入端口也启用 TLS(用户端必须是 TLS 客户端)")
		debug      = flag.Bool("debug", false, "输出调试日志")

		expose = modules.StringList{}
	)
	flag.Var(&expose, "expose", "追加一条隧道: <listen>@<client>/<service>, 可重复指定, "+
		"例: --expose=0.0.0.0:3389@office-pc/rdp; 指定后取代配置文件中的 tunnel.tunnels")
	flag.Parse()

	// 记录显式指定的开关, 只有显式指定才覆盖配置文件
	setFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	serviceModule := modules.NewTunnelServiceModule()

	builder := pakku.NewApplication(appName)
	builder.PakkuModules().EnableAppConfig()
	builder.CustomModules().AddModule(serviceModule)
	builder.PakkuConfigure().SetLoggerLevel(loggerLevel(*debug)).DisableBanner()

	// 命令行参数写入应用参数, 由模块在 OnReady 阶段覆盖配置文件
	params := builder.Application().Params()
	modules.SetStringParam(params, "user-listen", *listen)
	modules.SetStringParam(params, "tunnel-listen", *tunnelAddr)
	modules.SetStringParam(params, "token", *token)
	modules.SetStringParam(params, "tls-cert", *tlsCert)
	modules.SetStringParam(params, "tls-key", *tlsKey)
	modules.SetStringParam(params, "tls-cert-dir", *tlsCertDir)
	modules.SetInt64Param(params, "speed", *speed)
	modules.SetIntParam(params, "heartbeat", *heartbeat)
	modules.SetIntParam(params, "session-ttl", *sessionTTL)
	if setFlags["tls"] {
		modules.SetBoolParam(params, "tls", *tlsEnable)
	}
	if setFlags["user-tls"] {
		modules.SetBoolParam(params, "user-tls", *userTLS)
	}
	modules.SetListParam(params, "expose", expose)

	builder.BootStart()

	// 等待退出信号
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	sig := <-sigs
	logs.Infof("收到信号 %s, 正在关闭隧道服务端", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := serviceModule.Stop(ctx); nil != err {
		logs.Errorf("关闭隧道服务端异常: %s", err.Error())
	}
	logs.Info("隧道服务端已退出")
}

// loggerLevel 根据是否调试模式返回日志级别
func loggerLevel(debug bool) logs.LoggerLeve {
	if debug {
		return logs.LOG_LEVEL_DEBUG
	}
	return logs.LOG_LEVEL_INFO
}
