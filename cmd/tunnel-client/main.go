// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// tunnel-client 隧道客户端入口
//
// 部署在内网机器上: 只需出站访问隧道服务端, 把服务端收到的用户请求
// 转发给本机或内网的某个服务(target).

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

// 配置文件路径: .conf/tunnel-client.json
const appName = "tunnel-client"

func main() {
	var (
		server      = flag.String("server", "", "隧道服务端地址, 覆盖配置中的 tunnel.server")
		clientID    = flag.String("client-id", "", "本客户端的身份, 服务端隧道表按此绑定; 为空时用主机名")
		target      = flag.String("target", "", "被代理的目标服务地址, 覆盖配置中的 tunnel.target")
		token       = flag.String("token", "", "认证口令, 覆盖配置中的 tunnel.token")
		tlsPin      = flag.String("tls-pin", "", "服务端证书指纹(SHA-256/SPKI), 多个用逗号分隔, 服务端启动日志会打印")
		tlsSNI      = flag.String("tls-sni", "", "ClientHello 的 SNI(server_name), 留空表示不发 SNI; 仅当服务端前面有按 SNI 路由的 TLS 终结器时才需要填")
		reconnect   = flag.Int("reconnect", -1, "断线重连基础退避(秒), -1 表示使用配置中的值")
		heartbeat   = flag.Int("heartbeat", -1, "服务端心跳周期(秒), -1 表示使用配置中的值")
		dial        = flag.Int("dial", -1, "拨号超时(秒), -1 表示使用配置中的值")
		tlsEnable   = flag.Bool("tls", true, "启用 TLS 传输加密并固定服务端证书(强烈建议保持开启)")
		tlsInsecure = flag.Bool("tls-insecure", false, "跳过服务端证书指纹校验, 仅用于测试")
		debug       = flag.Bool("debug", false, "输出调试日志")

		service = modules.StringList{}
	)
	flag.Var(&service, "service", "追加一个被代理服务: <name>@<target>, 可重复指定, "+
		"例: --service=ssh@127.0.0.1:22; 指定后取代配置文件中的 tunnel.services")
	flag.Parse()

	// 记录显式指定的开关, 只有显式指定才覆盖配置文件
	setFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	clientModule := modules.NewTunnelClientModule()

	builder := pakku.NewApplication(appName)
	builder.PakkuModules().EnableAppConfig()
	builder.CustomModules().AddModule(clientModule)
	builder.PakkuConfigure().SetLoggerLevel(loggerLevel(*debug)).DisableBanner()

	// 命令行参数写入应用参数, 由模块在 OnReady 阶段覆盖配置文件
	params := builder.Application().Params()
	modules.SetStringParam(params, "server", *server)
	modules.SetStringParam(params, "client-id", *clientID)
	modules.SetStringParam(params, "target", *target)
	modules.SetStringParam(params, "token", *token)
	modules.SetStringParam(params, "tls-pin", *tlsPin)
	modules.SetStringParam(params, "tls-sni", *tlsSNI)
	modules.SetIntParam(params, "reconnect", *reconnect)
	modules.SetIntParam(params, "heartbeat", *heartbeat)
	modules.SetIntParam(params, "dial", *dial)
	if setFlags["tls"] {
		modules.SetBoolParam(params, "tls", *tlsEnable)
	}
	if setFlags["tls-insecure"] {
		modules.SetBoolParam(params, "tls-insecure", *tlsInsecure)
	}
	modules.SetListParam(params, "service", service)

	builder.BootStart()

	// 等待退出信号
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	sig := <-sigs
	logs.Infof("收到信号 %s, 正在关闭隧道客户端", sig)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := clientModule.Stop(ctx); nil != err {
		logs.Errorf("关闭隧道客户端异常: %s", err.Error())
	}
	logs.Info("隧道客户端已退出")
}

// loggerLevel 根据是否调试模式返回日志级别
func loggerLevel(debug bool) logs.LoggerLeve {
	if debug {
		return logs.LOG_LEVEL_DEBUG
	}
	return logs.LOG_LEVEL_INFO
}
