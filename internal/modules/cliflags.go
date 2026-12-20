// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wup364@outlook.com>.

// 可重复指定的命令行参数与隧道/服务的命令行简写
//
// pakku 的 Params 只能存标量, 所以列表型参数在这里用逗号拼成一个字符串写入,
// 再由模块拆开. 命令行简写的格式:
//
//	服务端 --expose=<listen>@<client>/<service>   例: 0.0.0.0:3389@office-pc/rdp
//	      --expose=<listen>@<service>            例: 0.0.0.0:8080@http (任意客户端)
//	客户端 --service=<name>@<target>             例: ssh@127.0.0.1:22
//	      --service=<target>                     例: 127.0.0.1:22 (服务名取 default)

package modules

import (
	"fmt"
	"strings"

	"github.com/wup364/pakku/ipakku"

	"tcptunnel/internal/tunnel"
	"tcptunnel/itunnel"
)

// StringList 可重复指定的命令行参数, 实现 flag.Value
type StringList []string

// String 实现 flag.Value
func (l *StringList) String() string { return strings.Join(*l, ",") }

// Set 实现 flag.Value, 每指定一次追加一项
func (l *StringList) Set(val string) error {
	if len(strings.TrimSpace(val)) == 0 {
		return fmt.Errorf("值不能为空")
	}
	*l = append(*l, strings.TrimSpace(val))
	return nil
}

// SetListParam 写入列表型命令行参数, 空列表表示未指定
//
// 元素本身不能含逗号(本包的简写格式都满足这个约束).
func SetListParam(params ipakku.Params, key string, vals []string) {
	if len(vals) == 0 {
		return
	}
	params.SetParam("cli."+key, strings.Join(vals, ","))
}

// listParam 读取列表型命令行参数
func listParam(params ipakku.Params, key string) []string {
	val := params.GetParam("cli." + key)
	if val.IsNill() {
		return nil
	}
	text := val.ToString("")
	if len(text) == 0 {
		return nil
	}
	parts := strings.Split(text, ",")
	res := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); len(part) > 0 {
			res = append(res, part)
		}
	}
	return res
}

// ParseTunnelFlag 解析一条 --expose 简写为隧道定义
func ParseTunnelFlag(text string) (tunnel.TunnelDef, error) {
	var def tunnel.TunnelDef
	listen, rest, found := strings.Cut(text, "@")
	def.Listen = strings.TrimSpace(listen)
	if found { // 有 @ 才带客户端与服务名
		if client, service, hasService := strings.Cut(rest, "/"); hasService {
			def.Client = strings.TrimSpace(client)
			def.Service = strings.TrimSpace(service)
		} else {
			def.Service = strings.TrimSpace(rest)
		}
	}
	if len(def.Listen) == 0 {
		return def, fmt.Errorf("隧道定义 %q 缺少监听地址", text)
	}
	if len(def.Service) == 0 {
		def.Service = itunnel.DefaultService
	}
	def.Name = def.Service // 命令行简写不单独命名, 服务名即隧道名
	return def, nil
}

// ParseTunnelFlags 解析多条 --expose 简写
func ParseTunnelFlags(texts []string) ([]tunnel.TunnelDef, error) {
	res := make([]tunnel.TunnelDef, 0, len(texts))
	for _, text := range texts {
		def, err := ParseTunnelFlag(text)
		if nil != err {
			return nil, err
		}
		res = append(res, def)
	}
	return res, nil
}

// ParseServiceFlag 解析一条 --service 简写为客户端服务定义
func ParseServiceFlag(text string) (tunnel.ServiceDef, error) {
	def := tunnel.ServiceDef{Name: itunnel.DefaultService}
	name, target, found := strings.Cut(text, "@")
	if !found {
		def.Target = strings.TrimSpace(name)
	} else {
		def.Name = strings.TrimSpace(name)
		def.Target = strings.TrimSpace(target)
	}
	if len(def.Target) == 0 {
		return def, fmt.Errorf("服务定义 %q 缺少目标地址", text)
	}
	if len(def.Name) == 0 {
		def.Name = itunnel.DefaultService
	}
	return def, nil
}

// ParseServiceFlags 解析多条 --service 简写
func ParseServiceFlags(texts []string) ([]tunnel.ServiceDef, error) {
	res := make([]tunnel.ServiceDef, 0, len(texts))
	for _, text := range texts {
		def, err := ParseServiceFlag(text)
		if nil != err {
			return nil, err
		}
		res = append(res, def)
	}
	return res, nil
}
