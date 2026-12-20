// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 命令行参数与应用参数之间的约定
//
// 入口程序把命令行参数写入应用的 Params(key 以 "cli." 开头), 模块在 OnReady
// 阶段读取并覆盖配置文件中的同名配置, 从而形成
// 默认值 -> 配置文件 -> 命令行 的优先级顺序.

package modules

import (
	"github.com/wup364/pakku/ipakku"
)

// SetStringParam 写入字符串型命令行参数, 空值表示未指定
func SetStringParam(params ipakku.Params, key string, val string) {
	if len(val) > 0 {
		params.SetParam("cli."+key, val)
	}
}

// SetInt64Param 写入 int64 型命令行参数, 负数表示未指定
func SetInt64Param(params ipakku.Params, key string, val int64) {
	if val >= 0 {
		params.SetParam("cli."+key, val)
	}
}

// SetIntParam 写入 int 型命令行参数, 负数表示未指定
func SetIntParam(params ipakku.Params, key string, val int) {
	if val >= 0 {
		params.SetParam("cli."+key, val)
	}
}

// SetBoolParam 写入 bool 型命令行参数(开关), 仅在显式指定时调用
func SetBoolParam(params ipakku.Params, key string, val bool) {
	params.SetParam("cli."+key, val)
}

// overrideString 使用命令行参数覆盖字符串配置
func overrideString(params ipakku.Params, key string, dst *string) {
	if val := params.GetParam("cli." + key); !val.IsNill() {
		if text := val.ToString(""); len(text) > 0 {
			*dst = text
		}
	}
}

// overrideInt 使用命令行参数覆盖 int 配置
func overrideInt(params ipakku.Params, key string, dst *int) {
	if val := params.GetParam("cli." + key); !val.IsNill() {
		if num := val.ToInt(0); num != 0 {
			*dst = num
		}
	}
}

// overrideInt64 使用命令行参数覆盖 int64 配置
func overrideInt64(params ipakku.Params, key string, dst *int64) {
	if val := params.GetParam("cli." + key); !val.IsNill() {
		if num := val.ToInt64(-1); num >= 0 {
			*dst = num
		}
	}
}

// overrideBool 使用命令行参数覆盖 bool 配置
func overrideBool(params ipakku.Params, key string, dst *bool) {
	if val := params.GetParam("cli." + key); !val.IsNill() {
		*dst = val.ToBool(*dst)
	}
}

// LoadList 从配置文件读取结构化列表(如服务端的隧道表、客户端的服务表).
//
// pakku 的 @autoConfig 只支持标量字段, 结构体切片要走 Object.Scan
// (内部退化为 JSON 反序列化), 所以这里显式装载.
func LoadList[T any](config ipakku.AppConfig, key string, dst *[]T) error {
	if nil == config || nil == dst {
		return nil
	}
	obj := config.GetConfig(key)
	if obj.IsNill() {
		return nil // 未配置, 保持调用方的退化默认值
	}
	return obj.Scan(dst)
}
