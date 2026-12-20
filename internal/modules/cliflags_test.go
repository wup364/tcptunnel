// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 命令行简写解析的单元测试

package modules

import (
	"flag"
	"testing"

	"tcptunnel/itunnel"
)

// TestParseTunnelFlag --expose 的三种写法: 只给监听 / 给服务名 / 给客户端与服务名
func TestParseTunnelFlag(t *testing.T) {
	cases := []struct {
		text    string
		listen  string
		client  string
		service string
	}{
		{text: "0.0.0.0:8080@/rdp", listen: "0.0.0.0:8080", client: "", service: "rdp"},
		{text: "0.0.0.0:3389@office-pc/rdp", listen: "0.0.0.0:3389", client: "office-pc", service: "rdp"},
		{text: "127.0.0.1:8022@ssh", listen: "127.0.0.1:8022", client: "", service: "ssh"},
		{text: "0.0.0.0:80", listen: "0.0.0.0:80", client: "", service: itunnel.DefaultService},
		{text: " 0.0.0.0:8443@nas/https ", listen: "0.0.0.0:8443", client: "nas", service: "https"},
	}
	for _, c := range cases {
		def, err := ParseTunnelFlag(c.text)
		if nil != err {
			t.Fatalf("%q: %v", c.text, err)
		}
		if def.Listen != c.listen || def.Client != c.client || def.Service != c.service {
			t.Fatalf("%q => listen=%q client=%q service=%q, want listen=%q client=%q service=%q",
				c.text, def.Listen, def.Client, def.Service, c.listen, c.client, c.service)
		}
		if len(def.Name) == 0 {
			t.Fatalf("%q: 隧道名不应为空", c.text)
		}
	}

	if _, err := ParseTunnelFlag("@some/service"); nil == err {
		t.Fatal("缺少监听地址应报错")
	}
}

// TestParseServiceFlag --service 的两种写法: 带名字 / 省略名字落到 default
func TestParseServiceFlag(t *testing.T) {
	cases := []struct {
		text   string
		name   string
		target string
	}{
		{text: "ssh@127.0.0.1:22", name: "ssh", target: "127.0.0.1:22"},
		{text: "rdp@192.168.2.9:3389", name: "rdp", target: "192.168.2.9:3389"},
		{text: "127.0.0.1:80", name: itunnel.DefaultService, target: "127.0.0.1:80"},
		{text: " web@ 127.0.0.1:8080 ", name: "web", target: "127.0.0.1:8080"},
	}
	for _, c := range cases {
		def, err := ParseServiceFlag(c.text)
		if nil != err {
			t.Fatalf("%q: %v", c.text, err)
		}
		if def.Name != c.name || def.Target != c.target {
			t.Fatalf("%q => name=%q target=%q, want name=%q target=%q", c.text, def.Name, def.Target, c.name, c.target)
		}
	}

	if _, err := ParseServiceFlag("ssh@"); nil == err {
		t.Fatal("缺少目标地址应报错")
	}
}

// TestStringListFlag 重复指定应逐项累积, 空值应被拒绝
func TestStringListFlag(t *testing.T) {
	var list StringList
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Var(&list, "expose", "")

	if err := fs.Parse([]string{"--expose=a@1", "--expose=b@2", "--expose=c@3"}); nil != err {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0] != "a@1" || list[2] != "c@3" {
		t.Fatalf("unexpected list: %v", list)
	}

	empty := flag.NewFlagSet("test2", flag.ContinueOnError)
	var none StringList
	empty.Var(&none, "expose", "")
	if err := empty.Parse([]string{"--expose="}); nil == err {
		t.Fatal("空值应报错")
	}

	// 未指定时保持为空, 不应覆盖配置文件里的值
	unset := flag.NewFlagSet("test3", flag.ContinueOnError)
	var untouched StringList
	unset.Var(&untouched, "expose", "")
	if err := unset.Parse(nil); nil != err {
		t.Fatal(err)
	}
	if len(untouched) != 0 {
		t.Fatalf("未指定时应为空, got=%v", untouched)
	}
}
