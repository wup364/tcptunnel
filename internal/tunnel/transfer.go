// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 会话数据转发

package tunnel

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/wup364/pakku/pkg/logs"
	"golang.org/x/time/rate"

	"tcptunnel/internal/protocol"
	"tcptunnel/itunnel"
)

// Transfer 在两个连接之间双向透传, 结束后关闭两侧连接
//
// limitKB 为单方向限速, 单位 KB/S, 小于等于 0 表示不限速.
func Transfer(ctx context.Context, left, right net.Conn, limitKB int64) {
	defer left.Close()
	defer right.Close()
	if err := protocol.ClearDeadline(left); nil != err {
		return
	}
	if err := protocol.ClearDeadline(right); nil != err {
		return
	}

	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		copyStream(ctx, dst, src, limitKB)
		// 源端已经没有数据了, 半关闭目标端的写方向, 让对方正常收到结束信号
		itunnel.CloserConn(dst)
	}
	go copyOne(left, right)
	go copyOne(right, left)
	<-done
	<-done
}

// copyStream 单向拷贝, 可选限速
func copyStream(ctx context.Context, dst net.Conn, src net.Conn, limitKB int64) {
	buf := make([]byte, CopyBufferSize())
	var limiter *rate.Limiter
	if limitKB > 0 {
		limiter = rate.NewLimiter(rate.Limit(limitKB*1024), int(limitKB*1024))
	}
	for {
		if nil != ctx.Err() {
			return
		}
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[0:nr])
			if ew != nil || nr != nw {
				return
			}
			if nil != limiter {
				if err := limiter.WaitN(ctx, nw); nil != err {
					return
				}
			}
		}
		if er != nil {
			if !errors.Is(er, io.EOF) && !errors.Is(er, net.ErrClosed) {
				logs.Debugf("copy stream stopped: %s", er.Error())
			}
			return
		}
	}
}
