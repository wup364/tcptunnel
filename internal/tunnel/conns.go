// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// 连接辅助工具: 活跃连接集合与控制连接的串行写入

package tunnel

import (
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wup364/pakku/pkg/utypes"

	"tcptunnel/internal/protocol"
	"tcptunnel/itunnel"
)

// NewConnSet 实例化活跃连接集合
func NewConnSet() *ConnSet {
	return &ConnSet{conns: utypes.NewSafeMap[string, net.Conn]()}
}

// ConnSet 活跃连接集合
type ConnSet struct {
	conns *utypes.SafeMap[string, net.Conn]
	seq   atomic.Uint64
}

// Add 登记一个连接, 返回其句柄ID
func (s *ConnSet) Add(conn net.Conn) string {
	id := strconv.FormatUint(s.seq.Add(1), 10)
	s.conns.Put(id, conn)
	return id
}

// Remove 移除登记的连接(不关闭)
func (s *ConnSet) Remove(id string) {
	s.conns.Delete(id)
}

// CloseAll 关闭并清空所有登记的连接
func (s *ConnSet) CloseAll() {
	for _, id := range s.conns.Keys() {
		if conn, ok := s.conns.Cut(id); ok {
			conn.Close()
		}
	}
}

// sendFrame 在 mu 保护下向连接写一帧, 写入带超时且事后清除.
//
// 同一条控制连接上同时有心跳、会话派发、BYE 等多个写入方, 并发写会交错出坏帧,
// 所以必须整段串行; 写完要清掉 deadline, 否则会误伤这条长连接后续的读写.
func sendFrame(mu *sync.Mutex, conn net.Conn, msgType itunnel.MsgType, seq uint32, payload any, timeout time.Duration) error {
	mu.Lock()
	defer mu.Unlock()
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); nil != err {
		return err
	}
	if err := protocol.Send(conn, msgType, seq, payload); nil != err {
		return err
	}
	return conn.SetWriteDeadline(time.Time{})
}
