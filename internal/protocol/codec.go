// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// Package protocol 控制协议帧的编解码、握手与认证实现
package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"

	"tcptunnel/itunnel"
)

// Frame 控制消息帧
type Frame struct {
	Type    itunnel.MsgType // 消息类型
	Seq     uint32          // 序列号, 响应消息回填请求的序列号
	Payload []byte          // JSON 载荷, 可为空
}

// Scan 把载荷反序列化到 v
func (f *Frame) Scan(v any) error {
	if len(f.Payload) == 0 {
		return nil
	}
	return json.Unmarshal(f.Payload, v)
}

// WriteFrame 写入一帧
func WriteFrame(w io.Writer, f *Frame) error {
	if len(f.Payload) > itunnel.FrameMaxPayload {
		return itunnel.ErrFrameTooLarge
	}
	head := make([]byte, itunnel.FrameHeaderSize)
	binary.BigEndian.PutUint16(head[0:2], itunnel.FrameMagic)
	head[2] = itunnel.ProtocolVersion
	head[3] = byte(f.Type)
	head[4] = 0 // flags
	head[5] = 0 // reserved
	binary.BigEndian.PutUint32(head[6:10], f.Seq)
	binary.BigEndian.PutUint32(head[10:14], uint32(len(f.Payload)))
	if _, err := w.Write(head); nil != err {
		return err
	}
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); nil != err {
			return err
		}
	}
	return nil
}

// ReadFrame 读取一帧
func ReadFrame(r io.Reader) (*Frame, error) {
	head := make([]byte, itunnel.FrameHeaderSize)
	if _, err := io.ReadFull(r, head); nil != err {
		return nil, err
	}
	if binary.BigEndian.Uint16(head[0:2]) != itunnel.FrameMagic {
		return nil, itunnel.ErrProtocol
	}
	if ver := head[2]; ver != itunnel.ProtocolVersion {
		return nil, fmt.Errorf("%w: got=%d want=%d", itunnel.ErrUnsupportedVersion, ver, itunnel.ProtocolVersion)
	}
	size := binary.BigEndian.Uint32(head[10:14])
	if size > itunnel.FrameMaxPayload {
		return nil, itunnel.ErrFrameTooLarge
	}
	frame := &Frame{Type: itunnel.MsgType(head[3]), Seq: binary.BigEndian.Uint32(head[6:10])}
	if size > 0 {
		frame.Payload = make([]byte, size)
		if _, err := io.ReadFull(r, frame.Payload); nil != err {
			return nil, err
		}
	}
	return frame, nil
}

// Send 序列化并发送一条消息
func Send(conn net.Conn, msgType itunnel.MsgType, seq uint32, payload any) error {
	var data []byte
	if nil != payload {
		var err error
		if data, err = json.Marshal(payload); nil != err {
			return err
		}
	}
	return WriteFrame(conn, &Frame{Type: msgType, Seq: seq, Payload: data})
}

// Recv 在给定超时时间内读取一帧
func Recv(conn net.Conn, timeout time.Duration) (*Frame, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); nil != err {
		return nil, err
	}
	frame, err := ReadFrame(conn)
	if nil != err {
		return nil, err
	}
	return frame, ClearDeadline(conn)
}

// Expect 读取一帧并校验消息类型
func Expect(conn net.Conn, msgType itunnel.MsgType, timeout time.Duration) (*Frame, error) {
	frame, err := Recv(conn, timeout)
	if nil != err {
		return nil, err
	}
	if frame.Type != msgType {
		if frame.Type == itunnel.MsgError {
			return nil, ErrorFrom(frame)
		}
		return nil, fmt.Errorf("%w: got=%s want=%s", itunnel.ErrProtocol, frame.Type, msgType)
	}
	return frame, nil
}

// ErrorFrom 把对端返回的 ERROR 消息映射为对应的哨兵错误
func ErrorFrom(frame *Frame) error {
	body := &itunnel.ErrorPayload{}
	_ = frame.Scan(body)
	message := body.Message
	if len(message) == 0 {
		message = "peer reported an error"
	}
	switch body.Code {
	case "unauthorized":
		return fmt.Errorf("%w: %s", itunnel.ErrUnauthorized, message)
	case "session":
		return fmt.Errorf("%w: %s", itunnel.ErrSessionNotFound, message)
	case "version":
		return fmt.Errorf("%w: %s", itunnel.ErrUnsupportedVersion, message)
	default:
		return fmt.Errorf("%w: %s", itunnel.ErrProtocol, message)
	}
}

// SendError 发送错误消息
func SendError(conn net.Conn, code string, message string) error {
	return Send(conn, itunnel.MsgError, 0, &itunnel.ErrorPayload{Code: code, Message: message})
}

// ClearDeadline 清除读写超时(进入裸数据透传前必须调用)
func ClearDeadline(conn net.Conn) error {
	if err := conn.SetReadDeadline(time.Time{}); nil != err {
		return err
	}
	return conn.SetWriteDeadline(time.Time{})
}
