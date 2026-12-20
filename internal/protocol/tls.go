// SPDX-License-Identifier: MIT
// Copyright (C) 2026 WuPeng <wupeng364@outlook.com>.

// TLS 传输加密与证书指纹固定(Pinning)
//
// 信任模型: 不依赖 CA, 客户端只信任服务端证书的 SHA-256/SPKI 指纹.
// 服务端证书缺失时自动生成自签名证书, 启动时打印指纹, 由运维带外分发给客户端.
// 指纹校验发生在 TLS 握手阶段, 因此:
//   - 客户端不会把连接交给伪造的服务端(堵住"假服务端"攻击)
//   - 会话ID、心跳等控制消息全部在密文内(窃听者拿不到 sid, 也无法离线爆破 token)
package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"tcptunnel/itunnel"
)

const (
	// TLSServerName 自签名证书里的固定主机名(CN 与 SAN). 注意它**不是** SNI:
	// 客户端默认不发 SNI, 主机身份完全由 SPKI 指纹决定, 这里只是给证书填个合理的名字,
	// 且 TLS 1.3 下证书本身是密文, 不会在链路上暴露.
	TLSServerName = "tcptunnel"
	// selfSignedYears 自动生成的自签名证书有效期
	selfSignedYears = 5
	// pinHexLen SHA-256 指纹的十六进制长度
	pinHexLen = sha256.Size * 2
	// maxSNILength SNI 主机名长度上限(RFC 6066)
	maxSNILength = 253
)

// FingerprintSPKI 计算证书的 SHA-256/SPKI 指纹(小写十六进制)
func FingerprintSPKI(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// FormatFingerprint 把十六进制指纹格式化为冒号分隔形式, 便于人工核对
func FormatFingerprint(pin string) string {
	pin = normalizePin(pin)
	groups := make([]string, 0, len(pin)/2)
	for i := 0; i+2 <= len(pin); i += 2 {
		groups = append(groups, pin[i:i+2])
	}
	return strings.Join(groups, ":")
}

// normalizePin 去掉分隔符并转小写
func normalizePin(pin string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(pin)))
}

// ParsePins 解析指纹列表(逗号/空格/分号分隔), 大小写与冒号不敏感, 非法格式返回错误
func ParsePins(list string) ([]string, error) {
	fields := strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	pins := make([]string, 0, len(fields))
	for _, field := range fields {
		pin := normalizePin(field)
		if len(pin) == 0 {
			continue
		}
		if len(pin) != pinHexLen {
			return nil, fmt.Errorf("%w: fingerprint %q is not %d hex chars", itunnel.ErrTLSConfig, field, pinHexLen)
		}
		if _, err := hex.DecodeString(pin); nil != err {
			return nil, fmt.Errorf("%w: fingerprint %q is not hex: %s", itunnel.ErrTLSConfig, field, err.Error())
		}
		pins = append(pins, pin)
	}
	return pins, nil
}

// certSPKIHashes 从握手给出的证书链中找出被固定的指纹并比对
func certSPKIHashes(rawCerts [][]byte) ([]string, error) {
	if len(rawCerts) == 0 {
		return nil, fmt.Errorf("%w: server presented no certificate", itunnel.ErrTLSVerify)
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if nil != err {
		return nil, fmt.Errorf("%w: cannot parse server certificate: %s", itunnel.ErrTLSVerify, err.Error())
	}
	return []string{FingerprintSPKI(cert)}, nil
}

// NewServerTLSConfig 加载证书并构造服务端 TLS 配置, 同时返回证书指纹
func NewServerTLSConfig(certFile string, keyFile string) (*tls.Config, string, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if nil != err {
		return nil, "", fmt.Errorf("%w: load certificate %s/%s: %s", itunnel.ErrTLSConfig, certFile, keyFile, err.Error())
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if nil != err {
		return nil, "", fmt.Errorf("%w: parse certificate %s: %s", itunnel.ErrTLSConfig, certFile, err.Error())
	}
	return newServerTLSConfig(&pair), FingerprintSPKI(cert), nil
}

// newServerTLSConfig 基于已加载的证书构造配置
func newServerTLSConfig(pair *tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*pair},
	}
}

// NewClientTLSConfig 构造客户端 TLS 配置: 只信任指纹列表中的服务端证书.
// sni 为 ClientHello 的 server_name, 留空表示不发 SNI(默认): 主机身份只由下面的指纹
// 决定, 与主机名无关, 而 ClientHello 是明文, 填任何固定字符串都会成为链路上可直接
// 识别本协议的特征. 只有服务端前面挂了按 SNI 路由的 TLS 终结器时才需要填.
// insecure 为 true 时完全跳过校验, 只允许出现在测试里.
func NewClientTLSConfig(pins []string, sni string, insecure bool) (*tls.Config, error) {
	if len(pins) == 0 && !insecure {
		return nil, fmt.Errorf("%w: no pinned server fingerprint", itunnel.ErrTLSConfig)
	}
	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// sni 为空时 Go 不发送 server_name 扩展; 这要求 InsecureSkipVerify 保持为 true,
		// 否则 Go 会因为拿不到主机名而直接拒绝握手.
		ServerName: sni,
		// 不走系统 CA: 改为在 VerifyPeerCertificate 里只比对指纹
		InsecureSkipVerify: true,
	}
	if !insecure {
		conf.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			sums, err := certSPKIHashes(rawCerts)
			if nil != err {
				return err
			}
			for _, got := range sums {
				for _, want := range pins {
					if strings.EqualFold(got, want) {
						return nil
					}
				}
			}
			return fmt.Errorf("%w: server fingerprint %s does not match the pinned list", itunnel.ErrTLSVerify, FormatFingerprint(sums[0]))
		}
	}
	return conf, nil
}

// NormalizeSNI 规范化 SNI: 去空白并转小写(RFC 6066 规定主机名不区分大小写)
func NormalizeSNI(sni string) string {
	return strings.ToLower(strings.TrimSpace(sni))
}

// CheckSNI 校验客户端上报的 SNI. 空值合法, 表示 ClientHello 不发送 server_name 扩展.
// 填了就必须是纯主机名: Go 对 IP 字面量会静默地不发 SNI, 与其留一个不生效的配置项,
// 不如在启动时就报错.
func CheckSNI(sni string) error {
	if len(sni) == 0 {
		return nil
	}
	// 报错里保留用户原样输入, 校验则按规范化后的小写名进行
	raw, host := sni, NormalizeSNI(sni)
	if len(host) > maxSNILength {
		return fmt.Errorf("%w: tls-sni is longer than %d chars", itunnel.ErrTLSConfig, maxSNILength)
	}
	if strings.ContainsAny(host, ":/\\@ \t") {
		return fmt.Errorf("%w: tls-sni %q must be a bare hostname, without port/path/scheme", itunnel.ErrTLSConfig, raw)
	}
	if nil != net.ParseIP(host) {
		return fmt.Errorf("%w: tls-sni %q is an IP address, SNI never carries an IP", itunnel.ErrTLSConfig, raw)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%w: tls-sni %q is not a valid hostname", itunnel.ErrTLSConfig, raw)
		}
		for _, r := range label {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
				continue
			}
			return fmt.Errorf("%w: tls-sni %q is not a valid hostname", itunnel.ErrTLSConfig, raw)
		}
	}
	return nil
}

// EnsureServerTLS 加载服务端证书, 证书与私钥都不存在时生成自签名证书并落盘.
// 返回(配置, 指纹, 是否新生成, 错误); 只缺其中一个文件时直接报错, 避免悄悄换掉指纹.
func EnsureServerTLS(certFile string, keyFile string) (*tls.Config, string, bool, error) {
	haveCert := fileExists(certFile)
	haveKey := fileExists(keyFile)
	switch {
	case haveCert && haveKey:
		conf, pin, err := NewServerTLSConfig(certFile, keyFile)
		return conf, pin, false, err
	case !haveCert && !haveKey:
		pair, err := generateSelfSigned()
		if nil != err {
			return nil, "", false, err
		}
		if err := writeCertPair(certFile, keyFile, pair); nil != err {
			return nil, "", false, err
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if nil != err {
			return nil, "", false, fmt.Errorf("%w: parse generated certificate: %s", itunnel.ErrTLSConfig, err.Error())
		}
		return newServerTLSConfig(pair), FingerprintSPKI(cert), true, nil
	default:
		missing := certFile
		if haveCert {
			missing = keyFile
		}
		return nil, "", false, fmt.Errorf("%w: %s is missing while its counterpart exists", itunnel.ErrTLSConfig, missing)
	}
}

// generateSelfSigned 生成 ECDSA P-256 自签名证书, 主机身份由固定的 DNS 名与指纹表达
func generateSelfSigned() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if nil != err {
		return nil, fmt.Errorf("%w: generate key: %s", itunnel.ErrTLSConfig, err.Error())
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if nil != err {
		return nil, fmt.Errorf("%w: generate serial: %s", itunnel.ErrTLSConfig, err.Error())
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   TLSServerName,
			Organization: []string{"tcptunnel"},
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().AddDate(selfSignedYears, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		// 自签且客户端按指纹信任, 标记为 CA 可以让证书被各类工具正常解析
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{TLSServerName, "localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if nil != err {
		return nil, fmt.Errorf("%w: create certificate: %s", itunnel.ErrTLSConfig, err.Error())
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// writeCertPair 写出证书(0644)与私钥(0600)
func writeCertPair(certFile string, keyFile string, pair *tls.Certificate) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if nil != err {
		return fmt.Errorf("%w: marshal private key: %s", itunnel.ErrTLSConfig, err.Error())
	}
	if err := writePrivateKey(keyFile, keyDER); nil != err {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	if nil == certPEM {
		return fmt.Errorf("%w: encode certificate pem", itunnel.ErrTLSConfig)
	}
	if err := os.WriteFile(certFile, certPEM, 0644); nil != err {
		return fmt.Errorf("%w: write certificate %s: %s", itunnel.ErrTLSConfig, certFile, err.Error())
	}
	return nil
}

// writePrivateKey 私钥权限收紧到 0600
func writePrivateKey(keyFile string, keyDER []byte) error {
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if nil == keyPEM {
		return fmt.Errorf("%w: encode private key pem", itunnel.ErrTLSConfig)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); nil != err {
		return fmt.Errorf("%w: write private key %s: %s", itunnel.ErrTLSConfig, keyFile, err.Error())
	}
	return nil
}

// fileExists 文件是否存在(无法判定时按存在处理, 交给后续加载报错)
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return nil == err || os.IsExist(err)
}

// HandshakeServer 在 conn 上完成服务端 TLS 握手, 失败时关闭连接
func HandshakeServer(conn net.Conn, conf *tls.Config, timeout time.Duration) (net.Conn, error) {
	return doHandshake(conn, tls.Server(conn, conf), timeout)
}

// HandshakeClient 在 conn 上完成客户端 TLS 握手, 失败时关闭连接
func HandshakeClient(conn net.Conn, conf *tls.Config, timeout time.Duration) (net.Conn, error) {
	return doHandshake(conn, tls.Client(conn, conf), timeout)
}

// doHandshake 带超时地执行握手, 成功后清掉底层连接上的截止时间
func doHandshake(raw net.Conn, tlsConn *tls.Conn, timeout time.Duration) (net.Conn, error) {
	if err := raw.SetDeadline(time.Now().Add(timeout)); nil != err {
		tlsConn.Close()
		return nil, err
	}
	err := tlsConn.Handshake()
	if clearErr := raw.SetDeadline(time.Time{}); nil != clearErr && nil == err {
		err = clearErr
	}
	if nil != err {
		tlsConn.Close()
		return nil, err
	}
	return tlsConn, nil
}
