//go:build !linux

package proxy

import "github.com/xtls/xray-core/common/net"

func spliceQueued(_, _ *net.TCPConn, _ func(int64)) (bool, error) { return false, nil }
