package netwrap

import (
	"net"
	"time"
)

type ShadowPacketConn struct {
	inner net.PacketConn
}

func Wrap(pc net.PacketConn) net.PacketConn {
	return &ShadowPacketConn{inner: pc}
}

func (s *ShadowPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return s.inner.ReadFrom(p)
}

func (s *ShadowPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return s.inner.WriteTo(p, addr)
}

func (s *ShadowPacketConn) Close() error {
	return s.inner.Close()
}

func (s *ShadowPacketConn) LocalAddr() net.Addr {
	return s.inner.LocalAddr()
}

func (s *ShadowPacketConn) SetDeadline(t time.Time) error {
	return s.inner.SetDeadline(t)
}

func (s *ShadowPacketConn) SetReadDeadline(t time.Time) error {
	return s.inner.SetReadDeadline(t)
}

func (s *ShadowPacketConn) SetWriteDeadline(t time.Time) error {
	return s.inner.SetWriteDeadline(t)
}
