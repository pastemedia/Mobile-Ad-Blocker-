// The relay terminates transport connections locally. No remote proxy, TLS
// interception or DNS resolution is used. Android excludes our UID from TUN.
package main

import (
	"context"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"io"
	"net"
	"strconv"
	"time"
)

func main() {}

type relay struct {
	s       *stack.Stack
	link    *channel.Endpoint
	ctx     context.Context
	cancel  context.CancelFunc
	slots   chan struct{}
	connect func(context.Context, string, string) (net.Conn, error)
}

func openRelay() *relay {
	ctx, cancel := context.WithCancel(context.Background())
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	r := &relay{s, channel.New(512, 1500, ""), ctx, cancel, make(chan struct{}, 512), (&net.Dialer{Timeout: 10 * time.Second}).DialContext}
	if s.CreateNIC(1, r.link) != nil || s.SetPromiscuousMode(1, true) != nil || s.SetSpoofing(1, true) != nil {
		r.close()
		return nil
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 128, r.tcp).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, r.udp).HandlePacket)
	return r
}
func (r *relay) close() { r.cancel(); r.s.Close(); r.link.Close() }
func (r *relay) inject(data []byte) {
	if len(data) < 20 {
		return
	}
	proto := ipv4.ProtocolNumber
	if data[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	defer p.DecRef()
	r.link.InjectInbound(proto, p)
}
func (r *relay) dial(network string, id stack.TransportEndpointID) (net.Conn, error) {
	return r.connect(r.ctx, network, net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort))))
}
func (r *relay) tcp(req *tcp.ForwarderRequest) {
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		req.Complete(true)
		return
	}
	peer, err := r.dial("tcp", req.ID())
	if err != nil {
		req.Complete(true)
		return
	}
	defer peer.Close()
	stop := context.AfterFunc(r.ctx, func() { peer.Close() })
	defer stop()
	var q waiter.Queue
	ep, e := req.CreateEndpoint(&q)
	req.Complete(e != nil)
	if e != nil {
		return
	}
	app := gonet.NewTCPConn(&q, ep)
	defer app.Close()
	done := make(chan struct{})
	go func() {
		io.Copy(peer, app)
		if c, ok := peer.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		peer.SetReadDeadline(time.Now().Add(2 * time.Minute))
		close(done)
	}()
	io.Copy(app, peer)
	app.CloseWrite()
	app.SetReadDeadline(time.Now().Add(30 * time.Second))
	<-done
}
func (r *relay) udp(req *udp.ForwarderRequest) {
	var q waiter.Queue
	ep, e := req.CreateEndpoint(&q)
	if e != nil {
		return
	}
	select {
	case r.slots <- struct{}{}:
	default:
		ep.Close()
		return
	}
	go func() {
		defer func() { <-r.slots }()
		app := gonet.NewUDPConn(&q, ep)
		defer app.Close()
		peer, err := r.dial("udp", req.ID())
		if err != nil {
			return
		}
		defer peer.Close()
		stop := context.AfterFunc(r.ctx, func() { peer.Close() })
		defer stop()
		copyPackets := func(dst, src net.Conn) {
			buf := make([]byte, 65535)
			for {
				src.SetReadDeadline(time.Now().Add(90 * time.Second))
				n, err := src.Read(buf)
				if err != nil {
					return
				}
				if _, err = dst.Write(buf[:n]); err != nil {
					return
				}
			}
		}
		go func() { copyPackets(app, peer); app.Close() }()
		copyPackets(peer, app)
	}()
}
