package main

import (
	"context"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"io"
	"net"
	"testing"
	"time"
)

func wire(ctx context.Context, src, dst *relay) {
	for {
		p := src.link.ReadContext(ctx)
		if p == nil {
			return
		}
		v := p.ToView()
		data := append([]byte(nil), v.AsSlice()...)
		v.Release()
		p.DecRef()
		dst.inject(data)
	}
}
func TestLocalForwarding(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			client := openRelay()
			server := openRelay()
			defer client.close()
			defer server.close()
			defer cancel()
			server.connect = func(_ context.Context, kind, address string) (net.Conn, error) {
				if network != kind || address != "192.0.2.1:4422" {
					t.Errorf("unexpected destination %s %s", kind, address)
				}
				a, b := net.Pipe()
				go func() { defer b.Close(); io.Copy(b, b) }()
				return a, nil
			}
			addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 111, 222, 1}), PrefixLen: 32}}
			if err := client.s.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
				t.Fatal(err)
			}
			go wire(ctx, client, server)
			go wire(ctx, server, client)
			dest := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), Port: 4422}
			var c net.Conn
			var err error
			if network == "tcp" {
				c, err = gonet.DialContextTCP(ctx, client.s, dest, ipv4.ProtocolNumber)
			} else {
				c, err = gonet.DialUDP(client.s, nil, &dest, ipv4.ProtocolNumber)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			for i := 0; i < 3; i++ {
				if _, err := c.Write([]byte("hello")); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 5)
				if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
					t.Fatalf("bad response %q %v", b, err)
				}
			}
		})
	}
}
