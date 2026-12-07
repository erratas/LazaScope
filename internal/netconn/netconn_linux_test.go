//go:build linux

package netconn

import "testing"

func TestAddressFromProcNet(t *testing.T) {
	cases := map[string]struct {
		host string
		port int
	}{
		"0100007F:1F90":                         {"127.0.0.1", 8080},
		"00000000:0016":                         {"0.0.0.0", 22},
		"1BB2A8C0:A2E6":                         {"192.168.178.27", 41702},
		"00000000000000000000000001000000:0277": {"::1", 631},
		"0000000000000000FFFF00001BB2A8C0:0050": {"192.168.178.27", 80},
	}
	for in, want := range cases {
		host, port := address(in)
		if host != want.host || port != want.port {
			t.Errorf("%s: got %s:%d, want %s:%d", in, host, port, want.host, want.port)
		}
	}
}

func TestCollectReadsThisPC(t *testing.T) {
	list, _ := Collect()
	if len(list) == 0 {
		t.Skip("no sockets visible in this sandbox")
	}
	for _, c := range list {
		if c.Protocol != "TCP" && c.Protocol != "UDP" {
			t.Errorf("odd protocol %q", c.Protocol)
		}
	}
}
