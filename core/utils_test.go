package core

import "testing"

func TestClientIP(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"ipv4 with port", "203.0.113.7:54321", "203.0.113.7"},
		{"ipv6 with port", "[2001:db8::1]:54321", "2001:db8::1"},
		{"loopback ipv6 with port", "[::1]:54321", "::1"},
		{"bare ipv4", "203.0.113.7", "203.0.113.7"},
		{"bare ipv6", "2001:db8::1", "2001:db8::1"},
		{"bare bracketed ipv6", "[2001:db8::1]", "2001:db8::1"},
		{"ipv4 header chain", "203.0.113.7, 10.0.0.1", "203.0.113.7"},
		{"ipv6 header chain", "2001:db8::1, 10.0.0.1", "2001:db8::1"},
		{"ipv4 with whitespace", "  203.0.113.7  ", "203.0.113.7"},
		{"empty", "", ""},
		{"invalid", "not-an-ip", ""},
		{"truncated ipv6", "[2001", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClientIP(tt.in); got != tt.want {
				t.Errorf("ClientIP(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsWhitelisted(t *testing.T) {
	bl := &Blacklist{}
	tests := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"0:0:0:0:0:0:0:1", true},
		{"::ffff:127.0.0.1", true},
		{"203.0.113.7", false},
		{"2001:db8::1", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := bl.IsWhitelisted(tt.ip); got != tt.want {
			t.Errorf("IsWhitelisted(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}
