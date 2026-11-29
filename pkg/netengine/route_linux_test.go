//go:build linux

package netengine

import "testing"

func TestParseProcRouteIPv4ByteOrder(t *testing.T) {
	cases := []struct {
		hex  string
		want string
	}{
		{"0101A8C0", "192.168.1.1"},
		{"010AA8C0", "192.168.10.1"},
		{"00000000", "0.0.0.0"},
		{"FE00000A", "10.0.0.254"},
	}
	for _, tc := range cases {
		got, err := parseProcRouteIPv4(tc.hex)
		if err != nil {
			t.Fatalf("parseProcRouteIPv4(%q) error: %v", tc.hex, err)
		}
		if got.String() != tc.want {
			t.Fatalf("parseProcRouteIPv4(%q) = %s, want %s", tc.hex, got.String(), tc.want)
		}
	}
}
