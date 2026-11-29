//go:build linux && (amd64 || arm64)

package netengine

import (
	"bytes"
	"fmt"
	"syscall"
	"testing"
	"unsafe"
)

func TestMmsghdrSizeAndSyscallsOverSocketpair(t *testing.T) {
	if sz := unsafe.Sizeof(mmsghdr{}); sz != 64 {
		t.Fatalf("sizeof(mmsghdr) = %d, want 64 on Linux 64-bit", sz)
	}

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer syscall.Close(fds[0])
	defer syscall.Close(fds[1])

	const batch = 16
	frames := make([][]byte, batch)
	for i := 0; i < batch; i++ {
		frames[i] = []byte(fmt.Sprintf("mmsg-payload-%02d", i))
	}

	sent, err := sendmmsgRaw(fds[0], frames, nil, 0)
	if err != nil {
		t.Fatalf("sendmmsgRaw failed: %v", err)
	}
	if sent != batch {
		t.Fatalf("sendmmsgRaw sent=%d, want %d", sent, batch)
	}

	rxBufs := make([][]byte, batch)
	rxLens := make([]int, batch)
	for i := 0; i < batch; i++ {
		rxBufs[i] = make([]byte, 64)
	}

	got, err := recvmmsgRaw(fds[1], rxBufs, rxLens)
	if err != nil {
		t.Fatalf("recvmmsgRaw failed: %v", err)
	}
	if got != batch {
		t.Fatalf("recvmmsgRaw got=%d, want %d", got, batch)
	}
	for i := 0; i < batch; i++ {
		if !bytes.Equal(rxBufs[i][:rxLens[i]], frames[i]) {
			t.Fatalf("msg[%d] = %q, want %q", i, rxBufs[i][:rxLens[i]], frames[i])
		}
	}
}
