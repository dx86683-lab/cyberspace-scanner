//go:build linux && !amd64 && !arm64

package netengine

import (
	"syscall"
	"unsafe"
)

func sendmmsgRaw(fd int, frames [][]byte, addrPtr unsafe.Pointer, addrLen uint32) (int, error) {
	return 0, syscall.ENOSYS
}

func recvmmsgRaw(fd int, bufs [][]byte, lengths []int) (int, error) {
	return 0, syscall.ENOSYS
}
