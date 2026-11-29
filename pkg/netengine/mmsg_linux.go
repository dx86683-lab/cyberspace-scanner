//go:build linux && (amd64 || arm64)

package netengine

import (
	"syscall"
	"unsafe"
)

const msgWaitForOne = 0x10000

// mmsghdr matches Linux 64-bit struct mmsghdr { struct msghdr msg_hdr; unsigned int msg_len; } (64 bytes).
type mmsghdr struct {
	MsgHdr syscall.Msghdr
	MsgLen uint32
	_      [4]byte
}

// sendmmsgRaw invokes Linux SYS_SENDMMSG directly with zero CGO.
func sendmmsgRaw(fd int, frames [][]byte, addrPtr unsafe.Pointer, addrLen uint32) (int, error) {
	n := len(frames)
	if n == 0 {
		return 0, nil
	}
	const maxStack = 64
	var stackMsgs [maxStack]mmsghdr
	var stackIovs [maxStack]syscall.Iovec
	var msgs []mmsghdr
	var iovs []syscall.Iovec
	if n <= maxStack {
		msgs = stackMsgs[:n]
		iovs = stackIovs[:n]
	} else {
		msgs = make([]mmsghdr, n)
		iovs = make([]syscall.Iovec, n)
	}
	valid := 0
	for _, f := range frames {
		if len(f) == 0 {
			continue
		}
		iovs[valid] = syscall.Iovec{Base: &f[0]}
		iovs[valid].SetLen(len(f))
		msgs[valid].MsgHdr = syscall.Msghdr{
			Name:    (*byte)(addrPtr),
			Namelen: addrLen,
			Iov:     &iovs[valid],
			Iovlen:  1,
		}
		valid++
	}
	if valid == 0 {
		return 0, nil
	}
	sent, _, errno := syscall.Syscall6(
		sysSendmmsg,
		uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		uintptr(valid),
		0,
		0,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(sent), nil
}

// recvmmsgRaw invokes Linux SYS_RECVMMSG with MSG_WAITFORONE so low-traffic receives return
// immediately on the first packet while high-PPS bursts drain up to len(bufs) packets per syscall.
func recvmmsgRaw(fd int, bufs [][]byte, lengths []int) (int, error) {
	n := len(bufs)
	if n == 0 {
		return 0, nil
	}
	if len(lengths) < n {
		n = len(lengths)
	}
	const maxStack = 64
	var stackMsgs [maxStack]mmsghdr
	var stackIovs [maxStack]syscall.Iovec
	var msgs []mmsghdr
	var iovs []syscall.Iovec
	if n <= maxStack {
		msgs = stackMsgs[:n]
		iovs = stackIovs[:n]
	} else {
		msgs = make([]mmsghdr, n)
		iovs = make([]syscall.Iovec, n)
	}
	for i := 0; i < n; i++ {
		b := bufs[i]
		if len(b) == 0 {
			continue
		}
		iovs[i] = syscall.Iovec{Base: &b[0]}
		iovs[i].SetLen(len(b))
		msgs[i].MsgHdr = syscall.Msghdr{
			Iov:    &iovs[i],
			Iovlen: 1,
		}
	}
	got, _, errno := syscall.Syscall6(
		sysRecvmmsg,
		uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		uintptr(n),
		uintptr(msgWaitForOne),
		0,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	count := int(got)
	for i := 0; i < count; i++ {
		lengths[i] = int(msgs[i].MsgLen)
	}
	return count, nil
}
