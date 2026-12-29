//go:build linux

package ash

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// OpenSerial opens a Linux serial port configured for ASHv2 (115200 8N1, XON/XOFF, raw).
func OpenSerial(device string, baud int, xonxoff bool) (*os.File, error) {
	fd, err := syscall.Open(device, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", device, err)
	}

	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&t))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("TCGETS %s: %w", device, errno)
	}

	var speed uint32
	switch baud {
	case 57600:
		speed = syscall.B57600
	case 115200:
		speed = syscall.B115200
	default:
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("unsupported baud rate: %d", baud)
	}

	// Raw mode, 8N1, no HW flow control, optional XON/XOFF (ASHv2 escapes 0x11/0x13).
	t.Iflag = 0
	if xonxoff {
		t.Iflag = syscall.IXON | syscall.IXOFF
	}
	t.Oflag = 0
	t.Lflag = 0
	const (
		cbaudMask = 0x100F     // CBAUD | CBAUDEX on Linux (amd64 & mipsle)
		crtscts   = 0x80000000 // CRTSCTS on Linux (amd64 & mipsle)
	)
	t.Cflag &^= cbaudMask | syscall.CSIZE | syscall.PARENB | syscall.PARODD | syscall.CSTOPB | crtscts
	t.Cflag |= speed | syscall.CS8 | syscall.CLOCAL | syscall.CREAD
	t.Cc[syscall.VMIN] = 1
	t.Cc[syscall.VTIME] = 0

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&t))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("TCSETS %s: %w", device, errno)
	}

	return os.NewFile(uintptr(fd), device), nil
}
