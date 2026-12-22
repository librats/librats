package main

import (
	"syscall"
	"unsafe"
)

// Go's clock on Windows moves in steps of about half a millisecond, coarser than a
// round trip on loopback; the performance counter does not.
var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	counter  = kernel32.NewProc("QueryPerformanceCounter")
	perTick  = func() float64 {
		var hz int64
		kernel32.NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&hz)))
		return 1e9 / float64(hz)
	}()
)

func nanotime() int64 {
	var t int64
	counter.Call(uintptr(unsafe.Pointer(&t)))
	return int64(float64(t) * perTick)
}
