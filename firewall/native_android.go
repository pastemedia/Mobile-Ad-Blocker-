package main

import "C"
import (
	"runtime/cgo"
	"runtime/debug"
	"unsafe"
)

func init() {
	// Keep Go gVisor heap compact on mobile devices instead of growing 2x before GC.
	debug.SetGCPercent(50)
}

//export beginRelay
func beginRelay() C.longlong {
	r := openRelay()
	if r == nil {
		return 0
	}
	return C.longlong(cgo.NewHandle(r))
}

//export stopRelay
func stopRelay(id C.longlong) {
	if id == 0 {
		return
	}
	cgo.Handle(id).Value().(*relay).cancel()
}

//export endRelay
func endRelay(id C.longlong) {
	if id == 0 {
		return
	}
	h := cgo.Handle(id)
	h.Value().(*relay).close()
	h.Delete()
	go debug.FreeOSMemory()
}

//export sendFrame
func sendFrame(id C.longlong, b unsafe.Pointer, n C.int) {
	cgo.Handle(id).Value().(*relay).inject(C.GoBytes(b, n))
}

//export receiveFrame
func receiveFrame(id C.longlong, b unsafe.Pointer, n C.int) C.int {
	r := cgo.Handle(id).Value().(*relay)
	// Block without 1-second timer polling; stopRelay/endRelay cancels r.ctx immediately.
	p := r.link.ReadContext(r.ctx)
	if p == nil {
		return 0
	}
	defer p.DecRef()
	v := p.ToView()
	defer v.Release()
	if v.Size() > int(n) {
		return 0
	}
	return C.int(copy(unsafe.Slice((*byte)(b), int(n)), v.AsSlice()))
}
