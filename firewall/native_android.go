package main

import "C"
import (
	"context"
	"runtime/cgo"
	"time"
	"unsafe"
)

//export beginRelay
func beginRelay() C.longlong {
	r := openRelay()
	if r == nil {
		return 0
	}
	return C.longlong(cgo.NewHandle(r))
}

//export endRelay
func endRelay(id C.longlong) {
	h := cgo.Handle(id)
	h.Value().(*relay).close()
	h.Delete()
}

//export sendFrame
func sendFrame(id C.longlong, b unsafe.Pointer, n C.int) {
	cgo.Handle(id).Value().(*relay).inject(C.GoBytes(b, n))
}

//export receiveFrame
func receiveFrame(id C.longlong, b unsafe.Pointer, n C.int) C.int {
	r := cgo.Handle(id).Value().(*relay)
	ctx, cancel := context.WithTimeout(r.ctx, time.Second)
	defer cancel()
	p := r.link.ReadContext(ctx)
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
