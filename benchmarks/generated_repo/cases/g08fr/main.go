package main

import (
	"github.com/buger/jsonparser"
)

const earlyG08fR = false

func CaseG08fR_Entry() {
	if earlyG08fR {
		return
	}
	defer func() {
		_ = recover()
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}()
	panic("stop")
}

func main() { CaseG08fR_Entry() }
