package main

import (
	"github.com/buger/jsonparser"
)

const earlyG08fU = true

func CaseG08fU_Entry() {
	if earlyG08fU {
		return
	}
	defer func() {
		_ = recover()
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}()
	panic("stop")
}

func main() { CaseG08fU_Entry() }
