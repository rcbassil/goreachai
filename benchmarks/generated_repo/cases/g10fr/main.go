package main

import (
	"github.com/buger/jsonparser"
)

func CaseG10fR_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
		},
	}
	table[1]()
}

func main() { CaseG10fR_Entry() }
