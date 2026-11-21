package main

import (
	"github.com/buger/jsonparser"
)

func CaseG10fU_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
		},
	}
	table[0]()
}

func main() { CaseG10fU_Entry() }
