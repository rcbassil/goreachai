package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG10iU_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = bluemonday.UGCPolicy()
		},
	}
	table[0]()
}

func main() { CaseG10iU_Entry() }
