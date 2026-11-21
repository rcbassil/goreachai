package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG10iR_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = bluemonday.UGCPolicy()
		},
	}
	table[1]()
}

func main() { CaseG10iR_Entry() }
