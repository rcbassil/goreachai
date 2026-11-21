package main

import (
	"github.com/buger/jsonparser"
)

var enabledG11fU bool

func init() { enabledG11fU = false }

func CaseG11fU_Entry() {
	if enabledG11fU {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG11fU_Entry() }
