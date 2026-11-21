package main

import (
	"github.com/buger/jsonparser"
)

const enabledG01fU = false

func CaseG01fU_Entry() {
	if enabledG01fU {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG01fU_Entry() }
