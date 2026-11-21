package main

import (
	"github.com/buger/jsonparser"
)

const enabledG01fR = true

func CaseG01fR_Entry() {
	if enabledG01fR {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG01fR_Entry() }
