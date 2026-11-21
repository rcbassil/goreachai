package main

import (
	"github.com/buger/jsonparser"
)

var enabledG11fR bool

func init() { enabledG11fR = true }

func CaseG11fR_Entry() {
	if enabledG11fR {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG11fR_Entry() }
