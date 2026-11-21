package main

import (
	"github.com/buger/jsonparser"
)

func CaseG02fR_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
}

func main() { CaseG02fR_Entry("run") }
