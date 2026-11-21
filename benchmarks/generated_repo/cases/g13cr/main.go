package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG13cR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG13cR_Entry() }
