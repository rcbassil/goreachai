package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG13cU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG13cU_Entry() }
