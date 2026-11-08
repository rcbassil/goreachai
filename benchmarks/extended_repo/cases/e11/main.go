package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseE11_NormPath() {
	defer func() {
		_ = recover()
		_ = norm.NFC.String("x")
	}()
	panic("stop")
}

func main() { CaseE11_NormPath() }
