package main

import (
	"golang.org/x/text/unicode/norm"
	"sync"
)

func CaseE17_NormPath() {
	get := sync.OnceValue(func() string {
		return norm.NFC.String("x")
	})
	_ = get()
}

func main() { CaseE17_NormPath() }
