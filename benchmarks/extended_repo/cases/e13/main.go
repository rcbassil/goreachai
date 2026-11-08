package main

import (
	"golang.org/x/text/unicode/norm"
	"time"
)

func CaseE13_NormPath() {
	done := make(chan struct{})
	time.AfterFunc(time.Millisecond, func() {
		_ = norm.NFC.String("x")
		close(done)
	})
	<-done
}

func main() { CaseE13_NormPath() }
