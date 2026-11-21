package main

import (
	"golang.org/x/text/unicode/norm"
)

func limitG12cU() int { return 5 }

func CaseG12cU_Entry() {
	if limitG12cU() > 10 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG12cU_Entry() }
