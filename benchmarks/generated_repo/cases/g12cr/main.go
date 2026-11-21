package main

import (
	"golang.org/x/text/unicode/norm"
)

func limitG12cR() int { return 20 }

func CaseG12cR_Entry() {
	if limitG12cR() > 10 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG12cR_Entry() }
