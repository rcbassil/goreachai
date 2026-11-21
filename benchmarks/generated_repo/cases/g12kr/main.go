package main

import (
	"golang.org/x/net/idna"
)

func limitG12kR() int { return 20 }

func CaseG12kR_Entry() {
	if limitG12kR() > 10 {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG12kR_Entry() }
