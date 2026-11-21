package main

import (
	"golang.org/x/net/idna"
)

func limitG12kU() int { return 5 }

func CaseG12kU_Entry() {
	if limitG12kU() > 10 {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG12kU_Entry() }
