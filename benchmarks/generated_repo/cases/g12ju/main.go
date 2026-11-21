package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func limitG12jU() int { return 5 }

func CaseG12jU_Entry() {
	if limitG12jU() > 10 {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG12jU_Entry() }
