package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func limitG12jR() int { return 20 }

func CaseG12jR_Entry() {
	if limitG12jR() > 10 {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG12jR_Entry() }
