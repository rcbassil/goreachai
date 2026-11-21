package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func limitG12iR() int { return 20 }

func CaseG12iR_Entry() {
	if limitG12iR() > 10 {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG12iR_Entry() }
