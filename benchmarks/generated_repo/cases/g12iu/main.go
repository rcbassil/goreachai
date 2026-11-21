package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func limitG12iU() int { return 5 }

func CaseG12iU_Entry() {
	if limitG12iU() > 10 {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG12iU_Entry() }
