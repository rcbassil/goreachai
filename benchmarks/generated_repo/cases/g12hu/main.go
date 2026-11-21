package main

import (
	"github.com/tidwall/gjson"
)

func limitG12hU() int { return 5 }

func CaseG12hU_Entry() {
	if limitG12hU() > 10 {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG12hU_Entry() }
