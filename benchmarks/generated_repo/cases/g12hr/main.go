package main

import (
	"github.com/tidwall/gjson"
)

func limitG12hR() int { return 20 }

func CaseG12hR_Entry() {
	if limitG12hR() > 10 {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG12hR_Entry() }
