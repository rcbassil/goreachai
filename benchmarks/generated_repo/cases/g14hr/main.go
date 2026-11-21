package main

import (
	"github.com/tidwall/gjson"
	"os"
)

func CaseG14hR_Entry() {
	if len(os.Args) > 0 {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG14hR_Entry() }
