package main

import (
	"github.com/tidwall/gjson"
	"os"
)

func CaseG14hU_Entry() {
	if len(os.Args) > 5 {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG14hU_Entry() }
