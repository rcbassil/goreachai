package main

import (
	"github.com/buger/jsonparser"
	"os"
)

func CaseG14fU_Entry() {
	if len(os.Args) > 5 {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG14fU_Entry() }
