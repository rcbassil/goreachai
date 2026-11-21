package main

import (
	"github.com/buger/jsonparser"
)

func limitG12fU() int { return 5 }

func CaseG12fU_Entry() {
	if limitG12fU() > 10 {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG12fU_Entry() }
