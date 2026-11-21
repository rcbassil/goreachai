package main

import (
	"github.com/buger/jsonparser"
)

func limitG12fR() int { return 20 }

func CaseG12fR_Entry() {
	if limitG12fR() > 10 {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG12fR_Entry() }
