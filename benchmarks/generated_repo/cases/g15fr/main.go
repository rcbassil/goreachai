package main

import (
	"github.com/buger/jsonparser"
	"os"
)

func CaseG15fR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15fR") == "" {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG15fR_Entry() }
