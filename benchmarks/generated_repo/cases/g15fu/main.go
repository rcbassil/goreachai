package main

import (
	"github.com/buger/jsonparser"
	"os"
)

func CaseG15fU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15fU") != "" {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG15fU_Entry() }
