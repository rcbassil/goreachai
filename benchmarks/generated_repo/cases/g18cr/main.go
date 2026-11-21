package main

import (
	"golang.org/x/text/unicode/norm"
	"net/http"
	"net/http/httptest"
)

func CaseG18cR_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = norm.NFC.String("x")
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/a", nil))
}

func main() { CaseG18cR_Entry() }
