package main

import (
	"golang.org/x/text/unicode/norm"
	"net/http"
	"net/http/httptest"
)

func CaseG18cU_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = norm.NFC.String("x")
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/b", nil))
}

func main() { CaseG18cU_Entry() }
