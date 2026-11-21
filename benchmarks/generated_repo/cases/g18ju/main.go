package main

import (
	jose "github.com/go-jose/go-jose/v3"
	"net/http"
	"net/http/httptest"
)

func CaseG18jU_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_, _ = jose.ParseSigned("a.b.c")
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/b", nil))
}

func main() { CaseG18jU_Entry() }
