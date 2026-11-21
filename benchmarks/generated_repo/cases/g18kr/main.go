package main

import (
	"golang.org/x/net/idna"
	"net/http"
	"net/http/httptest"
)

func CaseG18kR_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_, _ = idna.ToASCII("example.com")
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/a", nil))
}

func main() { CaseG18kR_Entry() }
