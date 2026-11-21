package main

import (
	"github.com/microcosm-cc/bluemonday"
	"net/http"
	"net/http/httptest"
)

func CaseG18iR_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = bluemonday.UGCPolicy()
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/a", nil))
}

func main() { CaseG18iR_Entry() }
