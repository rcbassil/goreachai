package main

import (
	"github.com/buger/jsonparser"
	"net/http"
	"net/http/httptest"
)

func CaseG18fU_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/b", nil))
}

func main() { CaseG18fU_Entry() }
