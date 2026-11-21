package main

import (
	"github.com/tidwall/gjson"
	"net/http"
	"net/http/httptest"
)

func CaseG18hR_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = gjson.Get("{}", "a")
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/a", nil))
}

func main() { CaseG18hR_Entry() }
