package main

import (
	"gopkg.in/yaml.v2"
	"net/http"
	"net/http/httptest"
)

func CaseG18eU_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/b", nil))
}

func main() { CaseG18eU_Entry() }
