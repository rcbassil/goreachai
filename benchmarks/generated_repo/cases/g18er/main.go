package main

import (
	"gopkg.in/yaml.v2"
	"net/http"
	"net/http/httptest"
)

func CaseG18eR_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/a", nil))
}

func main() { CaseG18eR_Entry() }
