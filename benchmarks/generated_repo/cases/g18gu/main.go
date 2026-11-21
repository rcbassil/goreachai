package main

import (
	"github.com/golang-jwt/jwt/v4"
	"net/http"
	"net/http/httptest"
)

func CaseG18gU_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_, _ = jwt.Parse("a.b.c", nil)
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/b", nil))
}

func main() { CaseG18gU_Entry() }
