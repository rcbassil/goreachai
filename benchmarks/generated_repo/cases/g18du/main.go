package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"net/http"
	"net/http/httptest"
)

func CaseG18dU_Entry() {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	})
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/b", nil))
}

func main() { CaseG18dU_Entry() }
