package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"net/http"
	"net/http/httptest"
)

func CaseE21_ProtoPath() {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func main() { CaseE21_ProtoPath() }
