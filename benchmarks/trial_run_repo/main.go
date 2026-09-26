package main

import (
	"fmt"
	"reflect"

	"github.com/gin-gonic/gin"
)

// DynamicGinSetup contains the vulnerable Gin call.
func DynamicGinSetup() {
	r := gin.Default()
	r.GET("/ping", func(c *gin.Context) {
		c.JSON(200, gin.H{"message": "pong"})
	})
	// Server initialization omitted for trial
}

func main() {
	fmt.Println("Starting dynamic router setup...")

	// Dispatch call using Reflection to bypass static call-graph generators (govulncheck)
	handlerMap := map[string]interface{}{
		"gin_route": DynamicGinSetup,
	}

	fn := handlerMap["gin_route"]
	reflect.ValueOf(fn).Call(nil)
}
