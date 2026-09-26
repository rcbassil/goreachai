package main

import (
	"fmt"

	"github.com/gin-gonic/gin"
)

func main() {
	fmt.Println("Application starting...")
	// We instantiate the engine, but NEVER execute the vulnerable route/handler
	_ = gin.New()
}

// Dead code function containing the call path
func UnusedVulnerableHandler() {
	r := gin.Default()
	r.GET("/ping", func(c *gin.Context) {
		c.JSON(200, gin.H{"message": "pong"})
	})
}
