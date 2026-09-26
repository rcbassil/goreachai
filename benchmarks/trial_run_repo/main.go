package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"

	"github.com/gin-gonic/gin"
)

// ============================================================================
// CASE 1: Standard Direct Call (Both Static & LLM Detect: REACHABLE)
// ============================================================================
func Case1_DirectCall() {
	r := gin.Default()
	r.GET("/case1", func(c *gin.Context) { c.String(200, "Case 1") })
}

// ============================================================================
// CASE 2: Unreferenced Dead Code (Both Static & LLM Detect: UNREACHABLE)
// ============================================================================
func Case2_DeadCode() {
	r := gin.Default()
	r.GET("/case2", func(c *gin.Context) { c.String(200, "Case 2 Dead") })
}

// ============================================================================
// CASE 3: Dynamic Reflection Invocation (Static: UNREACHABLE | LLM: REACHABLE)
// ============================================================================
func Case3_ReflectionCall() {
	r := gin.Default()
	r.GET("/case3", func(c *gin.Context) { c.String(200, "Case 3 Reflection") })
}

// ============================================================================
// CASE 4: String-based Function Dispatcher Map (Static: UNREACHABLE | LLM: REACHABLE)
// ============================================================================
func Case4_MapDispatch() {
	r := gin.Default()
	r.GET("/case4", func(c *gin.Context) { c.String(200, "Case 4 Map") })
}

// ============================================================================
// CASE 5: Dead Function in Map (Never Called Key) (Both: UNREACHABLE)
// ============================================================================
func Case5_UnusedMapKey() {
	r := gin.Default()
	r.GET("/case5", func(c *gin.Context) { c.String(200, "Case 5 Dead Key") })
}

// ============================================================================
// CASE 6: Interface Dynamic Method Dispatch (Static: UNREACHABLE | LLM: REACHABLE)
// ============================================================================
type RouteRegistrar interface {
	Register()
}

type DynamicRouter struct{}

func (d DynamicRouter) Register() {
	r := gin.Default()
	r.GET("/case6", func(c *gin.Context) { c.String(200, "Case 6 Interface") })
}

// ============================================================================
// CASE 7: Feature Flag / Environment Variable Guard (Static: REACHABLE | LLM: REASONED)
// Static SSA assumes `os.Getenv` can return true and marks it reachable.
// LLM can analyze if the flag is logically reachable in target production profile.
// ============================================================================
func Case7_EnvFeatureFlag() {
	if os.Getenv("ENABLE_EXPERIMENTAL_GIN") == "true" {
		r := gin.Default()
		r.GET("/case7", func(c *gin.Context) { c.String(200, "Case 7 Feature Flag") })
	}
}

// ============================================================================
// CASE 8: HTTP Handler Registration via standard net/http (Static: UNREACHABLE | LLM: REACHABLE)
// ============================================================================
func Case8_HttpHandlerWrapper(w http.ResponseWriter, req *http.Request) {
	r := gin.Default()
	r.GET("/case8", func(c *gin.Context) { c.String(200, "Case 8 HTTP Wrapper") })
}

// ============================================================================
// CASE 9: JSON/Config Driven Plugin Name Resolution (Static: UNREACHABLE | LLM: REACHABLE)
// ============================================================================
func Case9_ConfigDrivenRoute() {
	r := gin.Default()
	r.GET("/case9", func(c *gin.Context) { c.String(200, "Case 9 Config Driven") })
}

// ============================================================================
// CASE 10: init() Auto-Registration Pattern (Both Static & LLM: REACHABLE)
// Go automatically calls init() before main execution.
// ============================================================================
func init() {
	// Case 10 runs automatically on startup
	r := gin.Default()
	r.GET("/case10", func(c *gin.Context) { c.String(200, "Case 10 init()") })
}

// ============================================================================
// MAIN EXECUTION PATHS
// ============================================================================
func main() {
	fmt.Println("Running Reachability Test Suite...")

	// 1. Direct Call
	Case1_DirectCall()

	// 2. Case2_DeadCode is NOT called anywhere.

	// 3. Reflection Call
	refFn := reflect.ValueOf(Case3_ReflectionCall)
	refFn.Call(nil)

	// 4. Map Dispatch
	routes := map[string]func(){
		"case4": Case4_MapDispatch,
		"case5": Case5_UnusedMapKey,
	}
	activeRoute := "case4"
	routes[activeRoute]() // Only calls case4

	// 6. Interface Dispatch
	var registrar RouteRegistrar = DynamicRouter{}
	registrar.Register()

	// 7. Environment Guard
	Case7_EnvFeatureFlag()

	// 8. Registered as Standard HTTP Handler
	http.HandleFunc("/api", Case8_HttpHandlerWrapper)

	// 9. Config JSON Unmarshal Dispatch
	configJSON := `{"active_module": "case9"}`
	var cfg struct {
		ActiveModule string `json:"active_module"`
	}
	_ = json.Unmarshal([]byte(configJSON), &cfg)

	if cfg.ActiveModule == "case9" {
		Case9_ConfigDrivenRoute()
	}
}
