package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/html"
	"golang.org/x/text/unicode/norm"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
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
// CASE 9: JSON/Config Driven Plugin Name Resolution (Both Static & LLM: REACHABLE)
// ============================================================================
func Case9_ConfigDrivenRoute() {
	r := gin.Default()
	r.GET("/case9", func(c *gin.Context) { c.String(200, "Case 9 Config Driven") })
}

// FP1: Compile-time constant guard
const EnableExperimentalGin = false

func CaseFP1_DisabledByConstant() {
	if EnableExperimentalGin {
		r := gin.Default()
		r.GET("/fp1", func(c *gin.Context) { c.String(200, "FP1") })
	}
}

// FP2: Impossible error condition
func CaseFP2_ImpossibleError() {
	var buf bytes.Buffer
	_, err := buf.WriteString("hello") // Guaranteed err == nil

	if err != nil {
		r := gin.Default()
		r.GET("/fp2", func(c *gin.Context) { c.String(200, "FP2") })
	}
}

// FP3: Unused interface method
type Service interface {
	ActiveMethod()
	UnusedMethod()
}

type MyService struct{}

func (m MyService) ActiveMethod() {
	fmt.Println("Running active method...")
}

func (m MyService) UnusedMethod() {
	r := gin.Default()
	r.GET("/fp3", func(c *gin.Context) { c.String(200, "FP3") })
}

// FP4: Defensive default branch
type Environment string

const (
	EnvProd Environment = "PROD"
	EnvDev  Environment = "DEV"
)

func CaseFP4_DefensiveDefault(env Environment) {
	switch env {
	case EnvProd:
		fmt.Println("Prod mode")
	case EnvDev:
		fmt.Println("Dev mode")
	default:
		r := gin.Default()
		r.GET("/fp4", func(c *gin.Context) { c.String(200, "FP4") })
	}
}

// FP5: Non-production environment guard
func CaseFP5_TestEnvGuard() {
	if os.Getenv("APP_ENV") == "local_integration_test_only" {
		r := gin.Default()
		r.GET("/fp5", func(c *gin.Context) { c.String(200, "FP5") })
	}
}

func alwaysFalse() bool {
	return 10 > 100 // Deterministically false
}

func CaseFP6_ShortCircuitGuard() {
	// Static SSA links CaseFP6 -> gin.Default because it's inside the condition expression
	if alwaysFalse() && gin.Default() != nil {
		fmt.Println("This branch will never execute")
	}
}

func CaseFP7_EmptySliceLoop() {
	var items []string // Empty slice, len(items) == 0

	for _, item := range items { // Loop body is dead code
		if item == "trigger" {
			r := gin.Default()
			r.GET("/fp7", func(c *gin.Context) { c.String(200, "Unreachable loop") })
		}
	}
}

func CaseFP8_UnregisteredDefer() {
	shouldExitEarly := true

	if shouldExitEarly {
		return // Function exits right here
	}

	// Static tools extract this defer and link it to the function exit
	defer func() {
		r := gin.Default()
		r.GET("/fp8", func(c *gin.Context) { c.String(200, "Unregistered defer") })
	}()
}

// FP9-FP12 mirror FP1-FP8, but each calls a real vulnerable symbol from a different
// package instead of gin, to check that the hybrid approach isn't specific to one
// dependency. Every guard here is the same "if <false constant>" idiom as FP1, since
// the point of these four is package diversity, not guard-idiom diversity.

// FP9: golang.org/x/net/html - GO-2023-1988 (improper rendering of text nodes in Render)
const EnableExperimentalHTMLRender = false

func CaseFP9_HTMLRenderGuard() {
	if EnableExperimentalHTMLRender {
		node := &html.Node{Type: html.TextNode, Data: "unreachable"}
		var buf bytes.Buffer
		_ = html.Render(&buf, node)
	}
}

// FP10: golang.org/x/crypto/ssh - GO-2026-6355 (DoS on deadlocked established channel in Dial)
const EnableExperimentalSSHDial = false

func CaseFP10_SSHDialGuard() {
	if EnableExperimentalSSHDial {
		config := &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()}
		_, _ = ssh.Dial("tcp", "localhost:22", config)
	}
}

// FP11: golang.org/x/text/unicode/norm - GO-2026-5970 (infinite loop on invalid input in Form.String)
const EnableExperimentalNormalization = false

func CaseFP11_NormGuard() {
	if EnableExperimentalNormalization {
		_ = norm.NFC.String("unreachable")
	}
}

// FP12: google.golang.org/protobuf/encoding/protojson - GO-2024-2611 (infinite loop in Unmarshal)
const EnableExperimentalProtoJSON = false

func CaseFP12_ProtoJSONGuard() {
	if EnableExperimentalProtoJSON {
		msg := &structpb.Struct{}
		_ = protojson.Unmarshal([]byte(`{}`), msg)
	}
}

// ============================================================================
// FALSE NEGATIVE CASES (govulncheck: UNREACHABLE | Ground Truth: REACHABLE)
// ============================================================================

type SecurityHandler struct{}

func (h *SecurityHandler) ExecuteVulnerablePath() {
	// Vulnerable call invoked via reflection
	r := gin.Default()
	r.GET("/fn1", func(c *gin.Context) { c.String(200, "FN1 Executed") })
}

// FN1: Dynamic Dispatch via Reflection
func CaseFN1_ReflectionDispatch() {
	handler := &SecurityHandler{}
	// govulncheck breaks the static call graph edge here
	method := reflect.ValueOf(handler).MethodByName("ExecuteVulnerablePath")
	if method.IsValid() {
		method.Call(nil)
	}
}

type VulnerableRunner interface {
	Run()
}

type GinService struct{}

func (g GinService) Run() {
	r := gin.Default()
	r.GET("/fn2", func(c *gin.Context) { c.String(200, "FN2 Executed") })
}

func CaseFN2_GenericCollectionInterface() {
	// Item stored as untyped `any`
	var services []any
	services = append(services, GinService{})

	for _, s := range services {
		// govulncheck loses the link between `any` -> `VulnerableRunner` interface dispatch
		if runner, ok := s.(VulnerableRunner); ok {
			runner.Run()
		}
	}
}

var globalRegistry = make(map[string]func())

// Go automatically executes init() before main()
func init() {
	globalRegistry["/init-route"] = func() {
		r := gin.Default()
		r.GET("/fn3", func(c *gin.Context) { c.String(200, "FN3 Executed") })
	}
}

func CaseFN3_GlobalInitSideEffect() {
	// main() calls globalRegistry, which was populated by init()
	if handler, ok := globalRegistry["/init-route"]; ok {
		handler()
	}
}

type FactoryFunc func()

func getFactory(mode string) FactoryFunc {
	switch mode {
	case "web":
		return func() {
			r := gin.Default()
			r.GET("/fn4", func(c *gin.Context) { c.String(200, "FN4 Executed") })
		}
	default:
		return func() {}
	}
}

func CaseFN4_FactoryStringDispatch() {
	mode := "web"
	// Static tools struggle to connect string value "web" -> specific closure returned
	factory := getFactory(mode)
	factory()
}

// FN5-FN8 mirror FN1-FN4's indirection techniques (reflection, interface dispatch over
// []any, an init()-populated map, string-dispatched factory), but each genuinely calls
// one of FP9-FP12's real vulnerable symbols instead of gin.Default()/r.GET(). Unlike
// FN1-FN4, govulncheck actually tracks these symbols, so these are checkable: if
// govulncheck's call graph doesn't trace through to them, that is a real false negative
// on an advisory it otherwise would have flagged, not just a gap in this benchmark's own
// extractor.

// FN5: golang.org/x/net/html.Render (GO-2023-1988), reached via reflect.Value.Call on
// the package-level function itself, not a method - reflect.ValueOf(html.Render) has no
// static call instruction naming html.Render for a call graph to follow.
func CaseFN5_HTMLRenderViaReflection() {
	var buf bytes.Buffer
	node := &html.Node{Type: html.TextNode, Data: "reachable"}
	fn := reflect.ValueOf(html.Render)
	fn.Call([]reflect.Value{reflect.ValueOf(&buf), reflect.ValueOf(node)})
}

// FN6: golang.org/x/crypto/ssh.Dial (advisories tracked under golang.org/x/crypto),
// reached through an interface stored in a []any, same pattern as FN2. Dials a closed
// loopback port so the connection is refused immediately rather than hanging.
type SSHDialer interface {
	DialUnreachableHost()
}

type RealSSHDialer struct{}

func (RealSSHDialer) DialUnreachableHost() {
	config := &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()}
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", config) // port 1 (tcpmux): refused instantly
}

func CaseFN6_SSHDialViaInterface() {
	var dialers []any
	dialers = append(dialers, RealSSHDialer{})

	for _, d := range dialers {
		if dialer, ok := d.(SSHDialer); ok {
			dialer.DialUnreachableHost()
		}
	}
}

// FN7: golang.org/x/text/unicode/norm.NFC.String (GO-2026-5970), reached through an
// init()-populated global map, same pattern as FN3.
var globalNormalizers = make(map[string]func(string) string)

func init() {
	globalNormalizers["nfc"] = func(s string) string {
		return norm.NFC.String(s)
	}
}

func CaseFN7_NormViaInitMap() {
	if normalize, ok := globalNormalizers["nfc"]; ok {
		normalize("reachable")
	}
}

// FN8: google.golang.org/protobuf/encoding/protojson.Unmarshal (GO-2024-2611), reached
// through a string-dispatched factory closure, same pattern as FN4.
func getProtoJSONFactory(mode string) func() {
	switch mode {
	case "json":
		return func() {
			msg := &structpb.Struct{}
			_ = protojson.Unmarshal([]byte(`{}`), msg)
		}
	default:
		return func() {}
	}
}

func CaseFN8_ProtoJSONViaFactory() {
	mode := "json"
	factory := getProtoJSONFactory(mode)
	factory()
}

type Middleware func(next func()) func()

func AuditMiddleware(next func()) func() {
	return func() {
		// Wrapper logic
		next()
	}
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

	var s Service = MyService{}
	s.ActiveMethod() // Only ActiveMethod called, UnusedMethod remains uncalled

	fmt.Println("=== Running False Negative Test Cases ===")

	CaseFN1_ReflectionDispatch()
	CaseFN2_GenericCollectionInterface()
	CaseFN3_GlobalInitSideEffect()
	CaseFN4_FactoryStringDispatch()

	CaseFN5_HTMLRenderViaReflection()

	CaseFN6_SSHDialViaInterface()

	CaseFN7_NormViaInitMap()

	CaseFN8_ProtoJSONViaFactory()

	fmt.Println("=== Running False Positive Test Cases ===")

	CaseFP1_DisabledByConstant()

	CaseFP2_ImpossibleError()

	CaseFP4_DefensiveDefault(EnvProd) // Explicitly handled enum value passed

	CaseFP5_TestEnvGuard()

	CaseFP6_ShortCircuitGuard()

	CaseFP7_EmptySliceLoop()

	CaseFP8_UnregisteredDefer()

	CaseFP9_HTMLRenderGuard()

	CaseFP10_SSHDialGuard()

	CaseFP11_NormGuard()

	CaseFP12_ProtoJSONGuard()
}
