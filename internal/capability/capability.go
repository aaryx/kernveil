// Package capability defines KERNVEIL's explicit MCP capability firewall matrix.
//
// Only capabilities the gateway can safely mediate are advertised as supported.
// Everything else is denied by default. Capability negotiation never grants authority:
// the policy engine still evaluates every protected action independently.
package capability

// Direction is the protocol direction of a message.
type Direction string

const (
	// DirClientToServer is a client request forwarded to the upstream server.
	DirClientToServer Direction = "CLIENT_TO_SERVER"
	// DirServerToClient is a server-initiated request or notification toward the client.
	DirServerToClient Direction = "SERVER_TO_CLIENT"
	// DirClientNotification is a client notification.
	DirClientNotification Direction = "CLIENT_NOTIFICATION"
	// DirServerNotification is an upstream server notification.
	DirServerNotification Direction = "SERVER_NOTIFICATION"
)

// Support is the enforcement stance for a capability.
type Support string

const (
	// SupportedMediated means the gateway mediates the operation with authorization,
	// audit, and correlation.
	SupportedMediated Support = "SUPPORTED_MEDIATED"
	// SupportedObserved means the gateway forwards only an allowlisted notification
	// after recording it; it never becomes an authorization signal.
	SupportedObserved Support = "SUPPORTED_OBSERVED"
	// SupportedLifecycle means the operation is required for valid session lifecycle
	// handling and is handled without action authorization.
	SupportedLifecycle Support = "SUPPORTED_LIFECYCLE"
	// DeniedDefault means the capability is outside the supported set and fails closed.
	DeniedDefault Support = "DENIED_DEFAULT"
	// IgnoredSafe means the message is dropped without effect and without response.
	IgnoredSafe Support = "IGNORED_SAFE"
)

// Entry describes one capability row of the supported matrix.
type Entry struct {
	Method        string    `json:"method"`
	Direction     Direction `json:"direction"`
	Support       Support   `json:"support"`
	Authorization string    `json:"authorization_requirement"`
	Failure       string    `json:"failure_behavior"`
	Note          string    `json:"note,omitempty"`
}

// Matrix returns the explicit capability matrix for a protocol revision.
// The same conservative set applies to every revision KERNVEIL accepts; revisions only
// change negotiated version strings, never the enforced capability boundary.
func Matrix(protocolVersion string) []Entry {
	return []Entry{
		{Method: "initialize", Direction: DirClientToServer, Support: SupportedLifecycle,
			Authorization: "protocol version allowlist; no tool authorization",
			Failure:       "-32602 invalid params / -32600 invalid lifecycle"},
		{Method: "ping", Direction: DirClientToServer, Support: SupportedLifecycle,
			Authorization: "session must be initialized", Failure: "-32600 invalid request"},
		{Method: "tools/list", Direction: DirClientToServer, Support: SupportedMediated,
			Authorization: "ready session; discovery is not authorization",
			Failure:       "-32600 invalid request when not ready"},
		{Method: "tools/call", Direction: DirClientToServer, Support: SupportedMediated,
			Authorization: "catalog fingerprint + trust state + argument schema + deterministic policy",
			Failure:       "-32003 policy denial / -32602 invalid params / -32603 audit failure"},
		{Method: "notifications/initialized", Direction: DirClientNotification, Support: SupportedLifecycle,
			Authorization: "must follow a successful initialize", Failure: "dropped if out of order"},
		{Method: "notifications/cancelled", Direction: DirClientNotification, Support: SupportedLifecycle,
			Authorization: "matches an in-flight request", Failure: "no response ever emitted"},
		{Method: "notifications/tools/list_changed", Direction: DirServerNotification, Support: SupportedObserved,
			Authorization: "notification only; never grants trust", Failure: "forwarded and audited"},
		{Method: "resources/list", Direction: DirClientToServer, Support: DeniedDefault,
			Authorization: "outside supported capability set", Failure: "-32601 method not found"},
		{Method: "resources/read", Direction: DirClientToServer, Support: DeniedDefault,
			Authorization: "outside supported capability set", Failure: "-32601 method not found"},
		{Method: "resources/subscribe", Direction: DirClientToServer, Support: DeniedDefault,
			Authorization: "outside supported capability set", Failure: "-32601 method not found"},
		{Method: "prompts/list", Direction: DirClientToServer, Support: DeniedDefault,
			Authorization: "outside supported capability set", Failure: "-32601 method not found"},
		{Method: "prompts/get", Direction: DirClientToServer, Support: DeniedDefault,
			Authorization: "outside supported capability set", Failure: "-32601 method not found"},
		{Method: "sampling/createMessage", Direction: DirServerToClient, Support: DeniedDefault,
			Authorization: "server-initiated requests are denied", Failure: "JSON-RPC error returned upstream"},
		{Method: "elicitation/create", Direction: DirServerToClient, Support: DeniedDefault,
			Authorization: "server-initiated requests are denied", Failure: "JSON-RPC error returned upstream"},
		{Method: "roots/list", Direction: DirServerToClient, Support: DeniedDefault,
			Authorization: "server-initiated requests are denied", Failure: "JSON-RPC error returned upstream"},
		{Method: "completion/complete", Direction: DirClientToServer, Support: DeniedDefault,
			Authorization: "outside supported capability set", Failure: "-32601 method not found"},
	}
}

// Lookup finds the matrix row for a method and direction.
func Lookup(protocolVersion, method string, dir Direction) (Entry, bool) {
	for _, e := range Matrix(protocolVersion) {
		if e.Method == method && e.Direction == dir {
			return e, true
		}
	}
	return Entry{}, false
}

// IsDenied reports whether a method is outside the supported capability set.
// Unknown methods are denied: default-deny applies to capabilities too.
func IsDenied(protocolVersion, method string, dir Direction) bool {
	e, ok := Lookup(protocolVersion, method, dir)
	if !ok {
		return true
	}
	return e.Support == DeniedDefault
}
