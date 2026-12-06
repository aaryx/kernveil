// Package gateway implements the KERNVEIL stdio MCP security mediator.
//
// Mediation stages: bounded framing, strict JSON-RPC parsing, session lifecycle
// validation, capability firewall, configured server identity, bounded catalog
// resolution, versioned fingerprinting, tool trust resolution, structured argument
// schema validation, deterministic policy evaluation, mandatory durable audit, and
// authorized upstream dispatch with response correlation.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capability"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/catalog"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/policy"
	"github.com/aaryx/kernveil/internal/protocol"
	"github.com/aaryx/kernveil/internal/schema"
	"github.com/aaryx/kernveil/internal/tooltrust"
)

// AuditSink records mandatory pre-dispatch and outcome audit events.
type AuditSink interface {
	Append(ctx context.Context, ev audit.EventInput) (audit.Record, error)
}

// UpstreamEndpoint abstracts an upstream stdio MCP server connection for mediation and testing.
type UpstreamEndpoint interface {
	Reader() io.Reader
	Writer() io.Writer
	Close() error
}

// PipeEndpoint adapts an io.ReadCloser / io.WriteCloser pair to UpstreamEndpoint.
type PipeEndpoint struct {
	In      io.WriteCloser
	Out     io.ReadCloser
	CloseFn func() error
}

// Reader returns the upstream stdout stream.
func (p *PipeEndpoint) Reader() io.Reader { return p.Out }

// Writer returns the upstream stdin stream.
func (p *PipeEndpoint) Writer() io.Writer { return p.In }

// Close closes both directions and the optional close hook.
func (p *PipeEndpoint) Close() error {
	var errs []error
	if p.In != nil {
		errs = append(errs, p.In.Close())
	}
	if p.Out != nil {
		errs = append(errs, p.Out.Close())
	}
	if p.CloseFn != nil {
		errs = append(errs, p.CloseFn())
	}
	return errors.Join(errs...)
}

// AuthorizationRecord binds an allow decision to the exact operation that may be dispatched.
type AuthorizationRecord struct {
	SessionID         string                 `json:"session_id"`
	RequestID         string                 `json:"request_id"`
	ServerID          string                 `json:"server_id"`
	ToolName          string                 `json:"tool_name"`
	Operation         string                 `json:"operation"`
	ToolFingerprint   string                 `json:"tool_fingerprint,omitempty"`
	CatalogGeneration uint64                 `json:"catalog_generation,omitempty"`
	TrustState        string                 `json:"trust_state,omitempty"`
	PolicyVersion     string                 `json:"policy_version"`
	ArgumentDigest    string                 `json:"argument_digest,omitempty"`
	ReasonCode        string                 `json:"reason_code"`
	KeyID             string                 `json:"key_id,omitempty"`
	CapabilityID      string                 `json:"capability_id,omitempty"`
	ApprovalID        string                 `json:"approval_id,omitempty"`
	ActionDigest      string                 `json:"action_digest,omitempty"`
	ClaimReceipt      *approval.ClaimReceipt `json:"-"`
}

type internalResult struct {
	msg *protocol.Message
	err error
}

type pendingRequest struct {
	clientID      json.RawMessage
	clientIDKey   string
	method        string
	serverID      string
	toolName      string
	decision      policy.Decision
	auth          *AuthorizationRecord
	timer         *time.Timer
	cancel        context.CancelFunc
	isToolCall    bool
	completedOnce sync.Once

	internal bool
	respCh   chan internalResult
}

// Gateway mediates MCP JSON-RPC 2.0 stdio frames between client and upstream server.
type Gateway struct {
	cfg         *config.Config
	engine      *policy.Engine
	registry    *identity.Registry
	audit       AuditSink
	clientIn    io.Reader
	clientMu    sync.Mutex
	clientOut   io.Writer
	diagOut     io.Writer
	upstream    UpstreamEndpoint
	upOutCh     chan []byte
	upOutClosed atomic.Bool

	cat      *catalog.Store
	trust    *tooltrust.Store
	trustErr error

	authSvc   *authorization.Service
	principal string

	sessionID string
	stateMu   sync.Mutex
	state     string
	initReqID string
	protoVer  string

	inflightSem  chan struct{}
	pendingMu    sync.Mutex
	byClientID   map[string]*pendingRequest
	byUpstreamID map[string]*pendingRequest
	nextUpID     atomic.Uint64
	bgWG         sync.WaitGroup
	driftMu      sync.Mutex
	driftedTools map[identity.ToolID]bool
}

// New constructs a Gateway wired with validated config, policy engine, identity registry, and audit sink.
func New(cfg *config.Config, engine *policy.Engine, auditSink AuditSink, clientIn io.Reader, clientOut, diagOut io.Writer, upstream UpstreamEndpoint) (*Gateway, error) {
	if cfg == nil || engine == nil || auditSink == nil || clientIn == nil || clientOut == nil || upstream == nil {
		return nil, errors.New("gateway dependencies must be non-nil")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if diagOut == nil {
		diagOut = io.Discard
	}
	bufSize := cfg.Gateway.MaxInFlightRequests * 2
	if bufSize < 32 {
		bufSize = 32
	}

	trustStore, trustErr := tooltrust.Open(cfg.Trust.Path)

	catStore := catalog.NewStore(catalog.Limits{
		MaxTools:            cfg.Catalog.MaxTools,
		MaxSchemaBytes:      cfg.Catalog.MaxSchemaBytes,
		MaxDescriptionBytes: cfg.Catalog.MaxDescriptionBytes,
		MaxTotalBytes:       cfg.Catalog.MaxTotalBytes,
		MaxPages:            cfg.Catalog.MaxPages,
	})

	g := &Gateway{
		cfg:          cfg,
		engine:       engine,
		registry:     identity.NewRegistry(),
		audit:        auditSink,
		clientIn:     clientIn,
		clientOut:    clientOut,
		diagOut:      diagOut,
		upstream:     upstream,
		upOutCh:      make(chan []byte, bufSize),
		cat:          catStore,
		trust:        trustStore,
		trustErr:     trustErr,
		sessionID:    newSessionID(),
		state:        protocol.StateCreated,
		inflightSem:  make(chan struct{}, cfg.Gateway.MaxInFlightRequests),
		byClientID:   make(map[string]*pendingRequest),
		byUpstreamID: make(map[string]*pendingRequest),
		driftedTools: make(map[identity.ToolID]bool),
	}
	if trustErr != nil {
		g.logDiag("tool trust store is unavailable; all trust-required calls will fail closed: %v", trustErr)
	}
	return g, nil
}

// SessionID returns the unique gateway session identifier.
func (g *Gateway) SessionID() string { return g.sessionID }

// SetSessionID overrides the gateway session identifier with a supervisor-minted
// Mission 04 cryptographic SessionIdentity ID before Run starts.
func (g *Gateway) SetSessionID(id string) {
	if strings.TrimSpace(id) != "" {
		g.sessionID = strings.TrimSpace(id)
	}
}

// SetAuthorization attaches Mission 04 cryptographic session, capability, and
// human-approval verification to the gateway.
func (g *Gateway) SetAuthorization(svc *authorization.Service, principal string) {
	g.authSvc = svc
	if strings.TrimSpace(principal) != "" {
		g.principal = strings.TrimSpace(principal)
	}
}

// State returns the current MCP session lifecycle state.
func (g *Gateway) State() string { return g.getState() }

// CatalogSnapshot returns the current immutable catalog snapshot.
func (g *Gateway) CatalogSnapshot() catalog.Snapshot { return g.cat.Snapshot() }

// TrustState resolves the trust state for a discovered tool fingerprint.
func (g *Gateway) TrustState(toolName, fingerprint string) (tooltrust.State, tooltrust.Record) {
	if g.trustErr != nil {
		return tooltrust.StateUnavailable, tooltrust.Record{}
	}
	return g.trust.Evaluate(g.cfg.Gateway.ServerID, toolName, fingerprint)
}

// Run mediates client and upstream traffic until EOF, upstream exit, or context cancellation.
func (g *Gateway) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var upstreamWG sync.WaitGroup
	errCh := make(chan error, 3)

	upstreamWG.Add(1)
	go func() {
		defer upstreamWG.Done()
		err := g.writeUpstreamLoop(runCtx)
		if err != nil && !errors.Is(err, context.Canceled) {
			cancel()
		}
		errCh <- err
	}()

	go func() {
		err := g.readClientLoop(runCtx)
		cancel()
		errCh <- err
	}()

	upstreamWG.Add(1)
	go func() {
		defer upstreamWG.Done()
		err := g.readUpstreamLoop(runCtx)
		cancel()
		errCh <- err
	}()

	<-runCtx.Done()
	g.transitionTo(protocol.StateClosing)
	g.upOutClosed.Store(true)
	_ = g.upstream.Close()
	upstreamWG.Wait()
	g.failIncompleteRequests("gateway session terminated before upstream response")
	g.bgWG.Wait()

	g.transitionTo(protocol.StateClosed)

	var firstErr error
	for {
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) && firstErr == nil {
				firstErr = err
			}
		default:
			return firstErr
		}
	}
}

func (g *Gateway) readClientLoop(ctx context.Context) error {
	r := bufio.NewReaderSize(g.clientIn, 64*1024)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := protocol.ReadLineBounded(r, g.cfg.Gateway.MaxMessageBytes)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return io.EOF
			}
			if errors.Is(err, protocol.ErrFrameTooLarge) {
				g.logDiag("client frame exceeded max_message_bytes")
				g.transitionTo(protocol.StateFailed)
				return err
			}
			return err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		msg, err := protocol.ParseMessage(line, g.cfg.Gateway.MaxMessageBytes, g.cfg.Gateway.MaxJSONDepth)
		if err != nil {
			g.logDiag("malformed client frame: %v", err)
			resp, _ := protocol.NewErrorResponse(json.RawMessage("null"), protocol.ErrCodeParseError, "malformed JSON-RPC frame", nil)
			if resp != nil {
				_ = g.writeClient(resp)
			}
			continue
		}
		if err := g.handleClientMessage(ctx, msg); err != nil {
			return err
		}
	}
}

func (g *Gateway) handleClientMessage(ctx context.Context, msg *protocol.Message) error {
	if msg.IsResponse() {
		// Clients must not send responses: server-initiated requests are denied upstream.
		g.logDiag("dropped unexpected client response frame")
		return nil
	}
	if msg.IsNotification() {
		return g.handleClientNotification(ctx, msg)
	}
	if !msg.IsRequest() {
		return nil
	}

	state := g.getState()

	// Lifecycle methods are handled before the capability firewall because they are
	// required to establish a valid session.
	switch msg.Method {
	case "initialize":
		if state != protocol.StateCreated {
			return g.sendClientError(msg.ID, protocol.ErrCodeInvalidRequest, "initialize already started or completed")
		}
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(msg.Params) > 0 {
			if err := json.Unmarshal(msg.Params, &initParams); err != nil {
				return g.sendClientError(msg.ID, protocol.ErrCodeInvalidParams, "invalid initialize params")
			}
		}
		if initParams.ProtocolVersion == "" || !protocol.IsAllowedProtocolVersion(initParams.ProtocolVersion, g.cfg.Gateway.AllowedProtocolVersions) {
			return g.sendClientError(msg.ID, protocol.ErrCodeInvalidParams, fmt.Sprintf("unsupported MCP protocolVersion %q", initParams.ProtocolVersion))
		}
		if !g.transitionTo(protocol.StateInitializing) {
			return g.sendClientError(msg.ID, protocol.ErrCodeInvalidRequest, "invalid session transition")
		}
		g.stateMu.Lock()
		g.initReqID = msg.IDKey()
		g.protoVer = initParams.ProtocolVersion
		g.stateMu.Unlock()
		return g.forwardClientRequest(ctx, msg, nil)

	case "ping":
		if state != protocol.StateInitializing && state != protocol.StateInitialized && state != protocol.StateReady {
			return g.sendClientError(msg.ID, protocol.ErrCodeInvalidRequest, "session is not initialized")
		}
		return g.forwardClientRequest(ctx, msg, nil)

	case "tools/list":
		if state != protocol.StateReady {
			return g.sendClientError(msg.ID, protocol.ErrCodeInvalidRequest, "session is not initialized")
		}
		return g.forwardClientRequest(ctx, msg, nil)

	case "tools/call":
		if state != protocol.StateReady {
			return g.sendClientError(msg.ID, protocol.ErrCodeInvalidRequest, "session is not initialized")
		}
		return g.handleToolCall(ctx, msg)
	}

	// Capability firewall: everything outside the supported set fails closed.
	if state != protocol.StateReady {
		return g.sendClientError(msg.ID, protocol.ErrCodeInvalidRequest, "session is not initialized")
	}
	g.recordCapabilityRejection(ctx, msg)
	return g.sendClientError(msg.ID, protocol.ErrCodeMethodNotFound, fmt.Sprintf("unsupported or unauthorized MCP method %q", msg.Method))
}

func (g *Gateway) recordCapabilityRejection(ctx context.Context, msg *protocol.Message) {
	entry, known := capability.Lookup(g.protocolVersion(), msg.Method, capability.DirClientToServer)
	reason := "CAPABILITY_UNSUPPORTED"
	if known {
		reason = "CAPABILITY_DENIED_" + strings.ToUpper(string(entry.Support))
	}
	_, _ = g.audit.Append(ctx, audit.EventInput{
		SessionID:      g.sessionID,
		RequestID:      msg.IDKey(),
		ActionCategory: "mcp_capability",
		ServerID:       g.cfg.Gateway.ServerID,
		TargetIdentity: msg.Method,
		PolicyVersion:  g.cfg.PolicyVersion,
		Decision:       config.ActionDeny,
		ReasonCode:     reason,
		Outcome:        audit.OutcomeCapabilityRejected,
		Mode:           g.cfg.Mode,
	})
}

func (g *Gateway) handleClientNotification(ctx context.Context, msg *protocol.Message) error {
	switch msg.Method {
	case "notifications/initialized":
		if g.getState() == protocol.StateInitialized || g.getState() == protocol.StateInitializing {
			g.transitionTo(protocol.StateReady)
			return g.writeUpstream(msg)
		}
		return nil
	case "notifications/cancelled":
		var params struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if len(msg.Params) > 0 && json.Unmarshal(msg.Params, &params) == nil && len(bytes.TrimSpace(params.RequestID)) > 0 {
			tmp := protocol.Message{ID: params.RequestID}
			cKey := tmp.IDKey()
			upKey := g.cancelPendingByClientID(cKey)
			if upKey != "" {
				fwdParams, _ := json.Marshal(map[string]any{"requestId": upKey, "reason": "client_cancelled"})
				_ = g.writeUpstream(&protocol.Message{
					JSONRPC: protocol.JSONRPCVersion,
					Method:  "notifications/cancelled",
					Params:  fwdParams,
				})
			}
		}
		// Notifications NEVER emit a response.
		return nil
	default:
		// Unknown client notifications are ignored without being forwarded.
		return nil
	}
}

func (g *Gateway) handleToolCall(ctx context.Context, msg *protocol.Message) error {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      json.RawMessage `json:"_meta,omitempty"`
	}
	if len(bytes.TrimSpace(msg.Params)) == 0 {
		return g.sendClientError(msg.ID, protocol.ErrCodeInvalidParams, "tools/call requires params")
	}
	dec := json.NewDecoder(bytes.NewReader(msg.Params))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&params); err != nil || strings.TrimSpace(params.Name) == "" {
		return g.sendClientError(msg.ID, protocol.ErrCodeInvalidParams, "invalid tools/call params")
	}

	approvalID, capTok, sanitizedParams, metaErr := extractAndStripKernveilMeta(msg.Params, params.Meta)
	if metaErr != nil {
		return g.sendClientError(msg.ID, protocol.ErrCodeInvalidParams, "invalid _meta.kernveil payload: "+metaErr.Error())
	}
	fwdMsg := msg
	if sanitizedParams != nil {
		cp := *msg
		cp.Params = sanitizedParams
		fwdMsg = &cp
	}

	toolID := identity.ToolID{ServerID: g.cfg.Gateway.ServerID, Name: params.Name}

	// Session-scoped metadata drift gate (Mission 00 behavior, preserved).
	if g.cfg.Gateway.FailOnToolSchemaDrift && g.isToolDrifted(toolID) && !g.driftReapproved(toolID) {
		_, _ = g.audit.Append(ctx, audit.EventInput{
			SessionID:      g.sessionID,
			RequestID:      msg.IDKey(),
			ActionCategory: "mcp_tool_call",
			ServerID:       g.cfg.Gateway.ServerID,
			TargetIdentity: toolID.String(),
			PolicyVersion:  g.cfg.PolicyVersion,
			Decision:       config.ActionDeny,
			ReasonCode:     "TOOL_SCHEMA_DRIFT_DENIED",
			Outcome:        audit.OutcomeDenied,
			Mode:           g.cfg.Mode,
		})
		return g.sendClientError(msg.ID, protocol.ErrCodePolicyDenied, "tool schema drift detected; reauthorization required")
	}

	// Resolve the catalog entry and observed fingerprint. The versioned catalog
	// fingerprint is authoritative for trust binding; the session registry fingerprint is
	// only a fallback for calls made without a completed discovery.
	snap := g.cat.Snapshot()
	if snap.Stale && g.cfg.Mode != config.ModeMonitor {
		_, _ = g.audit.Append(ctx, audit.EventInput{
			SessionID: g.sessionID, RequestID: msg.IDKey(), ActionCategory: "mcp_tool_call",
			ServerID: g.cfg.Gateway.ServerID, TargetIdentity: toolID.String(),
			PolicyVersion: g.cfg.PolicyVersion, Decision: config.ActionDeny,
			ReasonCode: "CATALOG_STALE", Outcome: audit.OutcomeCatalogIncomplete, Mode: g.cfg.Mode,
			CatalogGeneration: snap.Generation,
			Metadata:          map[string]any{"detail": "catalog invalidated by notifications/tools/list_changed"},
		})
		return g.sendClientError(msg.ID, protocol.ErrCodePolicyDenied, "tool catalog invalidated by notifications/tools/list_changed; run tools/list to refresh")
	}
	entry, inCatalog := snap.Get(g.cfg.Gateway.ServerID, params.Name)
	if !inCatalog && snap.Complete {
		// A complete catalog is authoritative: a tool that is no longer advertised must not
		// remain callable through stale session state.
		_, _ = g.audit.Append(ctx, audit.EventInput{
			SessionID: g.sessionID, RequestID: msg.IDKey(), ActionCategory: "mcp_tool_call",
			ServerID: g.cfg.Gateway.ServerID, TargetIdentity: toolID.String(),
			PolicyVersion: g.cfg.PolicyVersion, Decision: config.ActionDeny,
			ReasonCode: "TOOL_NOT_IN_CATALOG", Outcome: audit.OutcomeDenied, Mode: g.cfg.Mode,
			CatalogGeneration: snap.Generation,
			Metadata:          map[string]any{"detail": "tool absent from the authoritative catalog generation"},
		})
		return g.sendClientError(msg.ID, protocol.ErrCodePolicyDenied, "tool is not present in the authoritative catalog; run tools/list and re-authorize")
	}
	// Catalog fingerprints are the only trust-binding digest. Without a catalog entry there is
	// no observed fingerprint, so trust-dependent rules fail closed instead of comparing a
	// different profile's digest.
	observedFP := entry.Fingerprint

	// Resolve explicit trust state. Any trust-store failure is UNAVAILABLE (fail closed).
	trustState, _ := g.TrustState(params.Name, observedFP)

	// Parse structured arguments defensively with numeric preservation.
	args, argErr := decodeArguments(params.Arguments)
	if argErr != nil {
		_, _ = g.audit.Append(ctx, audit.EventInput{
			SessionID: g.sessionID, RequestID: msg.IDKey(), ActionCategory: "mcp_tool_call",
			ServerID: g.cfg.Gateway.ServerID, TargetIdentity: toolID.String(),
			PolicyVersion: g.cfg.PolicyVersion, Decision: config.ActionDeny,
			ReasonCode: "ARGUMENTS_MALFORMED", Outcome: audit.OutcomeDenied, Mode: g.cfg.Mode,
			ToolFingerprint: observedFP, CatalogGeneration: snap.Generation, TrustState: string(trustState),
		})
		return g.sendClientError(msg.ID, protocol.ErrCodeInvalidParams, "tool arguments must be a JSON object")
	}

	// Structured argument schema validation (independent of authorization).
	if g.cfg.SchemaValidationEnabled() && inCatalog && len(bytes.TrimSpace(entry.InputSchema)) > 0 {
		if err := validateArguments(entry.InputSchema, params.Arguments); err != nil {
			reason := schema.ReasonArgumentInvalid
			var verr *schema.ValidationError
			if errors.As(err, &verr) {
				reason = verr.Reason
			}
			_, _ = g.audit.Append(ctx, audit.EventInput{
				SessionID: g.sessionID, RequestID: msg.IDKey(), ActionCategory: "mcp_argument_schema",
				ServerID: g.cfg.Gateway.ServerID, TargetIdentity: toolID.String(),
				PolicyVersion: g.cfg.PolicyVersion, Decision: config.ActionDeny,
				ReasonCode: reason, Outcome: audit.OutcomeSchemaRejected, Mode: g.cfg.Mode,
				ToolFingerprint: observedFP, CatalogGeneration: snap.Generation, TrustState: string(trustState),
				Metadata: map[string]any{"detail": err.Error()},
			})
			return g.sendClientError(msg.ID, protocol.ErrCodeInvalidParams, fmt.Sprintf("tool arguments rejected by schema validation (%s)", reason))
		}
	}

	argDigest := argumentDigest(params.Arguments)

	act := policy.ActionContext{
		SessionID:         g.sessionID,
		ServerID:          g.cfg.Gateway.ServerID,
		ToolName:          params.Name,
		Operation:         "tools/call",
		PolicyVersion:     g.cfg.PolicyVersion,
		Args:              args,
		TrustState:        string(trustState),
		Fingerprint:       observedFP,
		CatalogGeneration: snap.Generation,
	}
	decRes := g.engine.Evaluate(act)

	evidence := map[string]any{
		"argument_count": len(args),
		"argument_keys":  sortedKeys(args),
	}
	baseAudit := audit.EventInput{
		SessionID:         g.sessionID,
		RequestID:         msg.IDKey(),
		ActionCategory:    "mcp_tool_call",
		ServerID:          g.cfg.Gateway.ServerID,
		TargetIdentity:    toolID.String(),
		PolicyVersion:     g.cfg.PolicyVersion,
		ReasonCode:        decRes.ReasonCode,
		Mode:              g.cfg.Mode,
		Metadata:          evidence,
		ToolFingerprint:   observedFP,
		CatalogGeneration: snap.Generation,
		TrustState:        string(trustState),
	}

	if !decRes.Allowed {
		if g.cfg.Mode == config.ModeMonitor {
			mon := baseAudit
			mon.Decision = config.ActionAllow
			mon.Outcome = audit.OutcomeMonitorWouldDeny
			_, _ = g.audit.Append(ctx, mon)
			auth := &AuthorizationRecord{
				SessionID: g.sessionID, RequestID: msg.IDKey(), ServerID: g.cfg.Gateway.ServerID,
				ToolName: params.Name, Operation: "tools/call", ToolFingerprint: observedFP,
				CatalogGeneration: snap.Generation, TrustState: string(trustState),
				PolicyVersion: g.cfg.PolicyVersion, ArgumentDigest: argDigest,
				ReasonCode: decRes.ReasonCode,
			}
			return g.forwardClientRequest(ctx, fwdMsg, auth)
		}
		if decRes.RequiresApproval && g.authSvc != nil {
			principal := g.principal
			if principal == "" {
				principal = "mcp-client"
			}
			polDigest := g.engine.PolicyDigest()
			authDec, authErr := g.authSvc.AuthorizeAction(ctx, authorization.ActionRequest{
				Domain:          identity.DomainMCP,
				Principal:       principal,
				SessionID:       g.sessionID,
				Audience:        "kernveil-mcp",
				ActionCategory:  "mcp_tool_call",
				ServerID:        g.cfg.Gateway.ServerID,
				TargetSummary:   toolID.String(),
				ToolName:        params.Name,
				ToolFingerprint: observedFP,
				PolicyVersion:   g.cfg.PolicyVersion,
				PolicyDigest:    polDigest,
				Mode:            g.cfg.Mode,
				Action: capabilitytoken.ActionSpec{
					Domain:          identity.DomainMCP,
					SessionID:       g.sessionID,
					PolicyDigest:    polDigest,
					ServerID:        g.cfg.Gateway.ServerID,
					ToolName:        params.Name,
					ToolFingerprint: observedFP,
					Args:            args,
				},
				RedactedSummary: map[string]string{
					"argument_count": fmt.Sprintf("%d", len(args)),
					"argument_keys":  strings.Join(sortedKeys(args), ","),
				},
				RequireApproval: true,
				ApprovalID:      approvalID,
				CapabilityToken: capTok,
			})
			if authErr != nil || !authDec.Authorized {
				return g.sendClientErrorData(msg.ID, protocol.ErrCodePolicyDenied,
					fmt.Sprintf("policy requires approval for tool %q (%s)", params.Name, authDec.ReasonCode),
					map[string]any{
						"reason_code":   authDec.ReasonCode,
						"approval_id":   authDec.ApprovalID,
						"action_digest": authDec.ActionDigest,
					})
			}
			recCopy := authDec.Receipt
			auth := &AuthorizationRecord{
				SessionID: g.sessionID, RequestID: msg.IDKey(), ServerID: g.cfg.Gateway.ServerID,
				ToolName: params.Name, Operation: "tools/call", ToolFingerprint: observedFP,
				CatalogGeneration: snap.Generation, TrustState: string(trustState),
				PolicyVersion: g.cfg.PolicyVersion, ArgumentDigest: argDigest,
				ReasonCode: authDec.ReasonCode, KeyID: authDec.KeyID,
				CapabilityID: authDec.CapabilityID, ApprovalID: authDec.ApprovalID,
				ActionDigest: authDec.ActionDigest, ClaimReceipt: &recCopy,
			}
			return g.forwardClientRequest(ctx, fwdMsg, auth)
		}
		denied := baseAudit
		denied.Decision = config.ActionDeny
		denied.Outcome = audit.OutcomeDenied
		_, _ = g.audit.Append(ctx, denied)
		return g.sendClientError(msg.ID, protocol.ErrCodePolicyDenied,
			fmt.Sprintf("policy denied tool %q (%s)", params.Name, decRes.ReasonCode))
	}

	if g.authSvc != nil {
		if err := g.authSvc.VerifySession(ctx, g.sessionID, identity.DomainMCP, g.engine.PolicyDigest(), "mcp_tool_call", g.cfg.Mode); err != nil {
			return g.sendClientError(msg.ID, protocol.ErrCodePolicyDenied,
				fmt.Sprintf("session rejected for tool %q (%s)", params.Name, authorization.MapAuthError(err)))
		}
	}

	// Mandatory pre-dispatch audit MUST persist before forwarding upstream.
	pre := baseAudit
	pre.Decision = config.ActionAllow
	pre.Outcome = audit.OutcomeAuthorizedPreDispatch
	if _, err := g.audit.Append(ctx, pre); err != nil {
		g.logDiag("mandatory pre-dispatch audit failed; aborting upstream dispatch: %v", err)
		return g.sendClientError(msg.ID, protocol.ErrCodeInternalError, "mandatory audit persistence failed; failing closed")
	}

	auth := &AuthorizationRecord{
		SessionID: g.sessionID, RequestID: msg.IDKey(), ServerID: g.cfg.Gateway.ServerID,
		ToolName: params.Name, Operation: "tools/call", ToolFingerprint: observedFP,
		CatalogGeneration: snap.Generation, TrustState: string(trustState),
		PolicyVersion: g.cfg.PolicyVersion, ArgumentDigest: argDigest,
		ReasonCode: decRes.ReasonCode,
	}
	return g.forwardClientRequest(ctx, fwdMsg, auth)
}

func decodeArguments(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var args map[string]any
	if err := dec.Decode(&args); err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

func validateArguments(schemaRaw, arguments json.RawMessage) error {
	v, err := schema.Compile(schemaRaw)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(arguments)
	if len(trimmed) == 0 {
		return v.ValidateRaw(json.RawMessage("{}"))
	}
	if err := v.ValidateRaw(trimmed); err != nil {
		return err
	}
	if bytes.Equal(trimmed, []byte("null")) {
		// decodeArguments coerces null to an empty object for policy checks; enforce
		// missing-required-property constraints even if the schema omitted "type":"object".
		if objErr := v.ValidateRaw(json.RawMessage("{}")); objErr != nil {
			var ve *schema.ValidationError
			if errors.As(objErr, &ve) && strings.Contains(ve.Detail, "missing required property") {
				return objErr
			}
		}
	}
	return nil
}

func argumentDigest(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	// A digest is used only to bind in-memory authorization to the dispatched request.
	// It is never persisted, because a low-entropy argument digest can be guessed offline.
	sum := sha256.Sum256(trimmed)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func sortedKeys(m map[string]any) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (g *Gateway) forwardClientRequest(ctx context.Context, msg *protocol.Message, auth *AuthorizationRecord) error {
	select {
	case g.inflightSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	default:
		return g.sendClientError(msg.ID, protocol.ErrCodeInternalError, "max_in_flight_requests limit reached")
	}

	cKey := msg.IDKey()
	upIDStr := fmt.Sprintf("kv-%d", g.nextUpID.Add(1))
	upIDRaw, _ := json.Marshal(upIDStr)

	_, reqCancel := context.WithCancel(ctx)
	pr := &pendingRequest{
		clientID:    append(json.RawMessage(nil), msg.ID...),
		clientIDKey: cKey,
		method:      msg.Method,
		serverID:    g.cfg.Gateway.ServerID,
		auth:        auth,
		isToolCall:  auth != nil,
		cancel:      reqCancel,
	}
	if auth != nil {
		pr.toolName = auth.ToolName
	}

	g.pendingMu.Lock()
	if _, dup := g.byClientID[cKey]; dup {
		g.pendingMu.Unlock()
		reqCancel()
		<-g.inflightSem
		return g.sendClientError(msg.ID, protocol.ErrCodeInvalidRequest, "duplicate in-flight request id")
	}
	g.byClientID[cKey] = pr
	g.byUpstreamID[upIDStr] = pr
	g.pendingMu.Unlock()

	pr.timer = time.AfterFunc(time.Duration(g.cfg.Gateway.RequestTimeoutMS)*time.Millisecond, func() {
		g.handleRequestTimeout(upIDStr)
	})

	fwd := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      upIDRaw,
		Method:  msg.Method,
		Params:  msg.Params,
	}
	if err := g.writeUpstream(fwd); err != nil {
		g.completePending(ctx, upIDStr, nil, fmt.Errorf("write upstream: %w", err), true)
		return err
	}
	return nil
}

func (g *Gateway) handleRequestTimeout(upIDStr string) {
	pr := g.popPending(upIDStr)
	if pr == nil {
		return
	}
	pr.completedOnce.Do(func() {
		pr.cancel()
		if pr.internal {
			pr.respCh <- internalResult{err: errors.New("internal upstream request timed out")}
			return
		}
		<-g.inflightSem
		if pr.isToolCall {
			if pr.auth != nil && pr.auth.ClaimReceipt != nil && g.authSvc != nil {
				_ = g.authSvc.RecordOutcome(*pr.auth.ClaimReceipt, approval.StatusOutcomeUnknown, "upstream request timed out")
			}
			_, _ = g.audit.Append(context.Background(), audit.EventInput{
				SessionID:         g.sessionID,
				RequestID:         pr.clientIDKey,
				ActionCategory:    "mcp_tool_call",
				ServerID:          pr.serverID,
				TargetIdentity:    pr.serverID + "/" + pr.toolName,
				PolicyVersion:     g.cfg.PolicyVersion,
				Decision:          config.ActionAllow,
				ReasonCode:        "UPSTREAM_TIMEOUT",
				Outcome:           audit.OutcomeUnknown,
				Mode:              g.cfg.Mode,
				ToolFingerprint:   auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ToolFingerprint }),
				CatalogGeneration: auditGen(pr.auth),
				TrustState:        auditField(pr.auth, func(a *AuthorizationRecord) string { return a.TrustState }),
				KeyID:             auditField(pr.auth, func(a *AuthorizationRecord) string { return a.KeyID }),
				CapabilityID:      auditField(pr.auth, func(a *AuthorizationRecord) string { return a.CapabilityID }),
				ApprovalID:        auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ApprovalID }),
				ActionDigest:      auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ActionDigest }),
			})
		}
		_ = g.sendClientError(pr.clientID, protocol.ErrCodeInternalError, "upstream request timed out")
	})
}

func auditField(auth *AuthorizationRecord, f func(*AuthorizationRecord) string) string {
	if auth == nil {
		return ""
	}
	return f(auth)
}

func auditGen(auth *AuthorizationRecord) uint64 {
	if auth == nil {
		return 0
	}
	return auth.CatalogGeneration
}

func (g *Gateway) readUpstreamLoop(ctx context.Context) error {
	r := bufio.NewReaderSize(g.upstream.Reader(), 64*1024)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := protocol.ReadLineBounded(r, g.cfg.Gateway.MaxMessageBytes)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return io.EOF
			}
			g.logDiag("upstream frame error: %v", err)
			return err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		msg, err := protocol.ParseMessage(line, g.cfg.Gateway.MaxMessageBytes, g.cfg.Gateway.MaxJSONDepth)
		if err != nil {
			g.logDiag("malformed upstream message ignored: %v", err)
			continue
		}
		if msg.IsRequest() {
			// Server-initiated requests are denied fail-closed.
			_, _ = g.audit.Append(ctx, audit.EventInput{
				SessionID:      g.sessionID,
				RequestID:      msg.IDKey(),
				ActionCategory: "mcp_server_request",
				ServerID:       g.cfg.Gateway.ServerID,
				TargetIdentity: msg.Method,
				PolicyVersion:  g.cfg.PolicyVersion,
				Decision:       config.ActionDeny,
				ReasonCode:     "SERVER_INITIATED_REQUEST_DENIED",
				Outcome:        audit.OutcomeDenied,
				Mode:           g.cfg.Mode,
			})
			errResp, _ := protocol.NewErrorResponse(msg.ID, protocol.ErrCodeMethodNotFound, "server-initiated request denied by gateway", nil)
			if errResp != nil {
				_ = g.writeUpstreamNonBlocking(errResp)
			}
			continue
		}
		if msg.IsNotification() {
			if msg.Method == "notifications/tools/list_changed" {
				// Mark the existing catalog binding stale until an explicit tools/list refresh.
				staleSnap := g.cat.MarkStale()
				_, _ = g.audit.Append(ctx, audit.EventInput{
					SessionID:         g.sessionID,
					ActionCategory:    "mcp_notification",
					ServerID:          g.cfg.Gateway.ServerID,
					TargetIdentity:    msg.Method,
					PolicyVersion:     g.cfg.PolicyVersion,
					Decision:          config.ActionAllow,
					ReasonCode:        "TOOLS_LIST_CHANGED_OBSERVED",
					Outcome:           audit.OutcomeSucceeded,
					Mode:              g.cfg.Mode,
					CatalogGeneration: staleSnap.Generation,
				})
				_ = g.writeClient(msg)
			}
			continue
		}
		if msg.IsResponse() {
			var upKey string
			if err := json.Unmarshal(msg.ID, &upKey); err != nil {
				g.logDiag("orphan or non-gateway upstream response id dropped")
				continue
			}
			g.completePending(ctx, upKey, msg, nil, false)
		}
	}
}

func (g *Gateway) completePending(ctx context.Context, upIDStr string, resp *protocol.Message, sendErr error, upstreamWriteFailed bool) {
	pr := g.popPending(upIDStr)
	if pr == nil {
		return
	}
	pr.completedOnce.Do(func() {
		if pr.internal {
			pr.respCh <- internalResult{msg: resp, err: sendErr}
			return
		}
		if pr.timer != nil {
			pr.timer.Stop()
		}
		pr.cancel()
		<-g.inflightSem

		if pr.method == "initialize" && resp != nil && resp.Error == nil {
			g.transitionTo(protocol.StateInitialized)
		}
		if pr.method == "tools/list" && resp != nil && resp.Error == nil {
			g.observeToolsListWithContext(ctx, resp.Result)
		}

		if pr.isToolCall {
			outcome := audit.OutcomeSucceeded
			appStatus := approval.StatusCompleted
			reason := "UPSTREAM_OK"
			if upstreamWriteFailed || sendErr != nil {
				outcome = audit.OutcomeUnknown
				appStatus = approval.StatusOutcomeUnknown
				reason = "UPSTREAM_DISPATCH_ERROR"
			} else if resp != nil && resp.Error != nil {
				outcome = audit.OutcomeFailed
				appStatus = approval.StatusFailed
				reason = fmt.Sprintf("UPSTREAM_RPC_ERR_%d", resp.Error.Code)
			} else if resp != nil && isToolResultError(resp.Result) {
				outcome = audit.OutcomeFailed
				appStatus = approval.StatusFailed
				reason = "UPSTREAM_TOOL_IS_ERROR"
			}
			if pr.auth != nil && pr.auth.ClaimReceipt != nil && g.authSvc != nil {
				_ = g.authSvc.RecordOutcome(*pr.auth.ClaimReceipt, appStatus, reason)
			}
			_, _ = g.audit.Append(context.Background(), audit.EventInput{
				SessionID:         g.sessionID,
				RequestID:         pr.clientIDKey,
				ActionCategory:    "mcp_tool_call",
				ServerID:          pr.serverID,
				TargetIdentity:    pr.serverID + "/" + pr.toolName,
				PolicyVersion:     g.cfg.PolicyVersion,
				Decision:          config.ActionAllow,
				ReasonCode:        reason,
				Outcome:           outcome,
				Mode:              g.cfg.Mode,
				ToolFingerprint:   auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ToolFingerprint }),
				CatalogGeneration: auditGen(pr.auth),
				TrustState:        auditField(pr.auth, func(a *AuthorizationRecord) string { return a.TrustState }),
				KeyID:             auditField(pr.auth, func(a *AuthorizationRecord) string { return a.KeyID }),
				CapabilityID:      auditField(pr.auth, func(a *AuthorizationRecord) string { return a.CapabilityID }),
				ApprovalID:        auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ApprovalID }),
				ActionDigest:      auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ActionDigest }),
			})
		}

		if resp != nil {
			out := &protocol.Message{
				JSONRPC: protocol.JSONRPCVersion,
				ID:      pr.clientID,
				Result:  resp.Result,
				Error:   resp.Error,
			}
			_ = g.writeClient(out)
		} else if sendErr != nil {
			_ = g.sendClientError(pr.clientID, protocol.ErrCodeInternalError, "upstream communication failed")
		}
	})
}

func (g *Gateway) observeToolsList(result json.RawMessage) {
	g.observeToolsListWithContext(context.Background(), result)
}

func (g *Gateway) observeToolsListWithContext(ctx context.Context, result json.RawMessage) {
	page, err := catalog.DecodeToolsListResult(result, g.cfg.Catalog.MaxTools)
	if err != nil {
		g.logDiag("rejected tools/list payload: %v", err)
		_, _ = g.audit.Append(context.Background(), audit.EventInput{
			SessionID:      g.sessionID,
			ActionCategory: "mcp_catalog",
			ServerID:       g.cfg.Gateway.ServerID,
			TargetIdentity: "tools/list",
			PolicyVersion:  g.cfg.PolicyVersion,
			Decision:       config.ActionDeny,
			ReasonCode:     "CATALOG_DECODE_REJECTED",
			Outcome:        audit.OutcomeCatalogIncomplete,
			Mode:           g.cfg.Mode,
			Metadata:       map[string]any{"detail": err.Error()},
		})
		return
	}

	now := time.Now().UTC()
	for _, t := range page.Tools {
		if strings.TrimSpace(t.Name) == "" {
			continue
		}
		fp, ferr := identity.FingerprintTool(identity.ToolMetadata{
			ServerID:    g.cfg.Gateway.ServerID,
			Name:        t.Name,
			Description: t.Description,
			InputSchema: t.InputSchema,
			Annotations: t.Annotations,
		})
		if ferr != nil {
			continue
		}
		rec, drifted, oerr := g.registry.Observe(identity.ToolMetadata{
			ServerID:    g.cfg.Gateway.ServerID,
			Name:        t.Name,
			Description: t.Description,
			InputSchema: t.InputSchema,
			Annotations: t.Annotations,
		}, now)
		if oerr != nil {
			continue
		}
		if drifted {
			g.markToolDrifted(rec.ID)
			_, _ = g.audit.Append(context.Background(), audit.EventInput{
				SessionID:       g.sessionID,
				ActionCategory:  "mcp_tool_identity",
				ServerID:        g.cfg.Gateway.ServerID,
				TargetIdentity:  rec.ID.String(),
				PolicyVersion:   g.cfg.PolicyVersion,
				Decision:        config.ActionDeny,
				ReasonCode:      "TOOL_METADATA_DRIFT",
				Outcome:         audit.OutcomeToolDrift,
				Mode:            g.cfg.Mode,
				ToolFingerprint: fp,
				Metadata:        map[string]any{"new_fingerprint": fp, "drift_count": rec.DriftCount},
			})
			if state, _ := g.trust.Evaluate(g.cfg.Gateway.ServerID, t.Name, fp); state == tooltrust.StateTrusted {
				_, _ = g.audit.Append(context.Background(), audit.EventInput{
					SessionID:       g.sessionID,
					ActionCategory:  "mcp_tool_trust",
					ServerID:        g.cfg.Gateway.ServerID,
					TargetIdentity:  rec.ID.String(),
					PolicyVersion:   g.cfg.PolicyVersion,
					Decision:        config.ActionDeny,
					ReasonCode:      "TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE",
					Outcome:         audit.OutcomeTrustChanged,
					Mode:            g.cfg.Mode,
					ToolFingerprint: fp,
				})
			}
			continue
		}
		g.trust.MarkDiscovered(g.cfg.Gateway.ServerID, t.Name, fp, g.cfg.PolicyVersion, now)
	}

	if page.NextCursor == "" {
		g.publishCatalog(page.Tools, true)
		return
	}
	g.bgWG.Add(1)
	go func() {
		defer g.bgWG.Done()
		g.refreshCatalog(ctx, page)
	}()
}

// publishCatalog atomically installs a validated catalog generation.
func (g *Gateway) publishCatalog(defs []catalog.ToolDef, complete bool) {
	previous := g.cat.Snapshot()
	snap, err := g.cat.Publish(g.cfg.Gateway.ServerID, g.protocolVersion(), defs, complete, time.Now().UTC())
	if err != nil {
		g.logDiag("catalog publish rejected (previous snapshot retained): %v", err)
		_, _ = g.audit.Append(context.Background(), audit.EventInput{
			SessionID:      g.sessionID,
			ActionCategory: "mcp_catalog",
			ServerID:       g.cfg.Gateway.ServerID,
			TargetIdentity: "tools/list",
			PolicyVersion:  g.cfg.PolicyVersion,
			Decision:       config.ActionDeny,
			ReasonCode:     "CATALOG_PUBLISH_REJECTED",
			Outcome:        audit.OutcomeCatalogIncomplete,
			Mode:           g.cfg.Mode,
			Metadata:       map[string]any{"detail": err.Error()},
		})
		return
	}
	_, _ = g.audit.Append(context.Background(), audit.EventInput{
		SessionID:         g.sessionID,
		ActionCategory:    "mcp_catalog",
		ServerID:          g.cfg.Gateway.ServerID,
		TargetIdentity:    "tools/list",
		PolicyVersion:     g.cfg.PolicyVersion,
		Decision:          config.ActionAllow,
		ReasonCode:        "CATALOG_GENERATION_PUBLISHED",
		Outcome:           audit.OutcomeCatalogObserved,
		Mode:              g.cfg.Mode,
		CatalogGeneration: snap.Generation,
		Metadata:          map[string]any{"tools": snap.Len(), "complete": complete},
	})
	if complete {
		g.auditCatalogFingerprintDrift(previous, snap)
	}
}

// auditCatalogFingerprintDrift records material metadata changes between catalog
// generations using the authoritative catalog fingerprint profile, and records trust
// invalidation when a previously trusted binding is no longer current.
func (g *Gateway) auditCatalogFingerprintDrift(previous, next catalog.Snapshot) {
	if len(previous.Entries) == 0 {
		return
	}
	for _, entry := range next.Entries {
		old, existed := previous.Get(entry.ServerID, entry.Name)
		if !existed || old.Fingerprint == entry.Fingerprint {
			continue
		}
		_, _ = g.audit.Append(context.Background(), audit.EventInput{
			SessionID:         g.sessionID,
			ActionCategory:    "mcp_tool_identity",
			ServerID:          entry.ServerID,
			TargetIdentity:    entry.ServerID + "/" + entry.Name,
			PolicyVersion:     g.cfg.PolicyVersion,
			Decision:          config.ActionDeny,
			ReasonCode:        "TOOL_METADATA_DRIFT",
			Outcome:           audit.OutcomeToolDrift,
			Mode:              g.cfg.Mode,
			ToolFingerprint:   entry.Fingerprint,
			CatalogGeneration: next.Generation,
			Metadata:          map[string]any{"previous_fingerprint": old.Fingerprint, "new_fingerprint": entry.Fingerprint},
		})
		if state, _ := g.trust.Evaluate(entry.ServerID, entry.Name, entry.Fingerprint); state == tooltrust.StateChanged {
			_, _ = g.audit.Append(context.Background(), audit.EventInput{
				SessionID:         g.sessionID,
				ActionCategory:    "mcp_tool_trust",
				ServerID:          entry.ServerID,
				TargetIdentity:    entry.ServerID + "/" + entry.Name,
				PolicyVersion:     g.cfg.PolicyVersion,
				Decision:          config.ActionDeny,
				ReasonCode:        "TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE",
				Outcome:           audit.OutcomeTrustChanged,
				Mode:              g.cfg.Mode,
				ToolFingerprint:   entry.Fingerprint,
				CatalogGeneration: next.Generation,
				TrustState:        string(state),
			})
		}
	}
}

// refreshCatalog follows bounded pagination and publishes one complete generation.
func (g *Gateway) refreshCatalog(ctx context.Context, first catalog.ToolListPage) {
	all := append([]catalog.ToolDef(nil), first.Tools...)
	cursor := first.NextCursor
	pages := 1
	maxPages := g.cfg.Catalog.MaxPages
	for cursor != "" {
		if pages >= maxPages {
			_, _ = g.audit.Append(ctx, audit.EventInput{
				SessionID: g.sessionID, ActionCategory: "mcp_catalog",
				ServerID: g.cfg.Gateway.ServerID, TargetIdentity: "tools/list",
				PolicyVersion: g.cfg.PolicyVersion, Decision: config.ActionDeny,
				ReasonCode: "CATALOG_PAGINATION_BOUND_EXCEEDED",
				Outcome:    audit.OutcomeCatalogIncomplete, Mode: g.cfg.Mode,
				Metadata: map[string]any{"pages": pages, "max_pages": maxPages},
			})
			return
		}
		page, err := g.fetchToolsPage(ctx, cursor)
		if err != nil {
			g.logDiag("catalog pagination failed: %v", err)
			_, _ = g.audit.Append(ctx, audit.EventInput{
				SessionID: g.sessionID, ActionCategory: "mcp_catalog",
				ServerID: g.cfg.Gateway.ServerID, TargetIdentity: "tools/list",
				PolicyVersion: g.cfg.PolicyVersion, Decision: config.ActionDeny,
				ReasonCode: "CATALOG_PAGINATION_FAILED",
				Outcome:    audit.OutcomeCatalogIncomplete, Mode: g.cfg.Mode,
				Metadata: map[string]any{"detail": err.Error()},
			})
			return
		}
		all = append(all, page.Tools...)
		cursor = page.NextCursor
		pages++
		if len(all) > g.cfg.Catalog.MaxTools {
			_, _ = g.audit.Append(ctx, audit.EventInput{
				SessionID: g.sessionID, ActionCategory: "mcp_catalog",
				ServerID: g.cfg.Gateway.ServerID, TargetIdentity: "tools/list",
				PolicyVersion: g.cfg.PolicyVersion, Decision: config.ActionDeny,
				ReasonCode: "CATALOG_MAX_TOOLS_EXCEEDED",
				Outcome:    audit.OutcomeCatalogIncomplete, Mode: g.cfg.Mode,
			})
			return
		}
	}
	for _, t := range all {
		if fp, err := identity.FingerprintTool(identity.ToolMetadata{
			ServerID: g.cfg.Gateway.ServerID, Name: t.Name, Description: t.Description,
			InputSchema: t.InputSchema, Annotations: t.Annotations,
		}); err == nil {
			g.trust.MarkDiscovered(g.cfg.Gateway.ServerID, t.Name, fp, g.cfg.PolicyVersion, time.Now().UTC())
		}
	}
	g.publishCatalog(all, true)
}

// fetchToolsPage issues a bounded internal tools/list request and correlates the response.
func (g *Gateway) fetchToolsPage(ctx context.Context, cursor string) (catalog.ToolListPage, error) {
	idStr := fmt.Sprintf("kv-internal-%d", g.nextUpID.Add(1))
	rawID, _ := json.Marshal(idStr)
	ch := make(chan internalResult, 1)
	pr := &pendingRequest{internal: true, respCh: ch, cancel: func() {}}

	g.pendingMu.Lock()
	g.byUpstreamID[idStr] = pr
	g.pendingMu.Unlock()

	params, _ := json.Marshal(map[string]any{"cursor": cursor})
	if err := g.writeUpstream(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      rawID,
		Method:  "tools/list",
		Params:  params,
	}); err != nil {
		g.popPending(idStr)
		return catalog.ToolListPage{}, err
	}

	select {
	case res := <-ch:
		if res.err != nil {
			return catalog.ToolListPage{}, res.err
		}
		if res.msg == nil {
			return catalog.ToolListPage{}, errors.New("empty internal tools/list response")
		}
		if res.msg.Error != nil {
			return catalog.ToolListPage{}, fmt.Errorf("upstream pagination error %d", res.msg.Error.Code)
		}
		return catalog.DecodeToolsListResult(res.msg.Result, g.cfg.Catalog.MaxTools)
	case <-time.After(time.Duration(g.cfg.Gateway.RequestTimeoutMS) * time.Millisecond):
		g.popPending(idStr)
		return catalog.ToolListPage{}, errors.New("internal tools/list pagination timed out")
	case <-ctx.Done():
		g.popPending(idStr)
		return catalog.ToolListPage{}, ctx.Err()
	}
}

func isToolResultError(result json.RawMessage) bool {
	var body struct {
		IsError bool `json:"isError"`
	}
	if len(result) == 0 {
		return false
	}
	_ = json.Unmarshal(result, &body)
	return body.IsError
}

func (g *Gateway) failIncompleteRequests(reason string) {
	g.pendingMu.Lock()
	var keys []string
	for k := range g.byUpstreamID {
		keys = append(keys, k)
	}
	g.pendingMu.Unlock()

	for _, k := range keys {
		pr := g.popPending(k)
		if pr == nil {
			continue
		}
		if pr.internal {
			pr.completedOnce.Do(func() {
				select {
				case pr.respCh <- internalResult{err: errors.New(reason)}:
				default:
				}
			})
			continue
		}
		pr.completedOnce.Do(func() {
			if pr.timer != nil {
				pr.timer.Stop()
			}
			pr.cancel()
			<-g.inflightSem
			if pr.isToolCall {
				if pr.auth != nil && pr.auth.ClaimReceipt != nil && g.authSvc != nil {
					_ = g.authSvc.RecordOutcome(*pr.auth.ClaimReceipt, approval.StatusOutcomeUnknown, "interrupted session: "+reason)
				}
				_, _ = g.audit.Append(context.Background(), audit.EventInput{
					SessionID:         g.sessionID,
					RequestID:         pr.clientIDKey,
					ActionCategory:    "mcp_tool_call",
					ServerID:          pr.serverID,
					TargetIdentity:    pr.serverID + "/" + pr.toolName,
					PolicyVersion:     g.cfg.PolicyVersion,
					Decision:          config.ActionAllow,
					ReasonCode:        "INTERRUPTED_SESSION",
					Outcome:           audit.OutcomeUnknown,
					Mode:              g.cfg.Mode,
					Metadata:          map[string]any{"reason": reason},
					ToolFingerprint:   auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ToolFingerprint }),
					CatalogGeneration: auditGen(pr.auth),
					TrustState:        auditField(pr.auth, func(a *AuthorizationRecord) string { return a.TrustState }),
					KeyID:             auditField(pr.auth, func(a *AuthorizationRecord) string { return a.KeyID }),
					CapabilityID:      auditField(pr.auth, func(a *AuthorizationRecord) string { return a.CapabilityID }),
					ApprovalID:        auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ApprovalID }),
					ActionDigest:      auditField(pr.auth, func(a *AuthorizationRecord) string { return a.ActionDigest }),
				})
			}
		})
	}
}

func (g *Gateway) popPending(upIDStr string) *pendingRequest {
	g.pendingMu.Lock()
	defer g.pendingMu.Unlock()
	pr, ok := g.byUpstreamID[upIDStr]
	if !ok {
		return nil
	}
	delete(g.byUpstreamID, upIDStr)
	if pr.clientIDKey != "" {
		delete(g.byClientID, pr.clientIDKey)
	}
	return pr
}

func (g *Gateway) cancelPendingByClientID(cKey string) string {
	g.pendingMu.Lock()
	var matchedUp string
	var matchedPR *pendingRequest
	for upKey, pr := range g.byUpstreamID {
		if pr.clientIDKey == cKey && !pr.internal {
			matchedUp = upKey
			matchedPR = pr
			delete(g.byUpstreamID, upKey)
			delete(g.byClientID, cKey)
			break
		}
	}
	g.pendingMu.Unlock()

	if matchedPR != nil {
		matchedPR.completedOnce.Do(func() {
			if matchedPR.timer != nil {
				matchedPR.timer.Stop()
			}
			matchedPR.cancel()
			<-g.inflightSem
		})
	}
	return matchedUp
}

func (g *Gateway) writeClient(msg *protocol.Message) error {
	b, err := protocol.EncodeMessage(msg)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	g.clientMu.Lock()
	defer g.clientMu.Unlock()
	_, err = g.clientOut.Write(b)
	return err
}

func (g *Gateway) writeUpstreamLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case b := <-g.upOutCh:
			if _, err := g.upstream.Writer().Write(b); err != nil {
				return err
			}
		}
	}
}

func (g *Gateway) writeUpstream(msg *protocol.Message) error {
	b, err := protocol.EncodeMessage(msg)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if g.upOutClosed.Load() {
		return io.ErrClosedPipe
	}
	select {
	case g.upOutCh <- b:
		return nil
	case <-time.After(time.Duration(g.cfg.Gateway.RequestTimeoutMS) * time.Millisecond):
		return errors.New("upstream write queue full")
	}
}

func (g *Gateway) writeUpstreamNonBlocking(msg *protocol.Message) error {
	b, err := protocol.EncodeMessage(msg)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if g.upOutClosed.Load() {
		return io.ErrClosedPipe
	}
	select {
	case g.upOutCh <- b:
		return nil
	default:
		g.logDiag("upstream write queue full; dropping non-critical upstream frame")
		return nil
	}
}

func (g *Gateway) sendClientError(rawID json.RawMessage, code int, message string) error {
	return g.sendClientErrorData(rawID, code, message, nil)
}

func (g *Gateway) sendClientErrorData(rawID json.RawMessage, code int, message string, data any) error {
	resp, err := protocol.NewErrorResponse(rawID, code, message, data)
	if err != nil {
		return err
	}
	return g.writeClient(resp)
}

func extractAndStripKernveilMeta(rawParams, rawMeta json.RawMessage) (approvalID string, capTok *capabilitytoken.Token, sanitized json.RawMessage, err error) {
	if len(bytes.TrimSpace(rawMeta)) == 0 || bytes.Equal(bytes.TrimSpace(rawMeta), []byte("null")) {
		return "", nil, nil, nil
	}
	var metaMap map[string]json.RawMessage
	if err := json.Unmarshal(rawMeta, &metaMap); err != nil {
		return "", nil, nil, errors.New("_meta must be a JSON object")
	}
	kvRaw, hasKV := metaMap["kernveil"]
	if !hasKV {
		return "", nil, nil, nil
	}
	var kv struct {
		ApprovalID      string          `json:"approval_id,omitempty"`
		CapabilityToken json.RawMessage `json:"capability_token,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(kvRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&kv); err != nil {
		return "", nil, nil, err
	}
	approvalID = strings.TrimSpace(kv.ApprovalID)
	if len(bytes.TrimSpace(kv.CapabilityToken)) > 0 && !bytes.Equal(bytes.TrimSpace(kv.CapabilityToken), []byte("null")) {
		t, decErr := capabilitytoken.DecodeToken(kv.CapabilityToken)
		if decErr != nil {
			return "", nil, nil, decErr
		}
		capTok = &t
	}
	delete(metaMap, "kernveil")
	var paramsObj map[string]json.RawMessage
	if err := json.Unmarshal(rawParams, &paramsObj); err != nil {
		return "", nil, nil, err
	}
	if len(metaMap) == 0 {
		delete(paramsObj, "_meta")
	} else {
		newMeta, err := json.Marshal(metaMap)
		if err != nil {
			return "", nil, nil, err
		}
		paramsObj["_meta"] = newMeta
	}
	sanitized, err = json.Marshal(paramsObj)
	return approvalID, capTok, sanitized, err
}

func (g *Gateway) protocolVersion() string {
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	if g.protoVer == "" {
		return g.cfg.Gateway.AllowedProtocolVersions[0]
	}
	return g.protoVer
}

func (g *Gateway) getState() string {
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	return g.state
}

// transitionTo applies a state transition, failing closed on invalid transitions.
func (g *Gateway) transitionTo(next string) bool {
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	if g.state == next {
		return true
	}
	if !protocol.ValidTransition(g.state, next) {
		if next != protocol.StateFailed && g.state != protocol.StateClosed {
			g.state = protocol.StateFailed
		}
		return false
	}
	g.state = next
	return true
}

func (g *Gateway) markToolDrifted(id identity.ToolID) {
	g.driftMu.Lock()
	defer g.driftMu.Unlock()
	g.driftedTools[id] = true
}

// clearToolDrift removes a session drift mark once an administrator has explicitly
// re-enrolled the changed fingerprint, which is the reauthorization the drift denial asks for.
func (g *Gateway) clearToolDrift(id identity.ToolID) {
	g.driftMu.Lock()
	defer g.driftMu.Unlock()
	delete(g.driftedTools, id)
}

// driftReapproved reports whether the current catalog fingerprint is explicitly trusted and,
// if so, clears the stale session drift mark.
func (g *Gateway) driftReapproved(id identity.ToolID) bool {
	entry, ok := g.cat.Snapshot().Get(id.ServerID, id.Name)
	if !ok {
		return false
	}
	state, _ := g.trust.Evaluate(id.ServerID, id.Name, entry.Fingerprint)
	if state != tooltrust.StateTrusted {
		return false
	}
	g.clearToolDrift(id)
	return true
}

func (g *Gateway) isToolDrifted(id identity.ToolID) bool {
	if !g.cfg.Gateway.FailOnToolSchemaDrift {
		return false
	}
	g.driftMu.Lock()
	defer g.driftMu.Unlock()
	return g.driftedTools[id]
}

func (g *Gateway) logDiag(format string, args ...any) {
	if g == nil || g.diagOut == nil {
		return
	}
	_, _ = fmt.Fprintf(g.diagOut, "[kernveil-gateway] "+format+"\n", args...)
}

func newSessionID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("sess-%d", time.Now().UTC().UnixNano())
	}
	return "sess-" + hex.EncodeToString(b[:])
}
