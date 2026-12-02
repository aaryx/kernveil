package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/catalog"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/protocol"
	"github.com/kernveil/kernveil/internal/runtimeexec"
	"github.com/kernveil/kernveil/internal/sandbox"
	"github.com/kernveil/kernveil/internal/tooltrust"
)

// DiscoveryOptions configures optional CONFINED upstream discovery.
type DiscoveryOptions struct {
	Profile     *sandbox.Profile
	HostContext *sandbox.HostContext
	StateDir    string
}

// DiscoveryResult captures one bounded, read-only MCP discovery session.
type DiscoveryResult struct {
	ServerID        string                     `json:"server_id"`
	ProtocolVersion string                     `json:"protocol_version"`
	Generation      uint64                     `json:"catalog_generation"`
	Complete        bool                       `json:"catalog_complete"`
	Pages           int                        `json:"pages"`
	Tools           []catalog.Entry            `json:"tools"`
	Trust           []tooltrust.Record         `json:"trust_records,omitempty"`
	ToolStates      map[string]tooltrust.State `json:"tool_trust_states"`
}

// Discover starts a synthetic/local upstream server, performs the MCP lifecycle, and
// collects a bounded tool catalog. It never invokes a tool and never grants trust.
func Discover(ctx context.Context, cfg *config.Config, command []string, environ []string, trust *tooltrust.Store) (*DiscoveryResult, error) {
	return DiscoverWithOptions(ctx, cfg, command, environ, trust, DiscoveryOptions{})
}

// DiscoverWithOptions runs MCP discovery via runtimeexec, optionally confined by a sandbox profile.
func DiscoverWithOptions(ctx context.Context, cfg *config.Config, command []string, environ []string, trust *tooltrust.Store, opts DiscoveryOptions) (*DiscoveryResult, error) {
	if len(command) == 0 {
		return nil, errors.New("upstream command is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	protoVer := cfg.Gateway.AllowedProtocolVersions[0]

	rxSpec := runtimeexec.Spec{
		Mode:          runtimeexec.ModeUnconfined,
		Command:       command[0],
		Args:          command[1:],
		WorkingDir:    cfg.Execution.WorkingDir,
		AllowedEnv:    cfg.Execution.AllowedEnv,
		HostEnviron:   environ,
		ShutdownGrace: time.Duration(cfg.Gateway.ShutdownGraceMS) * time.Millisecond,
	}
	if opts.Profile != nil {
		rxSpec.Mode = runtimeexec.ModeConfined
		rxSpec.Profile = opts.Profile
		rxSpec.AuditPath = cfg.Audit.Path
		rxSpec.StateDir = opts.StateDir
		rxSpec.HostContext = opts.HostContext
	}
	proc, err := runtimeexec.Start(ctx, rxSpec)
	if err != nil {
		return nil, fmt.Errorf("start upstream server: %w", err)
	}
	defer func() { _ = proc.Shutdown() }()

	type readResult struct {
		line []byte
		err  error
	}
	lines := make(chan readResult, 8)
	go func() {
		defer close(lines)
		r := bufio.NewReaderSize(proc.Stdout(), 64*1024)
		for {
			line, err := protocol.ReadLineBounded(r, cfg.Gateway.MaxMessageBytes)
			if err != nil {
				lines <- readResult{err: err}
				return
			}
			lines <- readResult{line: line}
		}
	}()

	send := func(msg *protocol.Message) error {
		b, err := protocol.EncodeMessage(msg)
		if err != nil {
			return err
		}
		b = append(b, '\n')
		_, err = proc.Stdin().Write(b)
		return err
	}

	readResponse := func(rawID string) (*protocol.Message, error) {
		// Request IDs are compared using the gateway's canonical ID key so string and
		// numeric identifiers cannot be confused.
		wantKey := (&protocol.Message{ID: json.RawMessage(rawID)}).IDKey()
		deadline := time.NewTimer(time.Duration(cfg.Gateway.RequestTimeoutMS) * time.Millisecond)
		defer deadline.Stop()
		for {
			select {
			case res, ok := <-lines:
				if !ok {
					return nil, errors.New("upstream closed stdout before responding")
				}
				if res.err != nil {
					return nil, res.err
				}
				if len(bytes.TrimSpace(res.line)) == 0 {
					continue
				}
				msg, perr := protocol.ParseMessage(res.line, cfg.Gateway.MaxMessageBytes, cfg.Gateway.MaxJSONDepth)
				if perr != nil {
					continue
				}
				if msg.IsResponse() && msg.IDKey() == wantKey {
					return msg, nil
				}
				// Ignore server notifications and server-initiated requests during discovery.
			case <-deadline.C:
				return nil, errors.New("timed out waiting for upstream response")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	initID := `"kv-discovery-1"`
	initParams, _ := json.Marshal(map[string]any{
		"protocolVersion": protoVer,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "kernveil-tools-cli", "version": Version},
	})
	if err := send(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(initID),
		Method:  "initialize",
		Params:  initParams,
	}); err != nil {
		return nil, fmt.Errorf("send initialize: %w", err)
	}
	initResp, err := readResponse(initID)
	if err != nil {
		return nil, fmt.Errorf("initialize: %w (upstream stderr: %s)", err, strings.TrimSpace(proc.RecentStderr()))
	}
	if initResp.Error != nil {
		return nil, fmt.Errorf("upstream rejected initialize: %s", initResp.Error.Message)
	}
	if err := send(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		Method:  "notifications/initialized",
	}); err != nil {
		return nil, fmt.Errorf("send initialized: %w", err)
	}

	store := catalog.NewStore(catalog.Limits{
		MaxTools:            cfg.Catalog.MaxTools,
		MaxSchemaBytes:      cfg.Catalog.MaxSchemaBytes,
		MaxDescriptionBytes: cfg.Catalog.MaxDescriptionBytes,
		MaxTotalBytes:       cfg.Catalog.MaxTotalBytes,
		MaxPages:            cfg.Catalog.MaxPages,
	})

	var all []catalog.ToolDef
	cursor := ""
	pages := 0
	for {
		if pages >= cfg.Catalog.MaxPages {
			return nil, fmt.Errorf("tools/list pagination exceeded max_pages (%d); catalog incomplete", cfg.Catalog.MaxPages)
		}
		params := json.RawMessage(nil)
		if cursor != "" {
			params, _ = json.Marshal(map[string]any{"cursor": cursor})
		}
		pageID := fmt.Sprintf("%q", fmt.Sprintf("kv-discovery-list-%d", pages+2))
		if err := send(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(pageID),
			Method:  "tools/list",
			Params:  params,
		}); err != nil {
			return nil, fmt.Errorf("send tools/list: %w", err)
		}
		resp, err := readResponse(pageID)
		if err != nil {
			return nil, fmt.Errorf("tools/list: %w (upstream stderr: %s)", err, strings.TrimSpace(proc.RecentStderr()))
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("upstream tools/list error: %s", resp.Error.Message)
		}
		page, err := catalog.DecodeToolsListResult(resp.Result, cfg.Catalog.MaxTools)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Tools...)
		if len(all) > cfg.Catalog.MaxTools {
			return nil, fmt.Errorf("tool count exceeds catalog.max_tools (%d)", cfg.Catalog.MaxTools)
		}
		pages++
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" {
			break
		}
	}

	snap, err := store.Publish(cfg.Gateway.ServerID, protoVer, all, true, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	res := &DiscoveryResult{
		ServerID:        cfg.Gateway.ServerID,
		ProtocolVersion: protoVer,
		Generation:      snap.Generation,
		Complete:        true,
		Pages:           pages,
		Tools:           snap.Entries,
		ToolStates:      make(map[string]tooltrust.State, len(snap.Entries)),
	}
	if trust != nil {
		res.Trust = trust.List()
		for _, e := range snap.Entries {
			state, _ := trust.Evaluate(cfg.Gateway.ServerID, e.Name, e.Fingerprint)
			res.ToolStates[e.Name] = state
		}
	}
	return res, nil
}
