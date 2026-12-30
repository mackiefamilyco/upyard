package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mackiefamilyco/upyard/internal/metrics"
	"github.com/mackiefamilyco/upyard/internal/state"
	"github.com/mackiefamilyco/upyard/internal/version"
)

const (
	// DefaultProtocolVersion is the MCP protocol version returned by default.
	DefaultProtocolVersion = "2025-03-26"

	// ServerName is reported in MCP serverInfo.
	ServerName = "upyard"

	defaultListLimit = 100
	maxListLimit     = 500
	maxStdioLineSize = 1 << 20 // 1 MiB
	maxTextRunes     = 200
)

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

var instanceNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Server handles the read-only MCP JSON-RPC protocol subset.
type Server struct {
	provider   SnapshotProvider
	configured map[string]struct{}
	logger     *slog.Logger
}

// NewServer constructs a read-only MCP Server backed by provider.
func NewServer(provider SnapshotProvider, logger *slog.Logger) (*Server, error) {
	if provider == nil {
		return nil, errors.New("mcp snapshot provider is required")
	}
	if logger == nil {
		logger = slog.Default()
	}

	names := provider.ConfiguredInstances()
	configured := make(map[string]struct{}, len(names))
	for _, n := range names {
		configured[n] = struct{}{}
	}

	return &Server{
		provider:   provider,
		configured: configured,
		logger:     logger,
	}, nil
}

// ServeStdio reads newline-delimited JSON-RPC requests from r and writes
// newline-delimited JSON-RPC responses to w until EOF or ctx cancellation.
// Logs are written exclusively via the server's slog.Logger (stderr).
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var writeMu sync.Mutex

	writeLine := func(data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if _, err := w.Write(data); err != nil {
			return err
		}
		_, err := w.Write([]byte("\n"))
		return err
	}

	for {
		if ctx.Err() != nil {
			return nil
		}

		line, err := readBoundedLine(br, maxStdioLineSize)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(bytes.TrimSpace(line)) == 0 {
					return nil
				}
				// Process final line without trailing newline.
				respBytes := s.HandleJSON(ctx, line)
				if respBytes != nil {
					if werr := writeLine(respBytes); werr != nil {
						return werr
					}
				}
				return nil
			}
			if errors.Is(err, errLineTooLong) {
				resp := rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &RPCError{Code: CodeInvalidRequest, Message: "request line exceeds maximum size"},
				}
				b, _ := json.Marshal(resp)
				if werr := writeLine(b); werr != nil {
					return werr
				}
				continue
			}
			return err
		}

		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}

		respBytes := s.HandleJSON(ctx, line)
		if respBytes != nil {
			if werr := writeLine(respBytes); werr != nil {
				return werr
			}
		}
	}
}

var errLineTooLong = errors.New("line exceeds maximum size")

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			return buf.Bytes(), err
		}
		if buf.Len()+len(chunk) > maxBytes {
			// Drain remaining bytes of the oversized line.
			for isPrefix {
				_, isPrefix, err = br.ReadLine()
				if err != nil {
					return nil, err
				}
			}
			return nil, errLineTooLong
		}
		buf.Write(chunk)
		if !isPrefix {
			return buf.Bytes(), nil
		}
	}
}

// HandleJSON parses and dispatches a single JSON-RPC 2.0 message. It returns
// nil when the message is a notification that expects no response.
func (s *Server) HandleJSON(ctx context.Context, raw []byte) []byte {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return marshalResponse(rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &RPCError{Code: CodeParseError, Message: "parse error"},
		})
	}

	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		id := normalizeID(req.ID)
		return marshalResponse(rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &RPCError{Code: CodeInvalidRequest, Message: "invalid JSON-RPC 2.0 request"},
		})
	}

	isNotification := len(bytes.TrimSpace(req.ID)) == 0
	if isNotification {
		switch req.Method {
		case "notifications/initialized", "notifications/cancelled":
			return nil
		default:
			// Notifications never receive a JSON-RPC response per spec.
			return nil
		}
	}

	id := normalizeID(req.ID)
	result, rpcErr := s.dispatch(ctx, req.Method, req.Params)
	if rpcErr != nil {
		return marshalResponse(rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   rpcErr,
		})
	}

	return marshalResponse(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func normalizeID(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	return trimmed
}

func marshalResponse(resp rpcResponse) []byte {
	b, err := json.Marshal(resp)
	if err != nil {
		fallback, _ := json.Marshal(rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(resp.ID),
			Error:   &RPCError{Code: CodeInternalError, Message: "internal serialization error"},
		})
		return fallback
	}
	return b
}

func (s *Server) dispatch(ctx context.Context, method string, params json.RawMessage) (any, *RPCError) {
	switch method {
	case "initialize":
		return s.handleInitialize(params)
	case "notifications/initialized":
		return map[string]any{}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": toolDefinitions()}, nil
	case "tools/call":
		return s.handleToolsCall(ctx, params)
	default:
		return nil, &RPCError{Code: CodeMethodNotFound, Message: fmt.Sprintf("method not found: %s", method)}
	}
}

func (s *Server) handleInitialize(params json.RawMessage) (any, *RPCError) {
	protoVersion := DefaultProtocolVersion
	if len(bytes.TrimSpace(params)) > 0 {
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if err := json.Unmarshal(params, &initParams); err != nil {
			return nil, invalidArgumentsError("malformed initialize params")
		}
		switch strings.TrimSpace(initParams.ProtocolVersion) {
		case "2024-11-05", "2025-03-26", "2025-06-18":
			protoVersion = strings.TrimSpace(initParams.ProtocolVersion)
		}
	}

	return map[string]any{
		"protocolVersion": protoVersion,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    ServerName,
			"version": version.Version,
		},
	}, nil
}

func toolDefinitions() []toolDefinition {
	ro := toolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}

	return []toolDefinition{
		{
			Name:        "list_instances",
			Description: "List configured Uptime Kuma instances and their current reachability, poll timestamps, error class, and monitor counts (read-only).",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
			Annotations: ro,
		},
		{
			Name:        "list_monitors",
			Description: "List monitors across configured Uptime Kuma instances sorted down-first, with optional filtering by configured instance NAME, status, monitor name substring, and limit/offset pagination (read-only).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{
						"type":        "string",
						"description": "Optional configured instance NAME (never a URL, host:port, or path).",
					},
					"status": map[string]any{
						"type":        "string",
						"enum":        []string{"down", "pending", "unknown", "maintenance", "up"},
						"description": "Optional monitor status filter.",
					},
					"name": map[string]any{
						"type":        "string",
						"description": "Optional case-insensitive monitor name substring filter.",
					},
					"limit": map[string]any{
						"type":        "integer",
						"minimum":     1,
						"maximum":     maxListLimit,
						"default":     defaultListLimit,
						"description": "Maximum number of monitors to return (1-500).",
					},
					"offset": map[string]any{
						"type":        "integer",
						"minimum":     0,
						"default":     0,
						"description": "Number of monitors to skip for pagination.",
					},
				},
				"additionalProperties": false,
			},
			Annotations: ro,
		},
		{
			Name:        "get_monitor",
			Description: "Get detailed read-only status, certificate info, uptime ratios, tags, and in-memory history for a single monitor identified by configured instance NAME plus monitor id or exact name.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{
						"type":        "string",
						"description": "Configured instance NAME (required; never a URL, host:port, or path).",
					},
					"id": map[string]any{
						"type":        "string",
						"description": "Monitor ID (at least one of id or name is required).",
					},
					"name": map[string]any{
						"type":        "string",
						"description": "Exact monitor name (at least one of id or name is required).",
					},
				},
				"required":             []string{"instance"},
				"additionalProperties": false,
			},
			Annotations: ro,
		},
		{
			Name:        "summary",
			Description: "Return aggregate monitor counts (down, pending, unknown, maintenance, up) and instance reachability counts across all configured instances or one named instance (read-only).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{
						"type":        "string",
						"description": "Optional configured instance NAME (never a URL, host:port, or path).",
					},
				},
				"additionalProperties": false,
			},
			Annotations: ro,
		},
	}
}

func (s *Server) handleToolsCall(ctx context.Context, params json.RawMessage) (any, *RPCError) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, invalidArgumentsError("tools/call requires params")
	}

	var callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := decodeStrictJSON(params, &callParams); err != nil {
		return nil, invalidArgumentsError("malformed tools/call params")
	}

	args := bytes.TrimSpace(callParams.Arguments)
	if len(args) == 0 || bytes.Equal(args, []byte("null")) {
		args = []byte("{}")
	}

	switch callParams.Name {
	case "list_instances":
		return s.toolListInstances(ctx, args)
	case "list_monitors":
		return s.toolListMonitors(ctx, args)
	case "get_monitor":
		return s.toolGetMonitor(ctx, args)
	case "summary":
		return s.toolSummary(ctx, args)
	default:
		return nil, invalidArgumentsError("unknown tool name")
	}
}

type mcpInstanceInfo struct {
	Name         string `json:"name"`
	Status       string `json:"status"`
	Stale        bool   `json:"stale"`
	LastPoll     string `json:"last_poll,omitempty"`
	LastSuccess  string `json:"last_success,omitempty"`
	ErrorClass   string `json:"error_class,omitempty"`
	MonitorCount int    `json:"monitor_count"`
}

type mcpMonitorInfo struct {
	Instance          string             `json:"instance"`
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Type              string             `json:"type,omitempty"`
	Status            string             `json:"status"`
	ResponseTimeMS    *float64           `json:"response_time_ms,omitempty"`
	URL               string             `json:"url,omitempty"`
	Hostname          string             `json:"hostname,omitempty"`
	Port              string             `json:"port,omitempty"`
	CertDaysRemaining *float64           `json:"cert_days_remaining,omitempty"`
	CertValid         *bool              `json:"cert_valid,omitempty"`
	UptimeRatios      map[string]float64 `json:"uptime_ratios,omitempty"`
	Tags              []string           `json:"tags,omitempty"`
}

type mcpMonitorDetail struct {
	mcpMonitorInfo
	InstanceStatus string               `json:"instance_status"`
	Stale          bool                 `json:"stale"`
	LastPoll       string               `json:"last_poll,omitempty"`
	LastSuccess    string               `json:"last_success,omitempty"`
	History        []state.StatusSample `json:"history,omitempty"`
}

type mcpSummaryCounts struct {
	Down                 int `json:"down"`
	Pending              int `json:"pending"`
	Unknown              int `json:"unknown"`
	Maintenance          int `json:"maintenance"`
	Up                   int `json:"up"`
	TotalMonitors        int `json:"total_monitors"`
	InstancesReachable   int `json:"instances_reachable"`
	InstancesUnreachable int `json:"instances_unreachable"`
	TotalInstances       int `json:"total_instances"`
}

func (s *Server) toolListInstances(ctx context.Context, rawArgs []byte) (any, *RPCError) {
	var args struct{}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return nil, invalidArgumentsError("list_instances accepts no arguments")
	}

	snap, err := s.provider.Snapshot(ctx, "")
	if err != nil {
		return nil, &RPCError{Code: CodeInternalError, Message: "failed to collect instance snapshot"}
	}

	instances := make([]mcpInstanceInfo, 0, len(snap.Instances))
	for _, inst := range snap.Instances {
		info, _ := buildMCPInstanceInfo(inst)
		instances = append(instances, info)
	}

	payload := map[string]any{
		"generated_at": snap.GeneratedAt.UTC().Format(time.RFC3339),
		"instances":    instances,
	}
	return jsonToolResult(payload, false)
}

func (s *Server) toolListMonitors(ctx context.Context, rawArgs []byte) (any, *RPCError) {
	var args struct {
		Instance string `json:"instance"`
		Status   string `json:"status"`
		Name     string `json:"name"`
		Limit    *int   `json:"limit"`
		Offset   *int   `json:"offset"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return nil, invalidArgumentsError("malformed list_monitors arguments")
	}

	if args.Instance != "" {
		if rpcErr := s.validateInstanceArg(args.Instance); rpcErr != nil {
			return nil, rpcErr
		}
	}

	statusFilter := ""
	if args.Status != "" {
		statusFilter = strings.ToLower(strings.TrimSpace(args.Status))
		switch metrics.Status(statusFilter) {
		case metrics.StatusDown, metrics.StatusPending, metrics.StatusUnknown, metrics.StatusMaintenance, metrics.StatusUp:
		default:
			return nil, invalidArgumentsError("status must be one of down, pending, unknown, maintenance, up")
		}
	}

	if len([]rune(args.Name)) > maxTextRunes {
		return nil, invalidArgumentsError("name filter exceeds maximum length")
	}
	nameSubstr := strings.ToLower(strings.TrimSpace(args.Name))

	limit := defaultListLimit
	if args.Limit != nil {
		if *args.Limit < 1 || *args.Limit > maxListLimit {
			return nil, invalidArgumentsError(fmt.Sprintf("limit must be between 1 and %d", maxListLimit))
		}
		limit = *args.Limit
	}

	offset := 0
	if args.Offset != nil {
		if *args.Offset < 0 {
			return nil, invalidArgumentsError("offset must be >= 0")
		}
		offset = *args.Offset
	}

	snap, err := s.provider.Snapshot(ctx, args.Instance)
	if err != nil {
		return nil, &RPCError{Code: CodeInternalError, Message: "failed to collect monitor snapshot"}
	}

	all := make([]mcpMonitorInfo, 0)
	for _, inst := range snap.Instances {
		if args.Instance != "" && inst.Name != args.Instance {
			continue
		}
		_, healthy := buildMCPInstanceInfo(inst)
		for _, m := range inst.Monitors {
			info := buildMCPMonitorInfo(inst.Name, m.Monitor, !healthy)
			if statusFilter != "" && info.Status != statusFilter {
				continue
			}
			if nameSubstr != "" && !strings.Contains(strings.ToLower(info.Name), nameSubstr) {
				continue
			}
			all = append(all, info)
		}
	}

	sortMonitorsDownFirst(all)

	total := len(all)
	start := min(offset, total)
	end := min(start+limit, total)
	page := all[start:end]

	payload := map[string]any{
		"generated_at": snap.GeneratedAt.UTC().Format(time.RFC3339),
		"total":        total,
		"limit":        limit,
		"offset":       offset,
		"returned":     len(page),
		"monitors":     page,
	}
	return jsonToolResult(payload, false)
}

func (s *Server) toolGetMonitor(ctx context.Context, rawArgs []byte) (any, *RPCError) {
	var args struct {
		Instance string `json:"instance"`
		ID       string `json:"id"`
		Name     string `json:"name"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return nil, invalidArgumentsError("malformed get_monitor arguments")
	}

	if rpcErr := s.validateInstanceArg(args.Instance); rpcErr != nil {
		return nil, rpcErr
	}

	id := strings.TrimSpace(args.ID)
	name := strings.TrimSpace(args.Name)
	if id == "" && name == "" {
		return nil, invalidArgumentsError("get_monitor requires at least one of id or name")
	}
	if len([]rune(id)) > 64 || len([]rune(name)) > maxTextRunes {
		return nil, invalidArgumentsError("monitor id or name exceeds maximum length")
	}

	snap, err := s.provider.Snapshot(ctx, args.Instance)
	if err != nil {
		return nil, &RPCError{Code: CodeInternalError, Message: "failed to collect monitor snapshot"}
	}

	for _, inst := range snap.Instances {
		if inst.Name != args.Instance {
			continue
		}
		instInfo, healthy := buildMCPInstanceInfo(inst)
		for _, m := range inst.Monitors {
			info := buildMCPMonitorInfo(inst.Name, m.Monitor, !healthy)
			if id != "" && info.ID != id {
				continue
			}
			if name != "" && info.Name != name {
				continue
			}

			detail := mcpMonitorDetail{
				mcpMonitorInfo: info,
				InstanceStatus: instInfo.Status,
				Stale:          instInfo.Stale,
				LastPoll:       instInfo.LastPoll,
				LastSuccess:    instInfo.LastSuccess,
				History:        sanitizeHistory(m.History),
			}
			return jsonToolResult(map[string]any{
				"generated_at": snap.GeneratedAt.UTC().Format(time.RFC3339),
				"monitor":      detail,
			}, false)
		}
	}

	return jsonToolResult(map[string]any{
		"error":   "monitor_not_found",
		"message": "no matching monitor found in the specified instance",
	}, true)
}

func (s *Server) toolSummary(ctx context.Context, rawArgs []byte) (any, *RPCError) {
	var args struct {
		Instance string `json:"instance"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return nil, invalidArgumentsError("malformed summary arguments")
	}

	if args.Instance != "" {
		if rpcErr := s.validateInstanceArg(args.Instance); rpcErr != nil {
			return nil, rpcErr
		}
	}

	snap, err := s.provider.Snapshot(ctx, args.Instance)
	if err != nil {
		return nil, &RPCError{Code: CodeInternalError, Message: "failed to collect summary snapshot"}
	}

	var counts mcpSummaryCounts
	instances := make([]mcpInstanceInfo, 0, len(snap.Instances))

	for _, inst := range snap.Instances {
		if args.Instance != "" && inst.Name != args.Instance {
			continue
		}
		instInfo, healthy := buildMCPInstanceInfo(inst)
		instances = append(instances, instInfo)
		counts.TotalInstances++
		if healthy {
			counts.InstancesReachable++
		} else {
			counts.InstancesUnreachable++
		}

		for _, m := range inst.Monitors {
			info := buildMCPMonitorInfo(inst.Name, m.Monitor, !healthy)
			counts.TotalMonitors++
			switch metrics.Status(info.Status) {
			case metrics.StatusDown:
				counts.Down++
			case metrics.StatusPending:
				counts.Pending++
			case metrics.StatusMaintenance:
				counts.Maintenance++
			case metrics.StatusUp:
				counts.Up++
			default:
				counts.Unknown++
			}
		}
	}

	payload := map[string]any{
		"generated_at": snap.GeneratedAt.UTC().Format(time.RFC3339),
		"summary":      counts,
		"instances":    instances,
	}
	return jsonToolResult(payload, false)
}

// validateInstanceArg ensures an instance argument is strictly a configured
// instance NAME and rejects anything resembling a URL, host:port, or path.
func (s *Server) validateInstanceArg(raw string) *RPCError {
	if raw == "" {
		return invalidArgumentsError("instance name is required")
	}
	if strings.TrimSpace(raw) != raw {
		return invalidArgumentsError("instance must be a configured instance name without surrounding whitespace")
	}
	if strings.Contains(raw, "://") ||
		strings.ContainsAny(raw, "/\\:?#@ \t\r\n") ||
		strings.Contains(raw, "..") {
		return invalidArgumentsError("instance must be a configured instance name, not a URL, host:port, or path")
	}
	if !instanceNameRE.MatchString(raw) {
		return invalidArgumentsError("instance must be a configured instance name")
	}
	if _, ok := s.configured[raw]; !ok {
		return invalidArgumentsError("unknown configured instance name")
	}
	return nil
}

func invalidArgumentsError(detail string) *RPCError {
	return &RPCError{
		Code:    CodeInvalidParams,
		Message: "invalid_arguments: " + detail,
		Data:    map[string]string{"code": "invalid_arguments"},
	}
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func jsonToolResult(payload any, isError bool) (callToolResult, *RPCError) {
	b, err := json.Marshal(payload)
	if err != nil {
		return callToolResult{}, &RPCError{Code: CodeInternalError, Message: "failed to serialize tool response"}
	}
	return callToolResult{
		Content: []textContent{
			{
				Type: "text",
				Text: string(b),
			},
		},
		IsError: isError,
	}, nil
}

func buildMCPInstanceInfo(inst state.InstanceSnapshot) (mcpInstanceInfo, bool) {
	healthy := inst.Status == state.InstanceStatusHealthy && !inst.Stale
	status := "unreachable"
	if healthy {
		status = "reachable"
	}

	lastPoll := ""
	if !inst.LastPoll.IsZero() {
		lastPoll = inst.LastPoll.UTC().Format(time.RFC3339)
	}
	lastSuccess := ""
	if !inst.LastSuccess.IsZero() {
		lastSuccess = inst.LastSuccess.UTC().Format(time.RFC3339)
	}

	return mcpInstanceInfo{
		Name:         metrics.SanitizeText(inst.Name, 64),
		Status:       status,
		Stale:        inst.Stale,
		LastPoll:     lastPoll,
		LastSuccess:  lastSuccess,
		ErrorClass:   metrics.SanitizeText(inst.LastErrorClass, 64),
		MonitorCount: len(inst.Monitors),
	}, healthy
}

func buildMCPMonitorInfo(instanceName string, m metrics.Monitor, forceUnknown bool) mcpMonitorInfo {
	status := normalizeStatus(m.Status)
	if forceUnknown {
		status = metrics.StatusUnknown
	}

	monType := metrics.SanitizeText(m.Type, 64)
	safeURL := sanitizeMonitorURL(m.URL, monType)

	var respPtr *float64
	if !forceUnknown && m.ResponseTimeMS != nil && !math.IsNaN(*m.ResponseTimeMS) && !math.IsInf(*m.ResponseTimeMS, 0) && *m.ResponseTimeMS >= 0 {
		v := *m.ResponseTimeMS
		respPtr = &v
	}

	var certDaysPtr *float64
	var certValidPtr *bool
	if !forceUnknown && m.CertDaysRemaining != nil && !math.IsNaN(*m.CertDaysRemaining) && !math.IsInf(*m.CertDaysRemaining, 0) {
		v := *m.CertDaysRemaining
		certDaysPtr = &v
		if m.CertValid != nil {
			cv := *m.CertValid
			certValidPtr = &cv
		}
	}

	var ratios map[string]float64
	if !forceUnknown && len(m.UptimeRatios) > 0 {
		ratios = make(map[string]float64, len(m.UptimeRatios))
		for k, v := range m.UptimeRatios {
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				ck := metrics.SanitizeText(k, 32)
				if ck != "" {
					ratios[ck] = v
				}
			}
		}
		if len(ratios) == 0 {
			ratios = nil
		}
	}

	return mcpMonitorInfo{
		Instance:          metrics.SanitizeText(instanceName, 64),
		ID:                metrics.SanitizeText(m.ID, 64),
		Name:              metrics.SanitizeDisplayText(m.Name),
		Type:              monType,
		Status:            string(status),
		ResponseTimeMS:    respPtr,
		URL:               safeURL,
		Hostname:          metrics.SanitizeHostname(m.Hostname),
		Port:              metrics.SanitizePort(m.Port),
		CertDaysRemaining: certDaysPtr,
		CertValid:         certValidPtr,
		UptimeRatios:      ratios,
		Tags:              formatSanitizedTags(m.Tags),
	}
}

func sanitizeMonitorURL(rawURL, monitorType string) string {
	cleaned := metrics.SanitizeURL(rawURL, monitorType)
	if cleaned == "" {
		return ""
	}
	u, err := url.Parse(cleaned)
	if err != nil || u.User != nil || u.Host == "" || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return metrics.SanitizeText(cleaned, maxTextRunes)
}

func formatSanitizedTags(tags []metrics.Tag) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		name := metrics.SanitizeTagName(t.Name)
		if name == "" {
			continue
		}
		val := metrics.SanitizeTagValue(name, t.Value)
		if val == "" {
			out = append(out, name)
		} else {
			out = append(out, metrics.SanitizeText(name+"="+val, maxTextRunes))
		}
	}
	sort.Strings(out)
	return out
}

func sanitizeHistory(samples []state.StatusSample) []state.StatusSample {
	if len(samples) == 0 {
		return nil
	}
	out := make([]state.StatusSample, len(samples))
	for i, s := range samples {
		var rt *float64
		if s.ResponseTimeMS != nil && !math.IsNaN(*s.ResponseTimeMS) && !math.IsInf(*s.ResponseTimeMS, 0) && *s.ResponseTimeMS >= 0 {
			v := *s.ResponseTimeMS
			rt = &v
		}
		out[i] = state.StatusSample{
			Timestamp:      s.Timestamp.UTC(),
			Status:         normalizeStatus(s.Status),
			ResponseTimeMS: rt,
		}
	}
	return out
}

func normalizeStatus(s metrics.Status) metrics.Status {
	switch s {
	case metrics.StatusDown, metrics.StatusPending, metrics.StatusMaintenance, metrics.StatusUp, metrics.StatusUnknown:
		return s
	default:
		return metrics.StatusUnknown
	}
}

func statusRank(status string) int {
	switch metrics.Status(status) {
	case metrics.StatusDown:
		return 0
	case metrics.StatusPending:
		return 1
	case metrics.StatusUnknown:
		return 2
	case metrics.StatusMaintenance:
		return 3
	case metrics.StatusUp:
		return 4
	default:
		return 2
	}
}

func sortMonitorsDownFirst(monitors []mcpMonitorInfo) {
	sort.Slice(monitors, func(i, j int) bool {
		ri := statusRank(monitors[i].Status)
		rj := statusRank(monitors[j].Status)
		if ri != rj {
			return ri < rj
		}
		ni := strings.ToLower(monitors[i].Name)
		nj := strings.ToLower(monitors[j].Name)
		if ni != nj {
			return ni < nj
		}
		if monitors[i].Name != monitors[j].Name {
			return monitors[i].Name < monitors[j].Name
		}
		if monitors[i].Instance != monitors[j].Instance {
			return monitors[i].Instance < monitors[j].Instance
		}
		return monitors[i].ID < monitors[j].ID
	})
}
