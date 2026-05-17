// Package mcp implements a Model Context Protocol (MCP) server with stdio,
// SSE, and streamable-HTTP transports.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"sync"
)

// JSON-RPC 2.0 types.

// Request is a JSON-RPC 2.0 request.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

// MCP protocol types.

type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ToolsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

type ResourcesCapability struct {
	Subscribe   bool `json:"subscribe,omitempty"`
	ListChanged bool `json:"listChanged,omitempty"`
}

type PromptsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

type Capabilities struct {
	Tools     *ToolsCapability     `json:"tools,omitempty"`
	Resources *ResourcesCapability `json:"resources,omitempty"`
	Prompts   *PromptsCapability   `json:"prompts,omitempty"`
}

type InitializeParams struct {
	ProtocolVersion string          `json:"protocolVersion"`
	ClientInfo      ClientInfo      `json:"clientInfo"`
	Capabilities    json.RawMessage `json:"capabilities"`
}

type InitializeResult struct {
	ProtocolVersion string       `json:"protocolVersion"`
	ServerInfo      ServerInfo   `json:"serverInfo"`
	Capabilities    Capabilities `json:"capabilities"`
	Instructions    string       `json:"instructions,omitempty"`
}

// Tool types.

// ToolDef is the definition of an MCP tool.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ToolHandler is a function that handles a tool call.
type ToolHandler func(ctx context.Context, args map[string]any) ([]ContentBlock, error)

// ContentBlock is a content block returned by a tool or resource.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// ToolCallParams are the parameters for a tools/call request.
type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// ToolCallResult is the result of a tools/call request.
type ToolCallResult struct {
	Content []ContentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

// ToolListResult is the result of a tools/list request.
type ToolListResult struct {
	Tools []ToolDef `json:"tools"`
}

// Resource types.

// ResourceDef is the definition of an MCP resource.
type ResourceDef struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceHandler is a function that handles a resource read.
type ResourceHandler func(ctx context.Context, uri string) ([]ResourceContent, error)

// ResourceContent is the content of a resource.
type ResourceContent struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
}

// ResourceListResult is the result of a resources/list request.
type ResourceListResult struct {
	Resources []ResourceDef `json:"resources"`
}

// ResourceReadParams are the parameters for a resources/read request.
type ResourceReadParams struct {
	URI string `json:"uri"`
}

// ResourceReadResult is the result of a resources/read request.
type ResourceReadResult struct {
	Contents []ResourceContent `json:"contents"`
}

// Prompt types.

// PromptArgument is an argument definition for a prompt.
type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// PromptDef is the definition of an MCP prompt.
type PromptDef struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

// PromptHandler is a function that handles a prompts/get request.
type PromptHandler func(ctx context.Context, args map[string]string) (*PromptGetResult, error)

// PromptMessage is a message in a prompt result.
type PromptMessage struct {
	Role    string       `json:"role"`
	Content ContentBlock `json:"content"`
}

// PromptGetResult is the result of a prompts/get request.
type PromptGetResult struct {
	Description string          `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
}

// PromptGetParams are the parameters for a prompts/get request.
type PromptGetParams struct {
	Name      string            `json:"name"`
	Arguments map[string]string `json:"arguments,omitempty"`
}

// PromptListResult is the result of a prompts/list request.
type PromptListResult struct {
	Prompts []PromptDef `json:"prompts"`
}

// Registry entry types (private).
type toolEntry struct {
	def     ToolDef
	handler ToolHandler
}

type resourceEntry struct {
	def     ResourceDef
	handler ResourceHandler
}

type promptEntry struct {
	def     PromptDef
	handler PromptHandler
}

// Server is an MCP server.
type Server struct {
	name       string
	version    string
	logger     *log.Logger
	tools      []toolEntry
	resources  []resourceEntry
	prompts    []promptEntry
	routerMode bool
	mu         sync.RWMutex
}

// NewServer creates a new MCP server.
func NewServer(name, version string, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Server{
		name:    name,
		version: version,
		logger:  logger,
	}
}

// RegisterTool registers a tool with its handler.
func (s *Server) RegisterTool(def ToolDef, h ToolHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tools = append(s.tools, toolEntry{def: def, handler: h})
}

// RegisterResource registers a resource with its handler.
func (s *Server) RegisterResource(def ResourceDef, h ResourceHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resources = append(s.resources, resourceEntry{def: def, handler: h})
}

// RegisterPrompt registers a prompt with its handler.
func (s *Server) RegisterPrompt(def PromptDef, h PromptHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prompts = append(s.prompts, promptEntry{def: def, handler: h})
}

// SetRouterMode enables or disables router mode.
func (s *Server) SetRouterMode(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routerMode = on
}

// Run is the stdio transport. It reads newline-delimited JSON-RPC 2.0 from r
// and writes responses to w.
func (s *Server) Run(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	enc := json.NewEncoder(w)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				return err
			}
			return nil
		}

		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			s.logger.Printf("parse request: %v", err)
			resp := Response{
				JSONRPC: "2.0",
				Error:   &RPCError{Code: -32700, Message: "Parse error"},
			}
			_ = enc.Encode(resp)
			continue
		}

		// Skip notifications.
		if req.ID == nil && req.Method == "notifications/initialized" {
			continue
		}
		if req.ID == nil {
			// Other notifications: skip without response.
			continue
		}

		resp := s.dispatch(ctx, req)
		if err := enc.Encode(resp); err != nil {
			s.logger.Printf("encode response: %v", err)
		}
	}
}
