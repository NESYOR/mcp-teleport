package mcp

import (
	"context"
	"encoding/json"
	"strings"
)

const protoVersion = "2024-11-05"

const serverInstructions = "MCP server for Teleport cluster analysis. Use teleport.* tools to inspect " +
	"cluster health, RBAC, PKI, audit logs, and configuration."

// dispatch routes a JSON-RPC 2.0 request to the appropriate handler.
func (s *Server) dispatch(ctx context.Context, req Request) Response {
	base := Response{JSONRPC: "2.0", ID: req.ID}

	var result any
	var rpcErr *RPCError

	switch req.Method {
	case "initialize":
		result, rpcErr = s.handleInitialize(ctx, req)
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result, rpcErr = s.handleToolsList(ctx, req)
	case "tools/call":
		result, rpcErr = s.handleToolsCall(ctx, req)
	case "resources/list":
		result, rpcErr = s.handleResourcesList(ctx, req)
	case "resources/read":
		result, rpcErr = s.handleResourcesRead(ctx, req)
	case "prompts/list":
		result, rpcErr = s.handlePromptsList(ctx, req)
	case "prompts/get":
		result, rpcErr = s.handlePromptsGet(ctx, req)
	default:
		rpcErr = &RPCError{Code: -32601, Message: "Method not found: " + req.Method}
	}

	base.Result = result
	base.Error = rpcErr
	return base
}

func (s *Server) handleInitialize(ctx context.Context, req Request) (any, *RPCError) {
	result := InitializeResult{
		ProtocolVersion: protoVersion,
		ServerInfo: ServerInfo{
			Name:    s.name,
			Version: s.version,
		},
		Capabilities: Capabilities{
			Tools:     &ToolsCapability{},
			Resources: &ResourcesCapability{},
			Prompts:   &PromptsCapability{},
		},
		Instructions: serverInstructions,
	}
	return result, nil
}

// normToolName normalises a tool name by lowercasing and replacing dots/hyphens with underscores.
func normToolName(s string) string {
	r := strings.NewReplacer(".", "_", "-", "_")
	return strings.ToLower(r.Replace(s))
}

func (s *Server) handleToolsList(ctx context.Context, req Request) (any, *RPCError) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.routerMode {
		return ToolListResult{
			Tools: []ToolDef{
				{
					Name:        "teleport_help",
					Description: "List available Teleport tools, optionally filtered by a substring.",
					InputSchema: map[string]any{
						"type": "object",
						"properties": map[string]any{
							"filter": map[string]any{"type": "string", "description": "Substring to filter tool names"},
						},
					},
				},
				{
					Name:        "teleport_invoke",
					Description: "Invoke a specific Teleport tool by name with its arguments.",
					InputSchema: map[string]any{
						"type":     "object",
						"required": []string{"tool"},
						"properties": map[string]any{
							"tool": map[string]any{"type": "string", "description": "Tool name to invoke"},
							"args": map[string]any{"type": "object", "description": "Tool arguments"},
						},
					},
				},
			},
		}, nil
	}

	tools := make([]ToolDef, 0, len(s.tools))
	for _, t := range s.tools {
		def := t.def
		def.Name = normToolName(def.Name)
		tools = append(tools, def)
	}
	return ToolListResult{Tools: tools}, nil
}

func (s *Server) handleToolsCall(ctx context.Context, req Request) (any, *RPCError) {
	var params ToolCallParams
	if req.Params != nil {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &RPCError{Code: -32602, Message: "Invalid params: " + err.Error()}
		}
	}

	s.mu.RLock()
	routerMode := s.routerMode
	s.mu.RUnlock()

	// Router mode: intercept teleport_help and teleport_invoke.
	if routerMode {
		switch normToolName(params.Name) {
		case "teleport_help":
			return s.handleTeleportHelp(ctx, params.Arguments), nil
		case "teleport_invoke":
			return s.handleTeleportInvoke(ctx, params.Arguments)
		}
	}

	handler := s.findTool(params.Name)
	if handler == nil {
		return nil, &RPCError{Code: -32601, Message: "Tool not found: " + params.Name}
	}

	args := params.Arguments
	if args == nil {
		args = map[string]any{}
	}

	content, err := handler(ctx, args)
	if err != nil {
		return ToolCallResult{
			Content: []ContentBlock{{Type: "text", Text: err.Error()}},
			IsError: true,
		}, nil
	}
	return ToolCallResult{Content: content}, nil
}

// findTool resolves a tool name using exact match then suffix match.
func (s *Server) findTool(name string) ToolHandler {
	s.mu.RLock()
	defer s.mu.RUnlock()

	normName := normToolName(name)

	// 1. Exact match on normalised name.
	for _, t := range s.tools {
		if normToolName(t.def.Name) == normName {
			return t.handler
		}
	}

	// 2. Suffix match: registered normalised name is a suffix of the requested normalised name.
	for _, t := range s.tools {
		registered := normToolName(t.def.Name)
		if strings.HasSuffix(normName, "_"+registered) || strings.HasSuffix(normName, registered) {
			return t.handler
		}
	}

	return nil
}

// handleTeleportHelp lists tools filtered by an optional substring.
func (s *Server) handleTeleportHelp(ctx context.Context, args map[string]any) ToolCallResult {
	filter, _ := args["filter"].(string)
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []map[string]any
	for _, t := range s.tools {
		name := normToolName(t.def.Name)
		if filter == "" || strings.Contains(name, strings.ToLower(filter)) {
			result = append(result, map[string]any{
				"name":        name,
				"description": t.def.Description,
				"inputSchema": t.def.InputSchema,
			})
		}
	}

	data, _ := json.Marshal(result)
	return ToolCallResult{Content: []ContentBlock{{Type: "text", Text: string(data)}}}
}

// handleTeleportInvoke dispatches to a sub-tool by name.
func (s *Server) handleTeleportInvoke(ctx context.Context, args map[string]any) (ToolCallResult, *RPCError) {
	toolName, _ := args["tool"].(string)
	if toolName == "" {
		return ToolCallResult{}, &RPCError{Code: -32602, Message: "tool argument required"}
	}

	toolArgs, _ := args["args"].(map[string]any)
	if toolArgs == nil {
		toolArgs = map[string]any{}
	}

	handler := s.findTool(toolName)
	if handler == nil {
		return ToolCallResult{}, &RPCError{Code: -32601, Message: "Tool not found: " + toolName}
	}

	content, err := handler(ctx, toolArgs)
	if err != nil {
		return ToolCallResult{
			Content: []ContentBlock{{Type: "text", Text: err.Error()}},
			IsError: true,
		}, nil
	}
	return ToolCallResult{Content: content}, nil
}

func (s *Server) handleResourcesList(ctx context.Context, req Request) (any, *RPCError) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	defs := make([]ResourceDef, 0, len(s.resources))
	for _, r := range s.resources {
		defs = append(defs, r.def)
	}
	return ResourceListResult{Resources: defs}, nil
}

func (s *Server) handleResourcesRead(ctx context.Context, req Request) (any, *RPCError) {
	var params ResourceReadParams
	if req.Params != nil {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &RPCError{Code: -32602, Message: "Invalid params: " + err.Error()}
		}
	}

	s.mu.RLock()
	var handler ResourceHandler
	for _, r := range s.resources {
		if r.def.URI == params.URI {
			handler = r.handler
			break
		}
	}
	s.mu.RUnlock()

	if handler == nil {
		return nil, &RPCError{Code: -32601, Message: "Resource not found: " + params.URI}
	}

	contents, err := handler(ctx, params.URI)
	if err != nil {
		return nil, &RPCError{Code: -32603, Message: err.Error()}
	}
	return ResourceReadResult{Contents: contents}, nil
}

func (s *Server) handlePromptsList(ctx context.Context, req Request) (any, *RPCError) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	defs := make([]PromptDef, 0, len(s.prompts))
	for _, p := range s.prompts {
		defs = append(defs, p.def)
	}
	return PromptListResult{Prompts: defs}, nil
}

func (s *Server) handlePromptsGet(ctx context.Context, req Request) (any, *RPCError) {
	var params PromptGetParams
	if req.Params != nil {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &RPCError{Code: -32602, Message: "Invalid params: " + err.Error()}
		}
	}

	s.mu.RLock()
	var handler PromptHandler
	for _, p := range s.prompts {
		if p.def.Name == params.Name {
			handler = p.handler
			break
		}
	}
	s.mu.RUnlock()

	if handler == nil {
		return nil, &RPCError{Code: -32601, Message: "Prompt not found: " + params.Name}
	}

	result, err := handler(ctx, params.Arguments)
	if err != nil {
		return nil, &RPCError{Code: -32603, Message: err.Error()}
	}
	return result, nil
}
