package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// ---- SSE transport ----

type sseSession struct {
	id     string
	send   chan []byte
	ctx    context.Context
	cancel context.CancelFunc
}

type sseHub struct {
	mu       sync.RWMutex
	sessions map[string]*sseSession
}

func newSSEHub() *sseHub {
	return &sseHub{sessions: map[string]*sseSession{}}
}

func (h *sseHub) add(sess *sseSession) {
	h.mu.Lock()
	h.sessions[sess.id] = sess
	h.mu.Unlock()
}

func (h *sseHub) remove(id string) {
	h.mu.Lock()
	delete(h.sessions, id)
	h.mu.Unlock()
}

func (h *sseHub) get(id string) *sseSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.sessions[id]
}

// RunSSE starts the SSE transport server.
func (s *Server) RunSSE(ctx context.Context, host string, port int) error {
	hub := newSSEHub()
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		setCORSHeaders(w)
		w.Write([]byte("ok"))
	})

	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		setCORSHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming not supported", http.StatusInternalServerError)
			return
		}

		sessionID := fmt.Sprintf("%d", time.Now().UnixNano())
		sessCtx, cancel := context.WithCancel(ctx)
		sess := &sseSession{
			id:     sessionID,
			send:   make(chan []byte, 64),
			ctx:    sessCtx,
			cancel: cancel,
		}
		hub.add(sess)
		defer func() {
			hub.remove(sessionID)
			cancel()
		}()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		// Send endpoint event.
		endpointURL := fmt.Sprintf("/message?sessionId=%s", sessionID)
		fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", endpointURL)
		flusher.Flush()

		for {
			select {
			case <-sessCtx.Done():
				return
			case <-r.Context().Done():
				return
			case msg, ok := <-sess.send:
				if !ok {
					return
				}
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("/message", func(w http.ResponseWriter, r *http.Request) {
		setCORSHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		sessionID := r.URL.Query().Get("sessionId")
		sess := hub.get(sessionID)
		if sess == nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}

		var req Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		w.WriteHeader(http.StatusAccepted)

		go func() {
			resp := s.dispatch(sess.ctx, req)
			data, err := json.Marshal(resp)
			if err != nil {
				return
			}
			select {
			case sess.send <- data:
			case <-sess.ctx.Done():
			}
		}()
	})

	addr := fmt.Sprintf("%s:%d", host, port)
	return s.serveHTTP(ctx, addr, mux, "SSE", fmt.Sprintf("http://%s/sse", addr))
}

// ---- Streamable-HTTP transport ----

type mcpSession struct {
	id     string
	mu     sync.Mutex
	send   chan []byte
	ctx    context.Context
	cancel context.CancelFunc
}

// RunStreamableHTTP starts the streamable-HTTP transport server.
func (s *Server) RunStreamableHTTP(ctx context.Context, host string, port int) error {
	var sessionsMu sync.RWMutex
	sessions := map[string]*mcpSession{}

	newSessionID := func() string {
		return fmt.Sprintf("mcp-%d", time.Now().UnixNano())
	}

	getSession := func(id string) *mcpSession {
		sessionsMu.RLock()
		defer sessionsMu.RUnlock()
		return sessions[id]
	}

	addSession := func(sess *mcpSession) {
		sessionsMu.Lock()
		sessions[sess.id] = sess
		sessionsMu.Unlock()
	}

	removeSession := func(id string) {
		sessionsMu.Lock()
		if sess, ok := sessions[id]; ok {
			sess.cancel()
			delete(sessions, id)
		}
		sessionsMu.Unlock()
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		setCORSHeaders(w)
		w.Write([]byte("ok"))
	})

	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		setCORSHeaders(w)

		switch r.Method {
		case http.MethodOptions:
			w.WriteHeader(http.StatusNoContent)
			return

		case http.MethodDelete:
			sessionID := r.Header.Get("Mcp-Session-Id")
			if sessionID != "" {
				removeSession(sessionID)
			}
			w.WriteHeader(http.StatusNoContent)
			return

		case http.MethodGet:
			// SSE stream for server-initiated messages.
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "streaming not supported", http.StatusInternalServerError)
				return
			}
			sessionID := r.Header.Get("Mcp-Session-Id")
			sess := getSession(sessionID)
			if sess == nil {
				http.Error(w, "session not found", http.StatusNotFound)
				return
			}

			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			for {
				select {
				case <-sess.ctx.Done():
					return
				case <-r.Context().Done():
					return
				case msg := <-sess.send:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
					flusher.Flush()
				}
			}

		case http.MethodPost:
			var req Request
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}

			sessionID := r.Header.Get("Mcp-Session-Id")
			isInit := req.Method == "initialize"

			if isInit || sessionID == "" {
				// Create new session.
				sessCtx, cancel := context.WithCancel(ctx)
				sess := &mcpSession{
					id:     newSessionID(),
					send:   make(chan []byte, 64),
					ctx:    sessCtx,
					cancel: cancel,
				}
				addSession(sess)
				sessionID = sess.id
				w.Header().Set("Mcp-Session-Id", sessionID)
			}

			acceptSSE := r.Header.Get("Accept") == "text/event-stream"

			resp := s.dispatch(ctx, req)
			data, err := json.Marshal(resp)
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}

			if acceptSSE {
				flusher, ok := w.(http.Flusher)
				if !ok {
					http.Error(w, "streaming not supported", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", data)
				flusher.Flush()
			} else {
				w.Header().Set("Content-Type", "application/json")
				w.Write(data)
			}

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	addr := fmt.Sprintf("%s:%d", host, port)
	return s.serveHTTP(ctx, addr, mux, "streamable-HTTP", fmt.Sprintf("http://%s/mcp", addr))
}

// serveHTTP starts an HTTP server and handles graceful shutdown on ctx done.
func (s *Server) serveHTTP(ctx context.Context, addr string, mux *http.ServeMux, label, info string) error {
	srv := &http.Server{
		Addr:    addr,
		Handler: mux,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Printf("%s transport listening on %s", label, info)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

// setCORSHeaders sets CORS headers on an HTTP response.
func setCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Mcp-Session-Id")
}
