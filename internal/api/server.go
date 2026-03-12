package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/zaugol/GoMTProxy/internal/stats"
	"github.com/zaugol/GoMTProxy/internal/user"
)

type Server struct {
	httpServer *http.Server
	handler    *Handler
}

type Handler struct {
	users     *user.Manager
	stats     *stats.Tracker
	proxyHost string
	proxyPort int
	apiKey    string
}

func NewHandler(um *user.Manager, st *stats.Tracker, host string, port int, apiKey string) *Handler {
	return &Handler{
		users:     um,
		stats:     st,
		proxyHost: host,
		proxyPort: port,
		apiKey:    apiKey,
	}
}

func NewServer(addr string, h *Handler) *Server {
	mux := http.NewServeMux()

	// Register routes
	mux.HandleFunc("GET /api/status", h.handleStatus)
	mux.HandleFunc("GET /api/users", h.handleListUsers)
	mux.HandleFunc("POST /api/users", h.handleAddUser)
	mux.HandleFunc("GET /api/users/{id}", h.handleGetUser)
	mux.HandleFunc("DELETE /api/users/{id}", h.handleDeleteUser)
	mux.HandleFunc("GET /api/users/{id}/stats", h.handleUserStats)
	mux.HandleFunc("POST /api/users/{id}/stats/reset", h.handleResetStats)

	var handler http.Handler = mux
	handler = h.authMiddleware(handler)
	handler = loggingMiddleware(handler)
	handler = recoveryMiddleware(handler)

	return &Server{
		httpServer: &http.Server{
			Addr:         addr,
			Handler:      handler,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 10 * time.Second,
		},
		handler: h,
	}
}

func (s *Server) Serve(ctx context.Context) error {
	slog.Info("API listening", "addr", s.httpServer.Addr)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.httpServer.Shutdown(shutdownCtx)
	}()

	err := s.httpServer.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Middleware

func (h *Handler) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.apiKey == "" {
			next.ServeHTTP(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || auth[7:] != h.apiKey {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		slog.Debug("api request", "method", r.Method, "path", r.URL.Path, "duration", time.Since(start))
	})
}

func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				slog.Error("panic in API handler", "err", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
