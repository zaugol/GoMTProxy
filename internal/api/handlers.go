package api

import (
	"encoding/json"
	"fmt"
	"net/http"
)

type addUserRequest struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

type userResponse struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Secret    string `json:"secret"`
	Link      string `json:"link"`
	CreatedAt string `json:"created_at"`
	Enabled   bool   `json:"enabled"`
}

type userWithStatsResponse struct {
	userResponse
	Stats interface{} `json:"stats"`
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	serverStats := h.stats.GetServerStats(h.users.UserCount())
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "running",
		"stats":  serverStats,
	})
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users := h.users.ListUsers()
	result := make([]userWithStatsResponse, 0, len(users))
	for _, u := range users {
		st := h.stats.GetUserStats(u.ID)
		result = append(result, userWithStatsResponse{
			userResponse: userResponse{
				ID:        u.ID,
				Name:      u.Name,
				Secret:    u.SecretHex,
				Link:      h.proxyLink(u.SecretHex),
				CreatedAt: u.CreatedAt.Format("2006-01-02T15:04:05Z"),
				Enabled:   u.Enabled,
			},
			Stats: st,
		})
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) handleAddUser(w http.ResponseWriter, r *http.Request) {
	var req addUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}

	u, err := h.users.AddUser(req.Name, req.Domain)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.stats.SetUserName(u.ID, u.Name)

	writeJSON(w, http.StatusCreated, userResponse{
		ID:        u.ID,
		Name:      u.Name,
		Secret:    u.SecretHex,
		Link:      h.proxyLink(u.SecretHex),
		CreatedAt: u.CreatedAt.Format("2006-01-02T15:04:05Z"),
		Enabled:   u.Enabled,
	})
}

func (h *Handler) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u, ok := h.users.GetUser(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}

	st := h.stats.GetUserStats(u.ID)
	writeJSON(w, http.StatusOK, userWithStatsResponse{
		userResponse: userResponse{
			ID:        u.ID,
			Name:      u.Name,
			Secret:    u.SecretHex,
			Link:      h.proxyLink(u.SecretHex),
			CreatedAt: u.CreatedAt.Format("2006-01-02T15:04:05Z"),
			Enabled:   u.Enabled,
		},
		Stats: st,
	})
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.users.RemoveUser(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	h.stats.RemoveUser(id)
	writeJSON(w, http.StatusOK, map[string]string{"message": "user deleted"})
}

func (h *Handler) handleUserStats(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := h.users.GetUser(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	st := h.stats.GetUserStats(id)
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) handleResetStats(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := h.users.GetUser(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	h.stats.ResetUser(id)
	writeJSON(w, http.StatusOK, map[string]string{"message": "stats reset"})
}

func (h *Handler) proxyLink(secretHex string) string {
	return fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=%s", h.proxyHost, h.proxyPort, secretHex)
}
