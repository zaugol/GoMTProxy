package user

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/zaugol/GoMTProxy/pkg/secret"
)

type Manager struct {
	mu       sync.RWMutex
	users    map[string]*User
	filePath string
}

func NewManager(filePath string) (*Manager, error) {
	m := &Manager{
		users:    make(map[string]*User),
		filePath: filePath,
	}
	if filePath != "" {
		if err := m.load(); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("load users: %w", err)
		}
	}
	return m, nil
}

func (m *Manager) AddUser(name, domain string) (*User, error) {
	s, hexStr := secret.Generate(domain)

	id := generateID()
	u := &User{
		ID:        id,
		Name:      name,
		Secret:    s,
		SecretHex: hexStr,
		CreatedAt: time.Now().UTC(),
		Enabled:   true,
	}

	m.mu.Lock()
	m.users[id] = u
	m.mu.Unlock()

	if m.filePath != "" {
		if err := m.save(); err != nil {
			return u, fmt.Errorf("save users: %w", err)
		}
	}
	return u, nil
}

func (m *Manager) RemoveUser(id string) error {
	m.mu.Lock()
	if _, ok := m.users[id]; !ok {
		m.mu.Unlock()
		return fmt.Errorf("user %s not found", id)
	}
	delete(m.users, id)
	m.mu.Unlock()

	if m.filePath != "" {
		return m.save()
	}
	return nil
}

func (m *Manager) GetUser(id string) (*User, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	return u, ok
}

func (m *Manager) ListUsers() []*User {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]*User, 0, len(m.users))
	for _, u := range m.users {
		result = append(result, u)
	}
	return result
}

func (m *Manager) UserCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users)
}

// Storage

type storageFormat struct {
	Users []storageUser `json:"users"`
}

type storageUser struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Secret    string `json:"secret"`
	CreatedAt string `json:"created_at"`
	Enabled   bool   `json:"enabled"`
}

func (m *Manager) save() error {
	m.mu.RLock()
	sf := storageFormat{Users: make([]storageUser, 0, len(m.users))}
	for _, u := range m.users {
		sf.Users = append(sf.Users, storageUser{
			ID:        u.ID,
			Name:      u.Name,
			Secret:    u.SecretHex,
			CreatedAt: u.CreatedAt.Format(time.RFC3339),
			Enabled:   u.Enabled,
		})
	}
	m.mu.RUnlock()

	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}

	tmp := m.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, m.filePath)
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.filePath)
	if err != nil {
		return err
	}

	var sf storageFormat
	if err := json.Unmarshal(data, &sf); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, su := range sf.Users {
		s, err := secret.Parse(su.Secret)
		if err != nil {
			return fmt.Errorf("parse secret for user %s: %w", su.Name, err)
		}
		t, _ := time.Parse(time.RFC3339, su.CreatedAt)
		m.users[su.ID] = &User{
			ID:        su.ID,
			Name:      su.Name,
			Secret:    s,
			SecretHex: su.Secret,
			CreatedAt: t,
			Enabled:   su.Enabled,
		}
	}
	return nil
}

func generateID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
