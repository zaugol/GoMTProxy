package stats

import (
	"sync"
	"sync/atomic"
	"time"
)

type UserStats struct {
	UserID      string `json:"user_id"`
	UserName    string `json:"user_name"`
	BytesUp     int64  `json:"bytes_uploaded"`
	BytesDown   int64  `json:"bytes_downloaded"`
	Connections int64  `json:"total_connections"`
	ActiveConns int32  `json:"active_connections"`
}

type ServerStats struct {
	Uptime      string `json:"uptime"`
	TotalUp     int64  `json:"total_bytes_uploaded"`
	TotalDown   int64  `json:"total_bytes_downloaded"`
	TotalConns  int64  `json:"total_connections"`
	ActiveConns int32  `json:"active_connections"`
	UserCount   int    `json:"user_count"`
}

type userCounters struct {
	bytesUp    atomic.Int64
	bytesDown  atomic.Int64
	totalConn  atomic.Int64
	activeConn atomic.Int32
	userName   string
}

type Tracker struct {
	mu        sync.RWMutex
	perUser   map[string]*userCounters
	startTime time.Time
	totalUp   atomic.Int64
	totalDown atomic.Int64
	totalConn atomic.Int64
	active    atomic.Int32
}

func NewTracker() *Tracker {
	return &Tracker{
		perUser:   make(map[string]*userCounters),
		startTime: time.Now(),
	}
}

func (t *Tracker) ensureUser(userID string) *userCounters {
	t.mu.RLock()
	c, ok := t.perUser[userID]
	t.mu.RUnlock()
	if ok {
		return c
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok = t.perUser[userID]; ok {
		return c
	}
	c = &userCounters{}
	t.perUser[userID] = c
	return c
}

func (t *Tracker) SetUserName(userID, name string) {
	c := t.ensureUser(userID)
	c.userName = name
}

func (t *Tracker) RecordConnection(userID string) {
	c := t.ensureUser(userID)
	c.totalConn.Add(1)
	c.activeConn.Add(1)
	t.totalConn.Add(1)
	t.active.Add(1)
}

func (t *Tracker) RecordDisconnection(userID string) {
	c := t.ensureUser(userID)
	c.activeConn.Add(-1)
	t.active.Add(-1)
}

func (t *Tracker) RecordTraffic(userID string, bytesUp, bytesDown int64) {
	c := t.ensureUser(userID)
	c.bytesUp.Add(bytesUp)
	c.bytesDown.Add(bytesDown)
	t.totalUp.Add(bytesUp)
	t.totalDown.Add(bytesDown)
}

func (t *Tracker) GetUserStats(userID string) UserStats {
	t.mu.RLock()
	c, ok := t.perUser[userID]
	t.mu.RUnlock()
	if !ok {
		return UserStats{UserID: userID}
	}
	return UserStats{
		UserID:      userID,
		UserName:    c.userName,
		BytesUp:     c.bytesUp.Load(),
		BytesDown:   c.bytesDown.Load(),
		Connections: c.totalConn.Load(),
		ActiveConns: c.activeConn.Load(),
	}
}

func (t *Tracker) GetAllUserStats() []UserStats {
	t.mu.RLock()
	defer t.mu.RUnlock()

	result := make([]UserStats, 0, len(t.perUser))
	for id, c := range t.perUser {
		result = append(result, UserStats{
			UserID:      id,
			UserName:    c.userName,
			BytesUp:     c.bytesUp.Load(),
			BytesDown:   c.bytesDown.Load(),
			Connections: c.totalConn.Load(),
			ActiveConns: c.activeConn.Load(),
		})
	}
	return result
}

func (t *Tracker) GetServerStats(userCount int) ServerStats {
	return ServerStats{
		Uptime:      time.Since(t.startTime).Round(time.Second).String(),
		TotalUp:     t.totalUp.Load(),
		TotalDown:   t.totalDown.Load(),
		TotalConns:  t.totalConn.Load(),
		ActiveConns: t.active.Load(),
		UserCount:   userCount,
	}
}

func (t *Tracker) ResetUser(userID string) {
	t.mu.RLock()
	c, ok := t.perUser[userID]
	t.mu.RUnlock()
	if ok {
		c.bytesUp.Store(0)
		c.bytesDown.Store(0)
		c.totalConn.Store(0)
	}
}

func (t *Tracker) RemoveUser(userID string) {
	t.mu.Lock()
	delete(t.perUser, userID)
	t.mu.Unlock()
}
