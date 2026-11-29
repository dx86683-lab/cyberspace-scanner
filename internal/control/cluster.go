package control

import (
	"sort"
	"sync"
	"time"
)

const (
	maxClusterWorkers = 1000
	clusterPruneAfter = 10 * time.Minute
)

// WorkerNodeStatus tracks a distributed scanner worker's live shard assignment, throughput, and health.
type WorkerNodeStatus struct {
	WorkerID    string    `json:"worker_id"`
	Role        string    `json:"role"` // "discovery" | "prober" | "enricher" | "all"
	Hostname    string    `json:"hostname,omitempty"`
	VantageID   string    `json:"vantage_id,omitempty"`
	ShardID     uint64    `json:"shard_id"`
	ShardTotal  uint64    `json:"shard_total"`
	ActiveTasks int       `json:"active_tasks,omitempty"`
	PacketsSent uint64    `json:"packets_sent,omitempty"`
	HitsFound   uint64    `json:"hits_found,omitempty"`
	SentPPS     float64   `json:"sent_pps,omitempty"`
	Hits        uint64    `json:"hits,omitempty"`
	Status      string    `json:"status"` // "online" | "stale"
	LastSeen    time.Time `json:"last_seen"`
}

// ClusterRegistry tracks heartbeats from distributed worker nodes with bounded capacity and stale pruning.
type ClusterRegistry struct {
	mu      sync.RWMutex
	workers map[string]*WorkerNodeStatus
	staleIn time.Duration
}

// NewClusterRegistry initializes a worker heartbeat tracker (default stale threshold: 30s).
func NewClusterRegistry(staleAfter time.Duration) *ClusterRegistry {
	if staleAfter <= 0 {
		staleAfter = 30 * time.Second
	}
	return &ClusterRegistry{
		workers: make(map[string]*WorkerNodeStatus),
		staleIn: staleAfter,
	}
}

// Heartbeat updates or inserts a worker node's status while enforcing bounded map size & stale eviction.
func (c *ClusterRegistry) Heartbeat(w WorkerNodeStatus) WorkerNodeStatus {
	now := time.Now().UTC()
	w.LastSeen = now
	w.Status = "online"
	if w.HitsFound == 0 && w.Hits > 0 {
		w.HitsFound = w.Hits
	}
	cp := w
	c.mu.Lock()
	if _, exists := c.workers[w.WorkerID]; !exists && len(c.workers) >= maxClusterWorkers {
		c.pruneStaleLocked(now)
		if len(c.workers) >= maxClusterWorkers {
			// Evict oldest worker entry to guarantee bounded memory.
			var oldestID string
			var oldestTime time.Time
			for id, cur := range c.workers {
				if oldestID == "" || cur.LastSeen.Before(oldestTime) {
					oldestID = id
					oldestTime = cur.LastSeen
				}
			}
			if oldestID != "" {
				delete(c.workers, oldestID)
			}
		}
	}
	c.workers[w.WorkerID] = &cp
	c.mu.Unlock()
	return cp
}

func (c *ClusterRegistry) pruneStaleLocked(now time.Time) {
	for id, cur := range c.workers {
		if now.Sub(cur.LastSeen) > clusterPruneAfter {
			delete(c.workers, id)
		}
	}
}

// OnlineCount returns the number of currently online workers matching role (or all roles if role == "").
func (c *ClusterRegistry) OnlineCount(role string) int {
	if c == nil {
		return 0
	}
	now := time.Now().UTC()
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	for _, w := range c.workers {
		if now.Sub(w.LastSeen) <= c.staleIn && (role == "" || w.Role == role) {
			n++
		}
	}
	return n
}

// List returns sorted worker snapshots with live online/stale status computation.
func (c *ClusterRegistry) List() []WorkerNodeStatus {
	now := time.Now().UTC()
	c.mu.Lock()
	c.pruneStaleLocked(now)
	out := make([]WorkerNodeStatus, 0, len(c.workers))
	for _, w := range c.workers {
		cp := *w
		if now.Sub(cp.LastSeen) > c.staleIn {
			cp.Status = "stale"
		} else {
			cp.Status = "online"
		}
		out = append(out, cp)
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].WorkerID < out[j].WorkerID })
	return out
}
