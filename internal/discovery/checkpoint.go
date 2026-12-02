package discovery

import (
	"encoding/json"
	"os"
	"time"
)

// Checkpoint stores resumable BlackRock scan progress on disk.
type Checkpoint struct {
	TaskID     string    `json:"task_id"`
	ShardID    uint64    `json:"shard_id,omitempty"`
	ShardTotal uint64    `json:"shard_total,omitempty"`
	NextIndex  uint64    `json:"next_index"`
	Total      uint64    `json:"total"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// LoadCheckpoint reads a previously saved scan checkpoint if it exists.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

// SaveCheckpoint atomically persists scan progress to path.
func SaveCheckpoint(path string, cp Checkpoint) error {
	if path == "" {
		return nil
	}
	cp.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
