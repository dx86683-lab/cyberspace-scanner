package control

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cyberspace-scanner/cyberspace-scanner/pkg/schema"
)

// ControlStateSnapshot is the durable on-disk representation of Control Plane configuration
// (recurring schedules, ASM alert webhooks, and live runtime opt-out exclusions).
type ControlStateSnapshot struct {
	Version   int                   `json:"version"`
	SavedAt   time.Time             `json:"saved_at"`
	Schedules []schema.ScheduleSpec `json:"schedules,omitempty"`
	Webhooks  []WebhookTarget       `json:"webhooks,omitempty"`
	Excludes  []ExcludeEntry        `json:"excludes,omitempty"`
}

// SetStateFile enables automatic atomic JSON persistence (0600 permissions) for schedules,
// webhooks, and runtime opt-out exclusions, restoring any previously saved state immediately.
func (s *SearchServer) SetStateFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	s.stateMu.Lock()
	s.stateFile = path
	s.stateMu.Unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read state file %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var snap ControlStateSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("decode state file %s: %w", path, err)
	}
	if s.tm != nil {
		for _, sc := range snap.Schedules {
			s.tm.AddSchedule(sc)
		}
	}
	if s.webhooks != nil {
		for _, wh := range snap.Webhooks {
			_ = s.webhooks.RestoreTarget(wh)
		}
	}
	if len(snap.Excludes) > 0 {
		s.mu.Lock()
		s.dynExcludeList = append([]ExcludeEntry(nil), snap.Excludes...)
		err = s.rebuildDynamicExcludesLocked()
		s.mu.Unlock()
		if err != nil {
			return fmt.Errorf("restore excludes from %s: %w", path, err)
		}
	}
	return nil
}

// saveState persists schedules, webhooks, and dynamic opt-out excludes atomically when --state-file is set.
func (s *SearchServer) saveState() {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.stateFile == "" {
		return
	}

	snap := ControlStateSnapshot{
		Version: 1,
		SavedAt: time.Now().UTC(),
	}
	if s.tm != nil {
		for _, sc := range s.tm.ListSchedules() {
			if sc != nil {
				snap.Schedules = append(snap.Schedules, *sc)
			}
		}
	}
	if s.webhooks != nil {
		snap.Webhooks = s.webhooks.ExportTargets()
	}
	s.mu.RLock()
	snap.Excludes = append([]ExcludeEntry(nil), s.dynExcludeList...)
	s.mu.RUnlock()

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	dir := filepath.Dir(s.stateFile)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	tmp := s.stateFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	if _, err := f.Write(data); err == nil {
		_ = f.Sync()
	}
	_ = f.Close()
	_ = os.Rename(tmp, s.stateFile)
}
