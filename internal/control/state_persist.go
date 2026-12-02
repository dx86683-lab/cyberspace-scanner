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
// and in-flight/recent task ledger (CT-02: schedules, webhooks, opt-out exclusions, and tasks).
type ControlStateSnapshot struct {
	Version             int                   `json:"version"`
	SavedAt             time.Time             `json:"saved_at"`
	Schedules           []schema.ScheduleSpec `json:"schedules,omitempty"`
	Webhooks            []WebhookTarget       `json:"webhooks,omitempty"`
	Excludes            []ExcludeEntry        `json:"excludes,omitempty"`
	Tasks               []schema.TaskSummary  `json:"tasks,omitempty"`
	RemoteTasks         []schema.TaskSummary  `json:"remote_tasks,omitempty"`
	DisappearMisses     map[string]int        `json:"disappear_misses,omitempty"`
	DisappearMissBaseAt map[string]time.Time  `json:"disappear_miss_base_at,omitempty"`
}

// SetStateFile enables automatic atomic JSON persistence (0600 permissions) for schedules,
// webhooks, and runtime opt-out exclusions, restoring any previously saved state immediately.
// Validates and restores state under s.stateMu BEFORE setting s.stateFile so corrupt/unreadable
// files are never clobbered and concurrent saves never race with restoration.
func (s *SearchServer) SetStateFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			s.stateFile = path
			return nil
		}
		return fmt.Errorf("read state file %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		s.stateFile = path
		return nil
	}
	var snap ControlStateSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("decode state file %s: %w", path, err)
	}
	if len(snap.Excludes) > 0 {
		s.mu.Lock()
		prevExcl := s.dynExcludeList
		s.dynExcludeList = append([]ExcludeEntry(nil), snap.Excludes...)
		err = s.rebuildDynamicExcludesLocked()
		if err != nil {
			s.dynExcludeList = prevExcl
		}
		s.mu.Unlock()
		if err != nil {
			return fmt.Errorf("restore excludes from %s: %w", path, err)
		}
	}
	if s.tm != nil {
		for _, sc := range snap.Schedules {
			s.tm.RestoreSchedule(sc)
		}
		if len(snap.Tasks) > 0 {
			s.tm.RestoreTasks(snap.Tasks)
		}
		if len(snap.RemoteTasks) > 0 {
			s.tm.RestoreRemoteTasks(snap.RemoteTasks)
		}
	}
	if s.webhooks != nil {
		for _, wh := range snap.Webhooks {
			_ = s.webhooks.RestoreTarget(wh)
		}
	}
	if len(snap.DisappearMisses) > 0 {
		s.mu.Lock()
		if s.disappearMisses == nil {
			s.disappearMisses = make(map[string]int, len(snap.DisappearMisses))
		}
		if s.disappearMissBaseAt == nil {
			s.disappearMissBaseAt = make(map[string]time.Time, len(snap.DisappearMisses))
		}
		for k, cnt := range snap.DisappearMisses {
			if k == "" || cnt <= 0 {
				continue
			}
			// Skip stale miss counters for keys that already disappeared.
			if goneAt, gone := s.disappearedAt[k]; gone {
				obsAt := s.latestObservationLocked(k)
				if _, ok := s.assetMap[k]; !ok || obsAt.IsZero() || !obsAt.After(goneAt) {
					continue
				}
			}
			// Reconcile against durably persisted asset journal: if assets.jsonl already has a
			// fresher observation (verified OR transient "unknown") recorded after the miss
			// (e.g. state.json checkpoint write failed after re-observation), discard the stale
			// miss counter so restarts match live state (CT-06).
			if obsAt := s.latestObservationLocked(k); !obsAt.IsZero() {
				if baseAt, hasBase := snap.DisappearMissBaseAt[k]; hasBase && !baseAt.IsZero() {
					if obsAt.After(baseAt) {
						continue
					}
					s.disappearMissBaseAt[k] = baseAt
				} else if !snap.SavedAt.IsZero() && obsAt.After(snap.SavedAt) {
					continue
				}
			}
			s.disappearMisses[k] = cnt
		}
		s.mu.Unlock()
	}
	s.stateFile = path
	return nil
}

// saveState persists schedules, webhooks, and dynamic opt-out excludes atomically when --state-file is set.
func (s *SearchServer) saveState() {
	_ = s.saveStateErr()
}

// saveStateErr persists the control-plane snapshot atomically and returns any persistence error
// so callers can abort durable operations (such as distributed shard dispatch) when state cannot be recorded (CT-02).
func (s *SearchServer) saveStateErr() error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.stateFile == "" {
		return nil
	}
	return s.writeStateLocked(nil)
}

// saveStateWithCandidateTask atomically checks distributed capacity and persists the snapshot
// including candidate BEFORE exposing candidate in TaskManager's shared task slice, running
// onCommit while s.stateMu is held so no concurrent save can observe or persist an uncommitted
// or capacity-rejected task (CT-01 / CT-02 / CT-05).
func (s *SearchServer) saveStateWithCandidateTask(candidate schema.TaskSummary, onCommit func()) error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.tm != nil {
		s.tm.mu.RLock()
		distFull := s.tm.distBus != nil && s.tm.activeDistributedCountLocked() >= maxRetainedRemoteTasks
		s.tm.mu.RUnlock()
		if distFull {
			return fmt.Errorf("remote task ledger capacity reached (%d active tasks); cancel existing tasks before submitting more", maxRetainedRemoteTasks)
		}
	}
	if s.stateFile == "" {
		if onCommit != nil {
			onCommit()
		}
		return nil
	}
	if err := s.writeStateLocked(&candidate); err != nil {
		return err
	}
	if onCommit != nil {
		onCommit()
	}
	return nil
}

func (s *SearchServer) writeStateLocked(extraTask *schema.TaskSummary) error {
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
		existing := s.tm.ExportTasks()
		if extraTask != nil {
			combined := make([]schema.TaskSummary, 0, len(existing)+1)
			combined = append(combined, *extraTask)
			for _, t := range existing {
				if t.TaskID == extraTask.TaskID {
					continue
				}
				combined = append(combined, t)
			}
			snap.Tasks = trimTaskSummaryValues(combined, 100)
		} else {
			snap.Tasks = existing
		}
		snap.RemoteTasks = s.tm.ExportRemoteTasks()
	}
	if s.webhooks != nil {
		snap.Webhooks = s.webhooks.ExportTargets()
	}
	s.mu.RLock()
	snap.Excludes = append([]ExcludeEntry(nil), s.dynExcludeList...)
	if len(s.disappearMisses) > 0 {
		snap.DisappearMisses = make(map[string]int, len(s.disappearMisses))
		snap.DisappearMissBaseAt = make(map[string]time.Time, len(s.disappearMisses))
		for k, cnt := range s.disappearMisses {
			if k != "" && cnt > 0 {
				snap.DisappearMisses[k] = cnt
				if baseAt, ok := s.disappearMissBaseAt[k]; ok && !baseAt.IsZero() {
					snap.DisappearMissBaseAt[k] = baseAt
				}
			}
		}
		if len(snap.DisappearMissBaseAt) == 0 {
			snap.DisappearMissBaseAt = nil
		}
	}
	s.mu.RUnlock()

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state %s: %w", s.stateFile, err)
	}
	dir := filepath.Dir(s.stateFile)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			fmt.Fprintf(os.Stderr, "[control] state persist mkdir %s failed: %v\n", dir, err)
			return fmt.Errorf("mkdir state dir %s: %w", dir, err)
		}
	}
	tmp := s.stateFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[control] state persist open %s failed: %v\n", tmp, err)
		return fmt.Errorf("open state temp %s: %w", tmp, err)
	}
	writeErr := error(nil)
	if _, err := f.Write(data); err != nil {
		writeErr = err
	} else if err := f.Sync(); err != nil {
		writeErr = err
	}
	if cerr := f.Close(); cerr != nil && writeErr == nil {
		writeErr = cerr
	}
	if writeErr != nil {
		_ = os.Remove(tmp)
		fmt.Fprintf(os.Stderr, "[control] state persist write/sync %s failed (preserved previous state): %v\n", s.stateFile, writeErr)
		return fmt.Errorf("write/sync state %s: %w", s.stateFile, writeErr)
	}
	if err := os.Rename(tmp, s.stateFile); err != nil {
		_ = os.Remove(tmp)
		fmt.Fprintf(os.Stderr, "[control] state persist rename %s failed: %v\n", s.stateFile, err)
		return fmt.Errorf("rename state %s: %w", s.stateFile, err)
	}
	return nil
}
