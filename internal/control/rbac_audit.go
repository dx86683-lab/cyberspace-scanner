package control

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type principalContextKey struct{}

// WithPrincipal attaches an authenticated APIPrincipal to ctx for downstream handlers and tenancy enforcement.
func WithPrincipal(ctx context.Context, p APIPrincipal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext retrieves the authenticated APIPrincipal from ctx if present.
func PrincipalFromContext(ctx context.Context) (APIPrincipal, bool) {
	if ctx == nil {
		return APIPrincipal{}, false
	}
	p, ok := ctx.Value(principalContextKey{}).(APIPrincipal)
	return p, ok
}

// Role defines multi-tenant RBAC permission levels.
type Role string

const (
	RoleViewer   Role = "viewer"   // read-only: search, host, history, stats, events, export, report
	RoleOperator Role = "operator" // viewer + submit/cancel tasks & schedules
	RoleAdmin    Role = "admin"    // full access: webhooks, cluster admin, audit log, RBAC
)

func roleRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

func isValidRole(s string) (Role, bool) {
	r := Role(strings.ToLower(strings.TrimSpace(s)))
	return r, roleRank(r) > 0
}

// APIPrincipal represents an authenticated API key holder.
type APIPrincipal struct {
	Name    string `json:"name"`
	Role    Role   `json:"role"`
	Tenant  string `json:"tenant,omitempty"`
	keyHash [32]byte
}

// AuditEntry records every authenticated or mutating API action for compliance.
type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	Actor      string    `json:"actor"`
	Role       Role      `json:"role"`
	Tenant     string    `json:"tenant,omitempty"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	RemoteAddr string    `json:"remote_addr"`
	Status     int       `json:"status"`
	DurationMs int64     `json:"duration_ms"`
}

// RBACManager stores role-scoped API keys (SHA-256 constant-time checked) and separate-lock audit logs.
type RBACManager struct {
	mu         sync.RWMutex
	principals []APIPrincipal

	auditMu   sync.Mutex
	audit     []AuditEntry
	auditFile *os.File
}

// NewRBACManager constructs an empty RBAC manager (open access unless at least one key is added).
func NewRBACManager() *RBACManager {
	return &RBACManager{}
}

// AddKey registers a named API key with a role (viewer|operator|admin) and optional tenant label.
// Multiple distinct keys sharing the same role are preserved (deduplicated by key digest).
func (m *RBACManager) AddKey(name string, role Role, key, tenant string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	if roleRank(role) == 0 {
		role = RoleViewer
	}
	if name == "" {
		name = string(role)
	}
	h := sha256.Sum256([]byte(key))
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.principals {
		if m.principals[i].keyHash == h {
			m.principals[i].Name = name
			m.principals[i].Role = role
			m.principals[i].Tenant = tenant
			return
		}
	}
	m.principals = append(m.principals, APIPrincipal{Name: name, Role: role, Tenant: tenant, keyHash: h})
}

// LoadKeySpecs parses comma-separated "role:secret" or "tenant:role:secret" strings fail-closed.
// Returns an error on malformed specs so misconfigured RBAC never silently falls open to anonymous admin.
func (m *RBACManager) LoadKeySpecs(spec string) error {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	type pendingKey struct {
		name   string
		role   Role
		secret string
		tenant string
	}
	var staged []pendingKey
	for idx, raw := range strings.Split(spec, ",") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		entryNum := idx + 1
		// Check "role:secret" first (allows colons inside secret!).
		// Never include raw spec or secret material in validation error messages.
		colon1 := strings.IndexByte(s, ':')
		if colon1 <= 0 || colon1 == len(s)-1 {
			return fmt.Errorf("invalid RBAC key spec at entry #%d: expected role:secret or tenant:role:secret", entryNum)
		}
		first := strings.TrimSpace(s[:colon1])
		rest := s[colon1+1:]
		if r, ok := isValidRole(first); ok {
			if strings.TrimSpace(rest) == "" {
				return fmt.Errorf("empty secret in RBAC key spec at entry #%d for role %q", entryNum, first)
			}
			staged = append(staged, pendingKey{name: string(r), role: r, secret: rest})
			continue
		}
		// Otherwise "tenant:role:secret"
		if first == "" {
			return fmt.Errorf("empty tenant in RBAC key spec at entry #%d", entryNum)
		}
		colon2 := strings.IndexByte(rest, ':')
		if colon2 <= 0 || colon2 == len(rest)-1 {
			return fmt.Errorf("invalid RBAC key spec at entry #%d: malformed tenant:role:secret syntax", entryNum)
		}
		roleToken := strings.TrimSpace(rest[:colon2])
		r, ok := isValidRole(roleToken)
		if !ok {
			return fmt.Errorf("invalid RBAC role at entry #%d (want admin|operator|viewer)", entryNum)
		}
		secret := rest[colon2+1:]
		if strings.TrimSpace(secret) == "" {
			return fmt.Errorf("empty secret in RBAC key spec at entry #%d", entryNum)
		}
		staged = append(staged, pendingKey{name: first, role: r, secret: secret, tenant: first})
	}
	if len(staged) == 0 {
		return fmt.Errorf("RBAC key spec produced 0 valid keys")
	}
	for _, k := range staged {
		m.AddKey(k.name, k.role, k.secret, k.tenant)
	}
	return nil
}

// SetAuditFile enables durable JSONL append logging for audit events.
func (m *RBACManager) SetAuditFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	m.auditMu.Lock()
	if m.auditFile != nil {
		_ = m.auditFile.Close()
	}
	m.auditFile = f
	m.auditMu.Unlock()
	return nil
}

// Close flushes and closes the audit log file if configured.
func (m *RBACManager) Close() error {
	m.auditMu.Lock()
	defer m.auditMu.Unlock()
	if m.auditFile != nil {
		err := m.auditFile.Close()
		m.auditFile = nil
		return err
	}
	return nil
}

// Enabled reports whether API key authentication is enforced.
func (m *RBACManager) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.principals) > 0
}

// Authenticate validates token in constant time via SHA-256 digests (no key-length timing leak).
func (m *RBACManager) Authenticate(token string) (APIPrincipal, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.principals) == 0 {
		return APIPrincipal{Name: "anonymous", Role: RoleAdmin}, true
	}
	gotHash := sha256.Sum256([]byte(strings.TrimSpace(token)))
	var matched APIPrincipal
	found := false
	for _, p := range m.principals {
		if subtle.ConstantTimeCompare(gotHash[:], p.keyHash[:]) == 1 {
			matched = p
			found = true
		}
	}
	return matched, found
}

// Authorize checks whether principal satisfies the minimum required role.
func Authorize(p APIPrincipal, required Role) bool {
	return roleRank(p.Role) >= roleRank(required)
}

// RecordAudit appends an audit event using a dedicated lock so disk I/O never blocks Authenticate().
func (m *RBACManager) RecordAudit(e AuditEntry) {
	if m == nil {
		return
	}
	b, _ := json.Marshal(e)
	m.auditMu.Lock()
	m.audit = append(m.audit, e)
	if len(m.audit) > 5000 {
		m.audit = m.audit[len(m.audit)-5000:]
	}
	if m.auditFile != nil {
		_, _ = m.auditFile.Write(append(b, '\n'))
	}
	m.auditMu.Unlock()
}

// RecentAudit returns up to limit most recent audit log entries (newest first).
func (m *RBACManager) RecentAudit(limit int) []AuditEntry {
	return m.RecentAuditForTenant("", limit)
}

// RecentAuditForTenant returns up to limit most recent audit log entries for tenant (newest first),
// filtering by tenant BEFORE truncating to limit so cross-tenant traffic never hides a tenant's logs.
func (m *RBACManager) RecentAuditForTenant(tenant string, limit int) []AuditEntry {
	if m == nil {
		return nil
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	tenant = strings.TrimSpace(tenant)
	m.auditMu.Lock()
	defer m.auditMu.Unlock()
	if len(m.audit) == 0 {
		return nil
	}
	out := make([]AuditEntry, 0, min(len(m.audit), limit))
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		if tenant != "" && m.audit[i].Tenant != tenant {
			continue
		}
		out = append(out, m.audit[i])
	}
	return out
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
