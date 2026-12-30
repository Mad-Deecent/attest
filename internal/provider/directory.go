package provider

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DirectoryGroupKind categorizes a role or group surfaced by a DirectoryReader.
type DirectoryGroupKind string

const (
	GroupKindSystem    DirectoryGroupKind = "system"
	GroupKindRealmRole DirectoryGroupKind = "realm_role"
	GroupKindGroup     DirectoryGroupKind = "group"
	GroupKindCustom    DirectoryGroupKind = "custom"
)

// DirectoryUser is the normalized view of a person hydrated from or managed in
// a Directory. No password hashes or biometric material ever enter attest.
type DirectoryUser struct {
	ID          string   `json:"id"`
	Email       string   `json:"email,omitempty"`
	Username    string   `json:"username,omitempty"`
	FirstName   string   `json:"firstName,omitempty"`
	LastName    string   `json:"lastName,omitempty"`
	DisplayName string   `json:"displayName"`
	Groups      []string `json:"groups"`
	Disabled    bool     `json:"disabled,omitempty"`
}

// DirectoryGroup is a normalized role or group from a Directory.
type DirectoryGroup struct {
	Name        string             `json:"name"`
	Kind        DirectoryGroupKind `json:"kind"`
	Description string             `json:"description,omitempty"`
	MemberCount int                `json:"memberCount"`
}

// DirectorySnapshot is a point-in-time hydration read from a DirectoryReader.
type DirectorySnapshot struct {
	Source    string           `json:"source"`
	Users     []DirectoryUser  `json:"users"`
	Groups    []DirectoryGroup `json:"groups"`
	CheckedAt time.Time        `json:"checkedAt"`
}

// CreateDirectoryUser specifies a new password-backed user in a writable directory.
type CreateDirectoryUser struct {
	Email     string
	Password  string
	FirstName string
	LastName  string
	Groups    []string
}

// UpdateDirectoryUser specifies profile and active-state updates in a writable directory.
// Credentials are never touched by UpdateDirectoryUser.
type UpdateDirectoryUser struct {
	Email     string
	FirstName string
	LastName  string
	Disabled  *bool
}

// DirectoryReader hydrates users and groups from an identity provider.
// BYO identity providers (Keycloak, external Ory) implement strictly DirectoryReader.
type DirectoryReader interface {
	Kind() string
	Snapshot(ctx context.Context) (DirectorySnapshot, error)
}

// DirectoryWriter extends DirectoryReader with user lifecycle operations.
// Only bundled Ory implements DirectoryWriter in attest.
type DirectoryWriter interface {
	DirectoryReader
	CreateUser(ctx context.Context, in CreateDirectoryUser) (DirectoryUser, error)
	UpdateUser(ctx context.Context, id string, in UpdateDirectoryUser) (DirectoryUser, error)
	SetUserGroups(ctx context.Context, id string, groups []string) (DirectoryUser, error)
	ResetPassword(ctx context.Context, id, newPassword string) error
	RevokeSessions(ctx context.Context, id string) error
	DeleteUser(ctx context.Context, id string) error
}

var groupNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// NormalizeGroupName validates and trims a directory group or role name.
func NormalizeGroupName(name string) (string, error) {
	s := strings.TrimSpace(name)
	if !groupNameRE.MatchString(s) {
		return "", inputf("group name must be 1–64 characters (letters, digits, '.', '_', '-'), starting with a letter or digit")
	}
	return s, nil
}

// DedupeSorted trims empty strings, removes duplicates, and sorts ascending.
func DedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || slices.Contains(out, s) {
			continue
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
