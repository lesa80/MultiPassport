package device

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

// AppIdentity describes the signed owner of one socket. Only the authenticated
// device can report this metadata. It is a routing hint, not a credential.
type AppIdentity struct {
	Team        string `json:"team"`
	Code        string `json:"code"`
	Application string `json:"application"`
	Label       string `json:"label,omitempty"`
}

type AppMatch struct {
	Kind    string   `json:"kind"`
	Team    string   `json:"team"`
	ID      string   `json:"id,omitempty"`
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

var teamPattern = regexp.MustCompile("^[A-Z0-9]{10}$")
var codePattern = regexp.MustCompile("^[A-Za-z0-9_+.-]{1,180}$")

// Android publishers live in a disjoint namespace from Apple Team IDs.
// Pin the current APK signer, never a truncated hash or an earlier certificate.
var androidSigner = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

func (id *AppIdentity) Android() bool {
	return id != nil && androidSigner.MatchString(id.Team)
}

func (id *AppIdentity) ValidFor(app string) bool {
	return id == nil || id.Valid() && (!id.Android() || id.Application == app)
}

func (id *AppIdentity) Valid() bool {
	if id.Android() {
		return id.Code == id.Application && androidPackage.MatchString(id.Application) && len(id.Application) <= 96 &&
			(id.Label == "" || AppName.MatchString(id.Label))
	}
	return id != nil && teamPattern.MatchString(id.Team) && codePattern.MatchString(id.Code) &&
		codePattern.MatchString(id.Application) && (id.Label == "" || AppName.MatchString(id.Label))
}

func (m *AppMatch) Valid() bool {
	if m != nil && m.Kind == "android" {
		return androidSigner.MatchString(m.Team) && androidPackage.MatchString(m.ID) && len(m.ID) <= 96 &&
			len(m.Include)+len(m.Exclude) == 0
	}
	if m == nil || !teamPattern.MatchString(m.Team) {
		return false
	}
	switch m.Kind {
	case "developer":
		return m.ID == "" && len(m.Include)+len(m.Exclude) == 0
	case "process":
		return codePattern.MatchString(m.ID) && len(m.Include)+len(m.Exclude) == 0
	case "application":
		if !codePattern.MatchString(m.ID) || len(m.Include)+len(m.Exclude) > 32 {
			return false
		}
		seen := map[string]bool{}
		for _, list := range [][]string{m.Include, m.Exclude} {
			for _, v := range list {
				if !codePattern.MatchString(v) || seen[v] {
					return false
				}
				seen[v] = true
			}
		}
		return true
	}
	return false
}

func (m *AppMatch) Key(label string) string {
	if m == nil {
		return label
	}
	return m.Kind + "/" + m.Team + "/" + m.ID
}

// Within the same address tier, an explicit process exception precedes
// application and developer preferences. Legacy exact names stay explicit.
func (m *AppMatch) Rank() int {
	if m == nil {
		return 3
	}
	switch m.Kind {
	case "process", "android":
		return 4
	case "application":
		return 2
	default:
		return 1
	}
}

func (m *AppMatch) Matches(id *AppIdentity) bool {
	if id == nil || id.Team != m.Team {
		return false
	}
	switch m.Kind {
	case "android":
		return id.Valid() && id.Android() && m.ID == id.Application
	case "developer":
		return true
	case "process":
		return id.Code == m.ID
	case "application":
		return !slices.Contains(m.Exclude, id.Code) && (id.Application == m.ID || slices.Contains(m.Include, id.Code))
	}
	return false
}

const IdentityHeader = "X-Mp-App-Identity"

func (id *AppIdentity) header() string {
	if !id.Valid() {
		return ""
	}
	b, _ := json.Marshal(id)
	return base64.RawURLEncoding.EncodeToString(b)
}

func ParseAppIdentity(raw string) (*AppIdentity, error) {
	if raw == "" {
		return nil, nil
	}
	var id AppIdentity
	if len(raw) <= 1536 {
		b, err := base64.RawURLEncoding.DecodeString(raw)
		if err == nil && json.Unmarshal(b, &id) == nil && id.Valid() {
			return &id, nil
		}
	}
	return nil, errors.New("некорректный идентификатор приложения")
}

// Copy rather than mutate the shared client across concurrent sockets.
func (c Client) WithIdentity(id *AppIdentity) Client {
	c.identity = id
	return c
}
