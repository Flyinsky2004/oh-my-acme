package store

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/Flyinsky2004/oh-my-acme/internal/domain"
)

func TestStateTypedCloneMatchesJSONAndDetaches(t *testing.T) {
	st := makeStateFixture(stateFixtureSize{"test", 2, 2, 10, 4, 4, 20, 10, 2})
	st.Certificates["shared-certificate"] = st.Certificates["certificate-1"]
	st.Certificates["certificate-1"].Deploys["missing"] = nil
	st.Tokens["synthetic-registration-token-1"].CertificateIDs = []string{}
	want := jsonSnapshotForTest(t, &st)
	if _, ok := cloneStateForRead(&st); !ok {
		t.Fatal("typed clone declined valid fixture")
	}

	s := Store{state: st}
	got := s.State()
	if !reflect.DeepEqual(got, want) {
		t.Fatal("typed clone differs from JSON clone")
	}
	if cap(got.AdminLogins) != cap(want.AdminLogins) {
		t.Fatalf("AdminLogins cap = %d, want %d", cap(got.AdminLogins), cap(want.AdminLogins))
	}
	got.CAs["ca-0"].Name = "changed"
	got.Credentials["credential-0"].Remark = "changed"
	got.Agents["agent-1"].LastError = "changed"
	got.Tasks["task-1"].Error = "changed"
	got.Admin.TwoFactor.RecoveryHashes[0] = "changed"
	got.AdminLogins[0].Username = "changed"
	got.Tokens["synthetic-registration-token-0"].CertificateIDs[0] = "changed"
	cert := got.Certificates["certificate-1"]
	cert.Current.Serial = "changed"
	cert.SanDomains[0] = "changed"
	cert.TargetAgents[0] = "changed"
	cert.Deploys["agent-1"].LastLog = "changed"
	delete(cert.Deploys, "missing")
	delete(got.Certificates, "certificate-0")
	if !reflect.DeepEqual(got.Certificates["shared-certificate"], want.Certificates["shared-certificate"]) {
		t.Fatal("snapshot records share mutable data with each other")
	}
	if !reflect.DeepEqual(s.State(), want) {
		t.Fatal("mutating the snapshot changed the store")
	}
}

func TestStateSnapshotDistSourceRoundTrips(t *testing.T) {
	st := makeStateFixture(stateFixtureSize{"dist", 1, 1, 1, 1, 1, 0, 0, 0})
	st.Agents["agent-0"].DistSource = domain.DistSourceServer
	st.Tokens["synthetic-registration-token-0"].DistSource = domain.DistSourceGitHub
	want := jsonSnapshotForTest(t, &st)
	if _, ok := cloneStateForRead(&st); !ok {
		t.Fatal("typed clone declined a valid distribution source")
	}

	s := Store{state: st}
	got := s.State()
	if !reflect.DeepEqual(got, want) {
		t.Fatal("typed clone differs from JSON clone")
	}
	if got.Agents["agent-0"].DistSource != domain.DistSourceServer {
		t.Fatalf("agent DistSource = %q", got.Agents["agent-0"].DistSource)
	}
	if got.Tokens["synthetic-registration-token-0"].DistSource != domain.DistSourceGitHub {
		t.Fatalf("token DistSource = %q", got.Tokens["synthetic-registration-token-0"].DistSource)
	}
	got.Agents["agent-0"].DistSource = "changed"
	got.Tokens["synthetic-registration-token-0"].DistSource = "changed"
	if !reflect.DeepEqual(s.State(), want) {
		t.Fatal("mutating the snapshot changed the store")
	}
}

func TestStateSnapshotLegacyShapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
	}{
		{"omitted", `{"version":1,"tokens":{"legacy":{"agent_id":"old"}}}`},
		{"empty", `{"cas":{},"credentials":{},"certificates":{},"agents":{},"tokens":{},"tasks":{},
			"admin_logins":[],"admin":{"two_factor":{"recovery_hashes":[]}}}`},
		{"null entries and nested shapes", `{"cas":{"nil":null},"credentials":{"nil":null},"agents":{"nil":null},
			"tokens":{"nil":null,"empty":{"certificate_ids":[]}},"tasks":{"nil":null},
			"certificates":{"nil":null,"omitted":{},"empty":{"san_domains":[],"target_agents":[],"deploys":{}},
			"deploys":{"deploys":{"missing":null}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s Store
			if err := json.Unmarshal([]byte(tc.data), &s.state); err != nil {
				t.Fatal(err)
			}
			want := jsonSnapshotForTest(t, &s.state)
			if got := s.State(); !reflect.DeepEqual(got, want) {
				t.Fatalf("snapshot shape differs from JSON clone\ngot: %#v\nwant: %#v", got, want)
			}
		})
	}
}

func TestStateSnapshotInvalidUTF8UsesJSON(t *testing.T) {
	const invalid = "\xff"
	for _, tc := range []struct {
		name  string
		state domain.State
	}{
		{"named string", domain.State{Config: domain.SystemConfig{DefaultKeyType: invalid}}},
		{"login string", domain.State{AdminLogins: []domain.AdminLogin{{Device: invalid}}}},
		{"nested string", domain.State{Certificates: map[string]*domain.Certificate{
			"cert": {Current: &domain.CertificateVersion{Serial: invalid}},
		}}},
		{"slice string", domain.State{Tokens: map[string]*domain.TokenRecord{
			"token": {CertificateIDs: []string{invalid}},
		}}},
		{"map key collision", domain.State{Agents: map[string]*domain.Agent{
			"\uFFFD": {Name: "valid key"}, invalid: {Name: "invalid key"},
		}}},
		{"nested map key collision", domain.State{Certificates: map[string]*domain.Certificate{
			"cert": {Deploys: map[string]*domain.AgentDeployState{"\uFFFD": nil, invalid: {AgentID: "node"}}},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := cloneStateForRead(&tc.state); ok {
				t.Fatal("typed clone accepted invalid UTF-8")
			}
			s := Store{state: tc.state}
			want := jsonSnapshotForTest(t, &tc.state)
			if !reflect.DeepEqual(s.State(), want) {
				t.Fatal("snapshot differs from JSON UTF-8 normalization")
			}
		})
	}
}

func TestStateSnapshotTimeMatchesJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   time.Time
	}{
		{"zero", time.Time{}},
		{"earliest UTC", time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"latest UTC", time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)},
		{"monotonic local", time.Now()},
		{"named zero offset", time.Date(2025, 5, 3, 4, 5, 6, 7, time.FixedZone("named zero", 0))},
		{"fractional hour", time.Date(2025, 5, 3, 4, 5, 6, 7, time.FixedZone("named fractional", -3*3600-30*60))},
		{"fractional minute", time.Date(2025, 5, 3, 4, 5, 6, 7, time.FixedZone("named seconds", 30))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Store{state: domain.State{Admin: domain.AdminAccount{CreatedAt: tc.at}}}
			if _, ok := cloneStateForRead(&s.state); !ok {
				t.Fatal("typed clone declined representable time")
			}
			want := jsonSnapshotForTest(t, &s.state).Admin.CreatedAt
			got := s.State().Admin.CreatedAt
			if !reflect.DeepEqual(got, want) || got != got.Round(0) {
				t.Fatalf("snapshot time = %#v (%v), want %#v (%v)", got, got.Location(), want, want.Location())
			}
		})
	}
}

func TestStateSnapshotInvalidTimePanicsLikeJSON(t *testing.T) {
	for _, at := range []time.Time{
		time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2025, 5, 3, 4, 5, 6, 7, time.FixedZone("invalid", 24*3600)),
	} {
		t.Run(at.String(), func(t *testing.T) {
			s := Store{state: domain.State{Tasks: map[string]*domain.Task{"task": {CreatedAt: at}}}}
			_, err := cloneState(&s.state)
			if err == nil {
				t.Fatal("JSON clone accepted invalid time")
			}
			defer func() {
				if got, want := recover(), fmt.Sprintf("clone state: %v", err); got != want {
					t.Errorf("State panic = %v, want %q", got, want)
				}
			}()
			s.State()
		})
	}
}

func jsonSnapshotForTest(t *testing.T, st *domain.State) domain.State {
	t.Helper()
	got, err := cloneState(st)
	if err != nil {
		t.Fatalf("JSON clone failed: %v", err)
	}
	return got
}
