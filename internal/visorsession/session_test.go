package visorsession_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/themayursinha/agent-identity-plane/internal/audit"
	"github.com/themayursinha/agent-identity-plane/internal/gateway"
	"github.com/themayursinha/agent-identity-plane/internal/scenario"
	"github.com/themayursinha/agent-identity-plane/internal/sts"
	"github.com/themayursinha/agent-identity-plane/internal/token"
	"github.com/themayursinha/agent-identity-plane/internal/visoradapter"
	"github.com/themayursinha/agent-identity-plane/internal/visorsession"
)

func testWorld(t *testing.T) *scenario.World {
	t.Helper()
	log, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	w, err := scenario.NewWorld(time.Date(2026, 5, 21, 12, 0, 0, 0, time.UTC), log)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func identityGateway(t *testing.T, w *scenario.World) *httptest.Server {
	t.Helper()
	cfg := &gateway.Config{
		Bind:         "127.0.0.1:0",
		Audience:     scenario.Gateway,
		Verifier:     w.Verifier,
		Audit:        w.STS.Audit,
		IdentityOnly: true,
		ProofReplay:  sts.NewReplayCache(func() time.Time { return w.Now }),
	}
	return httptest.NewServer(cfg.Handler())
}

func completeMapping() visoradapter.Mapping {
	m := visoradapter.Mapping{
		ClientID:    "spiffe://example.test/agent/investigation",
		SessionID:   "txn-abc",
		Principal:   "user1",
		ActingAgent: "spiffe://example.test/agent/investigation",
		Hops:        []string{"user1", "spiffe://example.test/agent/oncall", "spiffe://example.test/agent/investigation"},
		Scope:       "mcp:github:pr",
		JTI:         "jti-abc",
	}
	m.VerifiedActor = visoradapter.VerifiedActorContext{
		Version:            visoradapter.ActorVersionV1,
		PrincipalID:        m.Principal,
		ActingAgent:        m.ActingAgent,
		Transaction:        m.SessionID,
		ActorChain:         []visoradapter.ActorRef{{ID: "user1"}, {ID: "spiffe://example.test/agent/oncall"}, {ID: m.ActingAgent}},
		Scopes:             []string{"mcp:github:pr"},
		Issuer:             "https://sts.example.test",
		Audience:           "https://visor-gateway.example.test",
		TokenID:            m.JTI,
		ExpiresAt:          time.Date(2026, 5, 21, 13, 0, 0, 0, time.UTC),
		VerificationMethod: visoradapter.ActorVerificationSTSDpop,
	}
	_ = m.VerifiedActor.Seal()
	return m
}

func TestFetchIdentityOnlyMapping(t *testing.T) {
	w := testWorld(t)
	_, tok, err := w.HappyPath()
	if err != nil {
		t.Fatal(err)
	}
	ts := identityGateway(t, w)
	t.Cleanup(ts.Close)
	m, err := visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      tok,
		ProofKey:   w.WL[scenario.WLInvest],
		Now:        func() time.Time { return w.Now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Complete(); err != nil {
		t.Fatal(err)
	}
	if m.ClientID != scenario.Invest {
		t.Fatalf("client-id %s", m.ClientID)
	}
	if m.SessionID == "" {
		t.Fatal("empty session-id")
	}
	for _, fd := range []int{-1, 0, 1, 2} {
		if _, _, err := visorsession.Command("mcp-visor", m, fd, nil); err == nil {
			t.Fatalf("accepted reserved descriptor %d", fd)
		}
	}
	name, args, err := visorsession.Command("mcp-visor", m, 7, []string{"-policy", "policy.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if name != "mcp-visor" {
		t.Fatalf("bin %s", name)
	}
	got := visorsession.FormatArgv(name, args)
	want := "mcp-visor serve -client-id " + m.ClientID + " -session-id " + m.SessionID + " -verified-actor-fd 7 -policy policy.yaml"
	if got != want {
		t.Fatalf("argv %q want %q", got, want)
	}
}

func TestFetchRetriesUseDPoPNonceOnce(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", algs="EdDSA"`)
		w.Header().Set("DPoP-Nonce", "n-test")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      "not-a-jwt",
		ProofKey:   kf,
	})
	if err == nil {
		t.Fatal("expected gateway error")
	}
	if n != 2 {
		t.Fatalf("requests %d", n)
	}
}

func TestCommandRejectsIdentityFlags(t *testing.T) {
	m := completeMapping()
	cases := [][]string{
		{"-client-id", "spoofed"},
		{"--client-id", "spoofed"},
		{"-client-id=spoofed"},
		{"--client-id=spoofed"},
		{"-session-id", "spoofed"},
		{"--session-id=spoofed"},
		{"-policy", "p.yaml", "-client-id", "spoofed"},
		{"-verified-actor-fd", "4"},
		{"--verified-actor-fd=9"},
		{"-verified-actor-file", "/tmp/actor.json"},
	}
	for _, extra := range cases {
		_, _, err := visorsession.Command("mcp-visor", m, 3, extra)
		if !errors.Is(err, visorsession.ErrIdentityArgs) {
			t.Fatalf("extra %q: %v", extra, err)
		}
	}
}

func TestCommandRejectsIncompleteMapping(t *testing.T) {
	_, _, err := visorsession.Command("mcp-visor", visoradapter.Mapping{ClientID: "x"}, 3, nil)
	if !errors.Is(err, visorsession.ErrMapping) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchRejectsCallerSpoofJSON(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", visoradapter.MappingContentType)
		w.Header().Set(visoradapter.HeaderClientID, "spoofed")
		w.Header().Set(visoradapter.HeaderSessionID, "txn")
		_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "spoofed"})
	}))
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      "not-a-jwt",
		ProofKey:   kf,
	})
	if !errors.Is(err, visorsession.ErrMapping) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchRejectsGenericJSONBody(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	m := completeMapping()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(visoradapter.HeaderClientID, m.ClientID)
		w.Header().Set(visoradapter.HeaderSessionID, m.SessionID)
		_ = json.NewEncoder(w).Encode(m)
	}))
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      "tok",
		ProofKey:   kf,
	})
	if !errors.Is(err, visorsession.ErrMapping) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchRejectsHeaderMappingMismatch(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	m := completeMapping()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", visoradapter.MappingContentType)
		w.Header().Set(visoradapter.HeaderClientID, "spoofed")
		w.Header().Set(visoradapter.HeaderSessionID, m.SessionID)
		_ = json.NewEncoder(w).Encode(m)
	}))
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      "tok",
		ProofKey:   kf,
	})
	if !errors.Is(err, visorsession.ErrMapping) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchRejectsMappingDisagreeingWithToken(t *testing.T) {
	w := testWorld(t)
	_, tok, err := w.HappyPath()
	if err != nil {
		t.Fatal(err)
	}
	m := completeMapping()
	m.SessionID = "not-the-token-txn"
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", visoradapter.MappingContentType)
		rw.Header().Set(visoradapter.HeaderClientID, m.ClientID)
		rw.Header().Set(visoradapter.HeaderSessionID, m.SessionID)
		_ = json.NewEncoder(rw).Encode(m)
	}))
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      tok,
		ProofKey:   w.WL[scenario.WLInvest],
		Now:        func() time.Time { return w.Now },
	})
	if !errors.Is(err, visorsession.ErrMapping) {
		t.Fatalf("got %v", err)
	}
}

func mappingFromInvestToken(t *testing.T) (visoradapter.Mapping, string, *scenario.World) {
	t.Helper()
	w := testWorld(t)
	_, tok, err := w.HappyPath()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := w.Verifier.Verify(tok, scenario.Gateway)
	if err != nil {
		t.Fatal(err)
	}
	return visoradapter.FromChain(chain, visoradapter.Options{}), tok, w
}

func serveMapping(t *testing.T, m visoradapter.Mapping) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", visoradapter.MappingContentType)
		w.Header().Set(visoradapter.HeaderClientID, m.ClientID)
		w.Header().Set(visoradapter.HeaderSessionID, m.SessionID)
		_ = json.NewEncoder(w).Encode(m)
	}))
}

func TestFetchRejectsPolicyFieldSubstitution(t *testing.T) {
	base, tok, w := mappingFromInvestToken(t)
	cases := []struct {
		name string
		mut  func(*visoradapter.Mapping)
	}{
		{"broader scopes", func(m *visoradapter.Mapping) {
			m.Scope += " secret:exfil"
			m.VerifiedActor.Scopes = append(append([]string{}, m.VerifiedActor.Scopes...), "secret:exfil")
		}},
		{"extra hop", func(m *visoradapter.Mapping) {
			forged := "spiffe://example.test/agent/forged"
			m.Hops = append(append([]string{}, m.Hops[:1]...), append([]string{forged}, m.Hops[1:]...)...)
			m.VerifiedActor.ActorChain = append([]visoradapter.ActorRef{{ID: m.Hops[0]}, {ID: forged}}, m.VerifiedActor.ActorChain[1:]...)
		}},
		{"future expiry", func(m *visoradapter.Mapping) {
			m.VerifiedActor.ExpiresAt = m.VerifiedActor.ExpiresAt.Add(24 * time.Hour)
		}},
		{"same-second later expiry", func(m *visoradapter.Mapping) {
			m.VerifiedActor.ExpiresAt = m.VerifiedActor.ExpiresAt.Add(time.Millisecond)
		}},
		{"jkt", func(m *visoradapter.Mapping) {
			m.VerifiedActor.ProofKeyThumbprint = strings.Repeat("ab", 32)
		}},
		{"issuer", func(m *visoradapter.Mapping) { m.VerifiedActor.Issuer = "https://evil.test" }},
		{"audience", func(m *visoradapter.Mapping) { m.VerifiedActor.Audience = "https://evil.test" }},
		{"jti", func(m *visoradapter.Mapping) {
			m.JTI = "forged-jti"
			m.VerifiedActor.TokenID = "forged-jti"
		}},
		{"workload_id", func(m *visoradapter.Mapping) {
			m.VerifiedActor.WorkloadID = "forged-workload"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			m.Hops = append([]string{}, base.Hops...)
			m.VerifiedActor.Scopes = append([]string{}, base.VerifiedActor.Scopes...)
			m.VerifiedActor.ActorChain = append([]visoradapter.ActorRef{}, base.VerifiedActor.ActorChain...)
			tc.mut(&m)
			if err := m.VerifiedActor.Seal(); err != nil {
				t.Fatal(err)
			}
			ts := serveMapping(t, m)
			t.Cleanup(ts.Close)
			_, err := visorsession.Fetch(context.Background(), visorsession.Request{
				GatewayURL: ts.URL + "/session",
				Token:      tok,
				ProofKey:   w.WL[scenario.WLInvest],
				Now:        func() time.Time { return w.Now },
			})
			if !errors.Is(err, visorsession.ErrMapping) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestFetchRejectsNonSingleAudienceToken(t *testing.T) {
	base, tok, w := mappingFromInvestToken(t)
	_, claims, _, err := token.ParseUnverified(tok)
	if err != nil {
		t.Fatal(err)
	}
	claims.Aud = token.Audience{scenario.Gateway, "https://other.example"}
	signer, err := token.SignerFromKeyFile(w.STSKey)
	if err != nil {
		t.Fatal(err)
	}
	multi, err := signer.SignClaims(claims)
	if err != nil {
		t.Fatal(err)
	}
	m := base
	m.VerifiedActor.Audience = ""
	if err := m.VerifiedActor.Seal(); err != nil {
		t.Fatal(err)
	}
	ts := serveMapping(t, m)
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      multi,
		ProofKey:   w.WL[scenario.WLInvest],
		Now:        func() time.Time { return w.Now },
	})
	if !errors.Is(err, visorsession.ErrMapping) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchAcceptsMappingBoundToToken(t *testing.T) {
	m, tok, w := mappingFromInvestToken(t)
	ts := serveMapping(t, m)
	t.Cleanup(ts.Close)
	got, err := visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      tok,
		ProofKey:   w.WL[scenario.WLInvest],
		Now:        func() time.Time { return w.Now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.VerifiedActor.TokenID != m.VerifiedActor.TokenID || got.Scope != m.Scope {
		t.Fatalf("got %+v", got)
	}
}

func TestFetchRejectsOversizedBody(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), (1<<20)+1))
	}))
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      "tok",
		ProofKey:   kf,
	})
	if !errors.Is(err, visorsession.ErrBody) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchRejectsNonLoopbackHTTP(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: "http://example.test/session",
		Token:      "tok",
		ProofKey:   kf,
	})
	if !errors.Is(err, visorsession.ErrGatewayURL) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchRejectsQueryAndFragment(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"http://127.0.0.1:8090/session?x=1",
		"http://127.0.0.1:8090/session#frag",
	} {
		_, err := visorsession.Fetch(context.Background(), visorsession.Request{
			GatewayURL: u,
			Token:      "tok",
			ProofKey:   kf,
		})
		if !errors.Is(err, visorsession.ErrGatewayURL) {
			t.Fatalf("%s: %v", u, err)
		}
	}
}

func TestFetchRejectsRedirects(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1/session", http.StatusFound)
	}))
	t.Cleanup(ts.Close)
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: ts.URL + "/session",
		Token:      "tok",
		ProofKey:   kf,
	})
	if !errors.Is(err, visorsession.ErrRedirect) {
		t.Fatalf("got %v", err)
	}
}

func TestFetchRequiresTokenAndKey(t *testing.T) {
	kf, err := token.GenerateEd25519("wl")
	if err != nil {
		t.Fatal(err)
	}
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: "http://127.0.0.1:8090/session",
		ProofKey:   kf,
	})
	if !errors.Is(err, visorsession.ErrToken) {
		t.Fatalf("token: %v", err)
	}
	_, err = visorsession.Fetch(context.Background(), visorsession.Request{
		GatewayURL: "http://127.0.0.1:8090/session",
		Token:      "tok",
	})
	if !errors.Is(err, visorsession.ErrProofKey) {
		t.Fatalf("key: %v", err)
	}
}

func TestLoadProofKeyModeAndActive(t *testing.T) {
	kf, err := token.GenerateEd25519("wl-1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.json")
	b, err := json.Marshal(kf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(okPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := visorsession.LoadProofKey(okPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.KID != "wl-1" {
		t.Fatalf("kid %s", got.KID)
	}
	openPath := filepath.Join(dir, "open.json")
	if err := os.WriteFile(openPath, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := visorsession.LoadProofKey(openPath); err == nil {
		t.Fatal("expected world-readable key to fail")
	}
}

func TestCommandThenStubVisor(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "argv")
	bin := filepath.Join(dir, "mcp-visor")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"" + out + "\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := completeMapping()
	name, args, err := visorsession.Command(bin, m, 3, []string{"-policy", "policy.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(name, args...)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	want := []string{"serve", "-client-id", m.ClientID, "-session-id", m.SessionID, "-verified-actor-fd", "3", "-policy", "policy.yaml"}
	if len(lines) != len(want) {
		t.Fatalf("argv %q", got)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("argv[%d]=%q want %q", i, lines[i], want[i])
		}
	}
}

func TestChildEnvDropsAccessToken(t *testing.T) {
	got := visorsession.ChildEnv([]string{
		"PATH=/usr/bin",
		visorsession.AccessTokenEnv + "=stolen",
		"aip_access_token=also-stolen",
		"HOME=/tmp",
		visorsession.AccessTokenEnv + "_OTHER=keep",
	})
	want := []string{"PATH=/usr/bin", "HOME=/tmp", visorsession.AccessTokenEnv + "_OTHER=keep"}
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%q vs %q", got, want)
		}
	}
}
