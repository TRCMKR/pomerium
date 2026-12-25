package authenticateflow_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/internal/testenv/values"
)

func newHTTPUpstream(
	env testenv.Environment, subdomain string,
) (upstreams.HTTPUpstream, testenv.Route) {
	up := upstreams.HTTP(nil)
	up.Handle("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "hello world") })
	route := up.Route().
		From(env.SubdomainURL(subdomain)).
		To(values.Bind(up.Addr(), func(addr string) string {
			// override the target protocol to use http://
			return fmt.Sprintf("http://%s", addr)
		})).
		Policy(func(p *config.Policy) { p.AllowAnyAuthenticatedUser = true })
	env.AddUpstream(up)
	return up, route
}

func TestDifferentAudiencesShareSession(t *testing.T) {
	// ENG-2977: routes with different idp_access_token_allowed_audiences but the
	// same IdP should share a session. Before the fix, different audiences caused
	// different provider hashes, which forced a re-login when navigating between
	// routes even though the underlying IdP session was the same.
	env := testenv.New(t)

	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "test@example.com"}}))

	aud1 := []string{"audience1", "audience2"}
	aud2 := []string{"audience3"}

	upstreamA, routeA := newHTTPUpstream(env, "aud-a")
	upstreamB, routeB := newHTTPUpstream(env, "aud-b")

	// Set different audiences on each route.
	routeA.Policy(func(p *config.Policy) {
		p.IDPAccessTokenAllowedAudiences = &aud1
	})
	routeB.Policy(func(p *config.Policy) {
		p.IDPAccessTokenAllowedAudiences = &aud2
	})

	// Link routes so that authenticating to A propagates session to B.
	routeA.Policy(func(p *config.Policy) {
		p.DependsOn = []string{
			strings.TrimPrefix(routeB.URL().Value(), "https://"),
		}
	})

	env.Start()
	snippets.WaitStartupComplete(env)

	cj, err := cookiejar.New(nil)
	require.NoError(t, err)
	sharedClient := http.Client{Jar: cj}
	withSharedClient := upstreams.ClientHook(
		func(_ *http.Client) *http.Client { return &sharedClient })

	// Authenticate to route A (which has audience1).
	resp, err := upstreamA.Get(routeA, withSharedClient, upstreams.AuthenticateAs("test@example.com"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	io.ReadAll(resp.Body)
	resp.Body.Close()

	// Route B (audience2) should be accessible without re-login because both
	// routes share the same IdP — audiences should not affect provider identity.
	sharedClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err = upstreamB.Get(routeB, withSharedClient)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode,
		"route with different audiences but same IdP should not require re-login")
	io.ReadAll(resp.Body)
	resp.Body.Close()
}

func TestMultiDomainLogin(t *testing.T) {
	env := testenv.New(t)

	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: "test@example.com"}}))

	// Create three routes to be linked via multi-domain login...
	upstreamA, routeA := newHTTPUpstream(env, "a")
	upstreamB, routeB := newHTTPUpstream(env, "b")
	upstreamC, routeC := newHTTPUpstream(env, "c")
	// ...and one route that will not be involved.
	upstreamD, routeD := newHTTPUpstream(env, "d")

	// Configure route A to redirect through routes B and C on login.
	routeA.Policy(func(p *config.Policy) {
		p.DependsOn = []string{
			strings.TrimPrefix(routeB.URL().Value(), "https://"),
			strings.TrimPrefix(routeC.URL().Value(), "https://"),
		}
	})

	env.Start()
	snippets.WaitStartupComplete(env)

	// By default the testenv code will use a separate http.Client for each
	// separate route. Instead we specifically want to test the cross-route
	// behavior for a single client.
	cj, err := cookiejar.New(nil)
	require.NoError(t, err)
	sharedClient := http.Client{Jar: cj}
	withSharedClient := upstreams.ClientHook(
		func(_ *http.Client) *http.Client { return &sharedClient })

	assertResponseOK := func(resp *http.Response, err error) {
		t.Helper()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	assertRedirect := func(resp *http.Response, err error) {
		t.Helper()
		require.NoError(t, err)
		assert.Equal(t, http.StatusFound, resp.StatusCode)
		io.ReadAll(resp.Body)
		resp.Body.Close()
	}

	// Log in to the first route.
	assertResponseOK(upstreamA.Get(routeA, withSharedClient, upstreams.AuthenticateAs("test@example.com")))

	// The client should also be authenticated for routes B and C without any
	// additional login redirects.
	sharedClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	assertResponseOK(upstreamB.Get(routeB, withSharedClient))
	assertResponseOK(upstreamC.Get(routeC, withSharedClient))

	// The client should not be authenticated for route D.
	assertRedirect(upstreamD.Get(routeD, withSharedClient))
}

// TestIDPProfileMultiClientSSO exercises the complete proxy, authorize and
// authenticate flow with one browser, two OIDC clients and three hosts.
func TestIDPProfileMultiClientSSO(t *testing.T) {
	env := testenv.New(t)
	env.Add(scenarios.NewIDP([]*scenarios.User{
		{Email: "staff@example.com"}, {Email: "customer@example.com"},
	}, scenarios.WithEnablePKCE(true)))
	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.ClientID, cfg.Options.ClientSecret = "", ""
		cfg.Options.IDPProfiles = map[string]config.IDPProfile{
			"internal":  {ClientID: "staff", ClientSecret: "staff-secret", AdditionalScopes: []string{"org:1"}},
			"customers": {ClientID: "radio", ClientSecret: "radio-secret", AdditionalScopes: []string{"org:2"}},
		}
	}))
	admin, routeA := newHTTPUpstream(env, "staff")
	radio, routeB := newHTTPUpstream(env, "radio")
	ops, routeC := newHTTPUpstream(env, "ops")
	routeA.Policy(func(p *config.Policy) { p.IDPProfile = "internal" })
	routeB.Policy(func(p *config.Policy) { p.IDPProfile = "customers" })
	routeC.Policy(func(p *config.Policy) { p.IDPProfile = "internal" })
	env.Start()
	snippets.WaitStartupComplete(env)

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	var prompts []string
	browser := upstreams.ClientHook(func(c *http.Client) *http.Client {
		c.Jar = jar
		c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
			if len(via) > 10 {
				return http.ErrUseLastResponse
			}
			q := r.URL.Query()
			if q.Get("client_id") != "" && q.Get("scope") != "" {
				prompts = append(prompts, q.Get("client_id")+" "+q.Get("scope"))
			}
			return nil
		}
		return c
	})
	check := func(resp *http.Response, err error) {
		t.Helper()
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, "hello world\n", string(body))
	}
	check(admin.Get(routeA, browser, upstreams.AuthenticateAs("staff@example.com")))
	check(radio.Get(routeB, browser, upstreams.AuthenticateAs("customer@example.com")))
	// No credentials for the third host: this must reuse the Staff session.
	check(ops.Get(routeC, browser))
	require.Equal(t, []string{"staff openid email profile org:1", "radio openid email profile org:2"}, prompts)
}
