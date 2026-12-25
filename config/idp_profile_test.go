package config

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/pkg/grpc/session"
)

func TestIDPProfilesOIDC(t *testing.T) {
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":"http://%s","authorization_endpoint":"http://%s/authorize"}`, r.Host, r.Host)
	}))
	t.Cleanup(issuer.Close)
	dir := t.TempDir()
	path, secret := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "oidc")
	require.NoError(t, os.WriteFile(secret, []byte("staff-secret\n"), 0o600))
	const yaml = `
authenticate_service_url: https://auth.example.com
idp_provider: oidc
idp_provider_url: %s
idp_profiles_strict: true
idp_profiles:
  internal:
    client_id: "123"
    client_secret_file: %s
    additional_scopes: [email, "urn:zitadel:iam:org:id:1", "urn:zitadel:iam:org:id:1"]
  customers:
    client_id: "456"
    client_secret: customer-secret
    additional_scopes: ["urn:zitadel:iam:org:id:2"]
routes:
  - from: https://admin.example.com
    to: http://admin:8080
    idp_profile: internal
    allow_any_authenticated_user: true
  - from: https://ops.example.com
    to: http://ops:8080
    idp_profile: internal
  - from: https://radio.example.com
    to: http://radio:8080
    idp_profile: customers
  - from: https://id.example.com
    to: http://id:8080
    allow_public_unauthenticated_access: true
`
	content := fmt.Sprintf(yaml, issuer.URL, secret)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	o, err := newOptionsFromConfig(path)
	require.NoError(t, err)
	require.Len(t, o.Routes, 4)
	require.True(t, o.IDPProfilesStrict)
	require.Contains(t, getAllConfigFilePaths(New(o)), secret)
	ids := make(map[string]string)
	for _, tc := range []struct{ host, client, secret, org string }{
		{"admin", "123", "staff-secret", "1"},
		{"ops", "123", "staff-secret", "1"},
		{"radio", "456", "customer-secret", "2"},
	} {
		idp, err := o.GetIdentityProviderForRequestURL("https://" + tc.host + ".example.com/path")
		require.NoError(t, err)
		ids[tc.host] = idp.Id
		require.Equal(t, tc.client, idp.ClientId)
		require.Equal(t, tc.secret, idp.ClientSecret)
		auth, err := o.GetAuthenticator(t.Context(), noop.NewTracerProvider(), idp.Id)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		require.NoError(t, auth.SignIn(w, httptest.NewRequest("GET", "/", nil), "state"))
		location, err := w.Result().Location()
		require.NoError(t, err)
		require.Equal(t, tc.client, location.Query().Get("client_id"))
		require.Equal(t, "openid profile email offline_access urn:zitadel:iam:org:id:"+tc.org, location.Query().Get("scope"))
		require.Equal(t, "https://auth.example.com/oauth2/callback", location.Query().Get("redirect_uri"))
		require.NotContains(t, location.String(), tc.secret)
	}
	require.Equal(t, ids["admin"], ids["ops"])
	require.NotEqual(t, ids["admin"], ids["radio"])
	require.Empty(t, o.Scopes)
	store, err := NewSessionStore(o)
	require.NoError(t, err)
	for _, tc := range []struct {
		host, id string
		ok       bool
	}{
		{"admin", ids["ops"], true},
		{"radio", ids["admin"], false},
		{"admin", ids["radio"], false},
		{"admin", "", false},
	} {
		w := httptest.NewRecorder()
		require.NoError(t, store.WriteSessionHandle(w, session.NewHandle(tc.id)))
		r := httptest.NewRequest("GET", "https://"+tc.host+".example.com/", nil)
		r.AddCookie(w.Result().Cookies()[0])
		h, err := store.ReadSessionHandleAndCheckIDP(r)
		if tc.ok {
			require.NoError(t, err)
			require.Equal(t, tc.id, h.IdentityProviderId)
			// Authorize's selected route wins over a second match on the URL.
			_, err = store.ReadSessionHandleForPolicy(r, &o.Routes[2])
			require.Error(t, err)
		} else {
			require.Error(t, err)
			require.Nil(t, h)
		}
	}

	// Both a bad reload and a missing secret keep the previous snapshot usable.
	src := &FileOrEnvironmentSource{configFile: path, config: New(o)}
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(content, "idp_profile: internal", "idp_profile: unknown", 1)), 0o600))
	src.check(t.Context())
	require.Same(t, o, src.GetConfig().Options)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	require.NoError(t, os.Remove(secret))
	src.check(t.Context())
	require.Same(t, o, src.GetConfig().Options)
	_, err = o.GetIdentityProviderForID(ids["admin"])
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(secret, []byte("rotated"), 0o600))
	src.check(t.Context())
	next := src.GetConfig().Options
	require.NotSame(t, o, next)
	_, err = next.GetIdentityProviderForID(ids["admin"])
	require.Error(t, err)
	_, err = next.GetIdentityProviderForID(ids["radio"])
	require.NoError(t, err)
}

func TestIDPProfileValidation(t *testing.T) {
	const input = `
authenticate_service_url: https://auth.example.com
idp_provider: oidc
idp_provider_url: https://issuer.example.com
idp_client_id: fallback
idp_client_secret: fallback-secret
idp_scopes: [openid, profile, profile]
idp_profiles_strict: true
idp_profiles:
  staff:
    client_id: my-client
    client_secret: my-secret
    additional_scopes: [email, profile]
routes:
  - from: https://app.example.com
    to: http://app:8080
    idp_profile: staff
`
	path := filepath.Join(t.TempDir(), "config.yaml")
	load := func(s string) (*Options, error) {
		require.NoError(t, os.WriteFile(path, []byte(s), 0o600))
		return newOptionsFromConfig(path)
	}
	for _, tc := range []struct{ orig, replace, want string }{
		{"idp_profile: staff", "idp_profile: wrong", "unknown idp_profile"},
		{"idp_profile: staff", "", "idp_profile is required"},
		{"idp_profile: staff", "idp_profile: staff\n    idp_client_id: x", "cannot be combined"},
		{"idp_profile: staff", "idp_profile: staff\n    idp_client_secret: x", "cannot be combined"},
		{"client_id: my-client", "", "client_id is required"},
		{"client_secret: my-secret", "", "exactly one"},
		{"client_secret: my-secret", "client_secret_file: /missing/profile-secret", "client_secret_file"},
		{"client_secret: my-secret", "client_secret: my-secret\n    client_secret_file: /bad", "exactly one"},
		{"additional_scopes", "additional_scope", "unknown configuration option"},
		{"idp_profile: staff", "idp_profile: staff\n    idp_client_secret_file: /bad", "belongs in an idp_profile"},
		{"[email, profile]", "[\"email profile\"]", "scope per entry"},
		{"[openid, profile, profile]", "[profile]", "openid"},
		{"idp_provider: oidc", "idp_provider: hosted", "idp_provider"},
		{"idp_provider: oidc", "idp_provider: oidc\nidp_request_params: {scope: openid}", "idp_request_params"},
	} {
		t.Run(tc.replace, func(t *testing.T) {
			_, err := load(strings.Replace(input, tc.orig, tc.replace, 1))
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "my-secret")
		})
	}
	o, err := load(input)
	require.NoError(t, err)
	staff, err := o.GetIdentityProviderForPolicy(&o.Routes[0])
	require.NoError(t, err)
	require.Equal(t, []string{"openid", "profile", "email"}, staff.Scopes)
	require.Equal(t, []string{"openid", "profile", "profile"}, o.Scopes)
	o.IDPProfiles["another"] = o.IDPProfiles["staff"]
	another, err := o.GetIdentityProviderForPolicy(&Policy{IDPProfile: "another"})
	require.NoError(t, err)
	require.NotEqual(t, staff.Id, another.Id)
	otherRoute := o.Routes[0]
	otherRoute.IDPProfile = "another"
	require.NotEqual(t, o.Routes[0].Checksum(), otherRoute.Checksum())
	o.Routes = nil
	_, err = o.GetIdentityProviderForID(staff.Id)
	require.NoError(t, err)
	delete(o.IDPProfiles, "staff")
	_, err = o.GetIdentityProviderForID(staff.Id)
	require.Error(t, err)
	o.IDPProfilesStrict = false
	fallback, err := o.GetIdentityProviderForPolicy(&Policy{})
	require.NoError(t, err)
	require.Equal(t, "fallback", fallback.ClientId)
}
