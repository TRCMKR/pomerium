package authenticate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
)

type profileLogoutFlow struct {
	stubFlow
	revoked *session.Handle
}

func (f *profileLogoutFlow) RevokeSession(_ context.Context, _ *http.Request, _ identity.Authenticator, h *session.Handle) string {
	f.revoked = h
	return ""
}

func TestIDPProfileSessionsAndLogout(t *testing.T) {
	opts := newTestOptions(t)
	opts.Provider, opts.ProviderURL = "oidc", "https://id.example"
	opts.ClientID, opts.ClientSecret = "", ""
	opts.IDPProfiles = map[string]config.IDPProfile{
		"staff":     {ClientID: "staff-client", ClientSecret: "staff-secret"},
		"customers": {ClientID: "radio-client", ClientSecret: "radio-secret"},
	}
	require.NoError(t, opts.Validate())
	var clients []string
	a, err := New(t.Context(), config.New(opts), WithGetIdentityProvider(func(_ context.Context, _ oteltrace.TracerProvider, o *config.Options, id string) (identity.Authenticator, error) {
		p, err := o.GetIdentityProviderForID(id)
		require.NoError(t, err)
		clients = append(clients, p.ClientId)
		return identity.MockProvider{SignOutError: oidc.ErrSignoutNotImplemented}, nil
	}))
	require.NoError(t, err)
	s := a.state.Load()
	f := new(profileLogoutFlow)
	s.flow = f
	jar := map[string]*http.Cookie{}
	login := func(name string) *session.Handle {
		idp, err := opts.GetIdentityProviderForPolicy(&config.Policy{IDPProfile: name})
		require.NoError(t, err)
		h := session.NewHandle(idp.Id)
		w := httptest.NewRecorder()
		require.NoError(t, s.writeSessionHandle(w, h))
		for _, c := range w.Result().Cookies() {
			require.True(t, c.HttpOnly && c.Secure)
			jar[c.Name] = c
		}
		return h
	}
	staff, customer := login("staff"), login("customers")
	request := func(id string) *http.Request {
		q := url.Values{urlutil.QueryIdentityProviderID: {id}}
		r := httptest.NewRequest(http.MethodGet, "https://authenticate.example/.pomerium/sign_out?"+q.Encode(), nil)
		for _, c := range jar {
			r.AddCookie(c)
		}
		return r
	}
	for _, h := range []*session.Handle{staff, customer} {
		got, err := a.getSessionHandleFromRequest(request(h.IdentityProviderId))
		require.NoError(t, err)
		require.Equal(t, h.Id, got.Id)
	}
	// The dashboard's most recent client is Customers. Logging out of
	// Staff must revoke the Staff session, leaving Customers in the jar.
	w := httptest.NewRecorder()
	require.NoError(t, a.SignOut(w, request(staff.IdentityProviderId)))
	require.Equal(t, []string{"staff-client"}, clients)
	require.Equal(t, staff.Id, f.revoked.GetId())
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(jar, c.Name)
		}
	}
	_, err = a.getSessionHandleFromRequest(request(staff.IdentityProviderId))
	require.Error(t, err)
	got, err := a.getSessionHandleFromRequest(request(customer.IdentityProviderId))
	require.NoError(t, err)
	require.Equal(t, customer.Id, got.Id)
	require.NoError(t, a.SignOut(httptest.NewRecorder(), request("")))
	require.Equal(t, []string{"staff-client", "radio-client"}, clients)
	require.Equal(t, customer.Id, f.revoked.GetId())
}
