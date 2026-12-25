package config

import (
	"context"
	"fmt"
	"slices"
	"strings"

	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/pomerium/pomerium/internal/urlutil"
	identitypb "github.com/pomerium/pomerium/pkg/grpc/identity"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/identity/oauth/github"
	"github.com/pomerium/pomerium/pkg/identity/oidc/hosted"
)

var identityProviderVersions = map[string]int64{
	github.Name: github.Version,
}

// GetIdentityProviderForID returns the identity provider associated with the given IDP id.
// An expired or removed profile must never fall back to another client.
func (o *Options) GetIdentityProviderForID(idpID string) (*identitypb.Provider, error) {
	for p := range o.GetAllPolicies() {
		idp, err := o.GetIdentityProviderForPolicy(p)
		if err != nil {
			return nil, err
		}
		if idp.GetId() == idpID {
			return idp, nil
		}
	}

	if name, _, named := strings.Cut(idpID, "."); named {
		// The authenticate service may have the profiles without the proxy routes.
		idp, err := o.GetIdentityProviderForPolicy(&Policy{IDPProfile: name})
		if err != nil {
			return nil, err
		}
		if name == "" || idp.GetId() != idpID {
			return nil, fmt.Errorf("config: stale or invalid identity provider profile")
		}
		return idp, nil
	}

	idp, err := o.GetIdentityProviderForPolicy(nil)
	if err == nil && len(o.IDPProfiles) > 0 {
		if idpID != "" && idp.GetId() != idpID {
			return nil, fmt.Errorf("config: unknown identity provider")
		}
		if idp.ClientId == "" {
			return nil, fmt.Errorf("config: no default OIDC client, sign in through a configured route")
		}
	}
	return idp, err
}

// GetIdentityProviderForPolicy gets the identity provider associated with the given policy.
// If policy is nil, or changes none of the default settings, the default provider is returned.
func (o *Options) GetIdentityProviderForPolicy(policy *Policy) (*identitypb.Provider, error) {
	if err := o.validateRouteIDPProfile(policy); err != nil {
		return nil, err
	}
	clientID, scopes := o.ClientID, o.Scopes
	var clientSecret string
	var err error
	if policy != nil && policy.IDPProfile != "" {
		profile := o.IDPProfiles[policy.IDPProfile]
		clientID = profile.ClientID
		clientSecret, err = profile.secret()
		scopes = profile.scopes(o.Scopes)
	} else {
		clientSecret, err = o.GetClientSecret()
	}
	if err != nil {
		return nil, err
	}

	authenticateURL, err := o.GetAuthenticateURL()
	if err != nil {
		return nil, err
	}

	idp := &identitypb.Provider{
		AuthenticateServiceUrl: authenticateURL.String(),
		ClientId:               clientID,
		ClientSecret:           clientSecret,
		Type:                   o.Provider,
		Scopes:                 scopes,
		Url:                    o.ProviderURL,
		RequestParams:          o.RequestParams,
		Version:                identityProviderVersions[o.Provider],
	}
	if v := o.IDPAccessTokenAllowedAudiences; v != nil {
		idp.AccessTokenAllowedAudiences = &identitypb.Provider_StringList{
			Values: slices.Clone(*v),
		}
	}
	if policy != nil {
		if policy.IDPClientID != "" {
			idp.ClientId = policy.IDPClientID
		}
		if policy.IDPClientSecret != "" {
			idp.ClientSecret = policy.IDPClientSecret
		}
		if v := policy.IDPAccessTokenAllowedAudiences; v != nil {
			idp.AccessTokenAllowedAudiences = &identitypb.Provider_StringList{
				Values: slices.Clone(*v),
			}
		}
	}
	// The new Hosted Authenticate OIDC flow requires some additional configuration.
	if o.Provider == hosted.Name {
		if err := hosted.DeriveProviderInfo(idp, o); err != nil {
			return nil, err
		}
	}
	idp.Id = idp.Hash()
	if policy != nil && policy.IDPProfile != "" {
		// Distinct names isolate sessions even with identical client credentials.
		// Unprofiled provider IDs are base62 and never contain a period.
		idp.Id = policy.IDPProfile + "." + idp.Id
	}
	return idp, nil
}

// GetIdentityProviderForRequestURL gets the identity provider associated with the given request URL.
func (o *Options) GetIdentityProviderForRequestURL(requestURL string) (*identitypb.Provider, error) {
	u, err := urlutil.ParseAndValidateURL(requestURL)
	if err != nil {
		return nil, err
	}

	for p := range o.GetAllPolicies() {
		if p.Matches(u, o.IsRuntimeFlagSet(RuntimeFlagMatchAnyIncomingPort)) {
			return o.GetIdentityProviderForPolicy(p)
		}
	}
	return o.GetIdentityProviderForPolicy(nil)
}

// GetAuthenticator gets the authenticator for the given IDP id.
func (o *Options) GetAuthenticator(ctx context.Context, tracerProvider oteltrace.TracerProvider, idpID string) (identity.Authenticator, error) {
	redirectURL, err := o.GetAuthenticateRedirectURL()
	if err != nil {
		return nil, err
	}

	idp, err := o.GetIdentityProviderForID(idpID)
	if err != nil {
		return nil, err
	}

	return identity.GetIdentityProvider(ctx, tracerProvider, idp, redirectURL,
		o.RuntimeFlags[RuntimeFlagRefreshSessionAtIDTokenExpiration])
}
