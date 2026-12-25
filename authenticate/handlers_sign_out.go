package authenticate

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
	"github.com/pomerium/pomerium/pkg/identity/oidc/hosted"
)

// SignOut signs the user out and attempts to revoke the user's identity session
// Handles both GET and POST.
func (a *Authenticate) SignOut(w http.ResponseWriter, r *http.Request) error {
	// check for an HMAC'd URL. If none is found, show a confirmation page,
	// except if we are using the hosted-authenticate OIDC flow (in which
	// case the hosted-authenticate service will show its own prompt).
	isHostedAuthenticateOIDC := a.options.Load().Provider == hosted.Name
	err := a.state.Load().flow.VerifyAuthenticateSignature(r)
	if err != nil && !isHostedAuthenticateOIDC {
		authenticateURL, err := a.options.Load().GetAuthenticateURL()
		if err != nil {
			return err
		}

		handlers.SignOutConfirm(handlers.SignOutConfirmData{
			URL:             urlutil.SignOutURL(r, authenticateURL, a.state.Load().sharedKey),
			BrandingOptions: a.options.Load().BrandingOptions,
		}).ServeHTTP(w, r)
		return nil
	}

	// otherwise actually do the sign out
	return a.signOutAndRedirect(w, r)
}

func (a *Authenticate) signOutAndRedirect(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.SignOut")
	defer span.End()

	options := a.options.Load()
	state := a.state.Load()
	// The signature covers URL parameters, not a POST body. Use the same
	// signed handle and client for both token revocation and end_session.
	idpID := r.URL.Query().Get(urlutil.QueryIdentityProviderID)
	h, _ := state.readSessionHandle(r, idpID)
	if h.GetIdentityProviderId() != "" {
		if idpID != "" && h.GetIdentityProviderId() != idpID {
			// A different profile is active. Never revoke it by accident.
			h = nil
		} else {
			idpID = h.GetIdentityProviderId()
		}
	}
	if idpID == "" {
		idpID = a.getIdentityProviderIDForRequest(r)
	}
	state.clearSessionHandle(w, r, idpID)

	authenticator, err := a.cfg.getIdentityProvider(a.backgroundCtx, a.tracerProvider, options, idpID)
	if err != nil {
		return err
	}

	rawIDToken := state.flow.RevokeSession(ctx, r, authenticator, h)

	authenticateURL, err := options.GetAuthenticateURL()
	if err != nil {
		return fmt.Errorf("error getting authenticate url: %w", err)
	}

	signOutRedirectURL, err := options.GetSignOutRedirectURL()
	if err != nil {
		return err
	}

	var signOutURL string
	if uri := r.FormValue(urlutil.QueryRedirectURI); uri != "" {
		signOutURL = uri
	} else if signOutRedirectURL != nil {
		signOutURL = signOutRedirectURL.String()
	}

	authenticateSignedOutURL := authenticateURL.ResolveReference(&url.URL{
		Path: endpoints.PathPomeriumSignedOut,
	}).String()

	if err := authenticator.SignOut(w, r, rawIDToken, authenticateSignedOutURL, signOutURL); err == nil {
		return nil
	} else if !errors.Is(err, oidc.ErrSignoutNotImplemented) {
		log.Ctx(r.Context()).Error().Err(err).Msg("authenticate: failed to get sign out url for authenticator")
	}

	// if the authenticator failed to sign out, and no sign out url is defined, just go to the signed out page
	if signOutURL == "" {
		signOutURL = authenticateSignedOutURL
	}

	httputil.Redirect(w, r, signOutURL, http.StatusFound)
	return nil
}
