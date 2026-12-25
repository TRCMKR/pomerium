package config

import (
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/pomerium/pomerium/pkg/identity/oidc"
)

// IDPProfile is a named client for the shared OIDC issuer. Secrets and their
// file paths are local configuration, never supplied by a remote route.
type IDPProfile struct {
	ClientID         string   `mapstructure:"client_id" yaml:"client_id"`
	ClientSecret     string   `mapstructure:"client_secret" yaml:"client_secret,omitempty" json:"-"`
	ClientSecretFile string   `mapstructure:"client_secret_file" yaml:"client_secret_file,omitempty"`
	AdditionalScopes []string `mapstructure:"additional_scopes" yaml:"additional_scopes,omitempty"`

	// Snapshot the secret at validation time, so a failed rotation cannot
	// change the credentials of the last known good configuration.
	fileSecret string
}

var idpProfileName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

func (p IDPProfile) secret() (string, error) {
	if strings.TrimSpace(p.ClientID) == "" {
		return "", fmt.Errorf("client_id is required")
	}
	if (p.ClientSecret == "") == (p.ClientSecretFile == "") {
		return "", fmt.Errorf("set exactly one of client_secret or client_secret_file")
	}
	secret := p.ClientSecret
	if p.ClientSecretFile != "" {
		secret = p.fileSecret
		if secret == "" {
			data, err := os.ReadFile(p.ClientSecretFile)
			if err != nil {
				return "", fmt.Errorf("client_secret_file: %w", err)
			}
			secret = strings.TrimRight(string(data), "\r\n")
		}
	}
	if strings.TrimSpace(secret) == "" {
		return "", fmt.Errorf("empty client secret")
	}
	return secret, nil
}

func (p IDPProfile) scopes(base []string) []string {
	if len(base) == 0 {
		base = oidc.DefaultScopes()
	}
	var out []string
	for _, list := range [][]string{base, p.AdditionalScopes} {
		for _, scope := range list {
			if !slices.Contains(out, scope) {
				out = append(out, scope)
			}
		}
	}
	return out
}

func (o *Options) validateIDPProfiles() error {
	if len(o.IDPProfiles) > 0 {
		if o.Provider != oidc.Name || o.ProviderURL == "" {
			return fmt.Errorf("config: idp_profiles require idp_provider: oidc and idp_provider_url")
		}
		if o.UseStatelessAuthenticateFlow() {
			return fmt.Errorf("config: idp_profiles require a self-hosted authenticate_service_url with stateful authentication")
		}
		for _, k := range []string{"client_id", "scope"} {
			if _, ok := o.RequestParams[k]; ok {
				return fmt.Errorf("config: idp_request_params.%s conflicts with idp_profiles", k)
			}
		}
	}
	profiles := maps.Clone(o.IDPProfiles)
	for _, name := range slices.Sorted(maps.Keys(profiles)) {
		if !idpProfileName.MatchString(name) {
			return fmt.Errorf("config: invalid idp_profiles name %q", name)
		}
		p := profiles[name]
		p.fileSecret = ""
		secret, err := p.secret()
		if err != nil {
			return fmt.Errorf("config: idp_profiles[%s]: %w", name, err)
		}
		if p.ClientSecretFile != "" {
			p.fileSecret = secret
		}
		scopes := p.scopes(o.Scopes)
		if !slices.Contains(scopes, "openid") {
			return fmt.Errorf("config: idp_profiles[%s]: OIDC requires the openid scope", name)
		}
		for _, s := range scopes {
			if s == "" || strings.ContainsAny(s, " \t\r\n") {
				return fmt.Errorf("config: idp_profiles[%s]: expected one nonempty scope per entry", name)
			}
		}
		profiles[name] = p
	}
	if err := o.ValidateRouteIDPProfiles(); err != nil {
		return err
	}
	o.IDPProfiles = profiles
	return nil
}

// ValidateRouteIDPProfiles also runs after dynamically supplied routes are merged.
func (o *Options) ValidateRouteIDPProfiles() error {
	for p := range o.GetAllPolicies() {
		if err := o.validateRouteIDPProfile(p); err != nil {
			return fmt.Errorf("config: route %q: %w", p.From, err)
		}
	}
	return nil
}

func (o *Options) validateRouteIDPProfile(p *Policy) error {
	if p == nil {
		return nil
	}
	if p.IDPProfile != "" {
		if _, ok := o.IDPProfiles[p.IDPProfile]; !ok {
			return fmt.Errorf("unknown idp_profile %q", p.IDPProfile)
		}
		if p.IDPClientID != "" || p.IDPClientSecret != "" {
			return fmt.Errorf("idp_profile cannot be combined with idp_client_id or idp_client_secret")
		}
	} else if !p.AllowPublicUnauthenticatedAccess && (o.IDPProfilesStrict ||
		(len(o.IDPProfiles) != 0 && o.ClientID == "" && p.IDPClientID == "")) {
		return fmt.Errorf("idp_profile is required for this protected route")
	}
	return nil
}
