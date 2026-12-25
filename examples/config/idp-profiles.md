# Named OIDC clients in the TRCMKR build

This is a local YAML configuration extension for self-hosted, stateful
Pomerium Core with a single OIDC issuer. Define profiles in the configuration
of each service, including Authenticate. Use the same names, scopes, URL and
secrets across services. Profile definitions and selectors are local to YAML.
They are not part of the upstream DataBroker configuration API.

The following fragment assumes two ZITADEL applications. Register the same
callback URL (`https://auth.example.com/oauth2/callback`) and logout URL
(`https://auth.example.com/.pomerium/signed_out`) on both. Replace the client
IDs, organization IDs, hosts and upstreams with your own values. Mount the
client secrets on the server. Never include real secrets in a commit.

```yaml
authenticate_service_url: https://auth.example.com
idp_provider: oidc
idp_provider_url: https://id.example.com
idp_scopes: [openid, profile, email, offline_access]
idp_profiles_strict: true
idp_profiles:
  internal:
    client_id: "STAFF_CLIENT_ID"
    client_secret_file: /run/secrets/edge_oidc_secret
    additional_scopes: ["urn:zitadel:iam:org:id:INTERNAL_ORG_ID"]
  customers:
    client_id: "RADIO_CLIENT_ID"
    client_secret_file: /run/secrets/edge_customers_oidc_secret
    additional_scopes: ["urn:zitadel:iam:org:id:CUSTOMERS_ORG_ID"]

routes:
  - from: https://admin.example.com
    to: http://admin:8080
    idp_profile: internal
    policy:
      - allow:
          and:
            - "claim/urn:zitadel:iam:user:resourceowner:id": "INTERNAL_ORG_ID"
            - claim/roles:
                has: admin
  - from: https://radio.example.com
    to: http://radio:8080
    idp_profile: customers
    policy:
      - allow:
          and:
            - "claim/urn:zitadel:iam:user:resourceowner:id": "CUSTOMERS_ORG_ID"
  - from: https://public.example.com
    to: http://public:8080
    allow_public_unauthenticated_access: true
    pass_identity_headers: false
```

The example requires ZITADEL to return the resource owner ID and a flat
`roles` claim for staff. Check the actual claim names and role grants in
your tenant. A profile selects login parameters. Enforce access separately
in Pomerium policy and in ZITADEL project grants. Configure registration
on the respective organizations. Keep the issuer and login UI reachable
without authentication.

* Start login from an application host. Keep global `idp_client_id` and
  `idp_client_secret_file` only if a default client is also needed.
* Strict mode requires an explicit profile on every protected route. Without
  strict mode, routes with existing client settings keep working. Public
  routes can omit the profile. A named profile cannot be mixed with route
  credentials. The selector must match a lowercase name using letters,
  digits, underscores or hyphens, beginning with a letter or digit.
* Use exactly one of `client_secret_file` or `client_secret`. An invalid
  reload keeps the previous configuration. A valid secret rotation, client
  change, scope change or profile rename requires a new sign-in.
* The global scopes, or the standard OIDC defaults if omitted, are followed
  by the unique additional scopes. Keep organization-specific scopes in
  the profile. Scopes are not a substitute for authorization.
* Use distinct application hosts and leave `cookie_domain` unset for
  host-only proxy cookies. Routes sharing a profile reuse that profile's
  Authenticate session. Sign-out selects the corresponding OIDC client.
  ZITADEL controls the scope of its own end-session operation.

## Publishing the fork

Pushes to `trcmkr/v0.34.4` build and publish Linux amd64 and arm64 images.
Set the repository Actions secret `GHCR_TOKEN` to a classic PAT owned by
TRCMKR with `write:packages` (includes `read:packages`). No `repo` or
`delete:packages` scope is needed. The workflow never falls back to the
public fork's workflow token.

The initialization commit starts with `[init ghcr]`. If the package is
missing, that step pushes only an empty `FROM scratch` image under
`ghcr.io/trcmkr/pomerium-core:bootstrap`, before checkout. The build
requires the authenticated owner's API to confirm the package is private.
A missing or unreadable package stops regular pushes. If initial setup
stops for a missing token, set the secret and rerun that job.

Use `ghcr.io/trcmkr/pomerium-core:0.34.4` for the latest branch build.
Each push also tags `0.34.4-trcmkr.<run-number>` and `sha-<commit>`.
Pin the digest from the workflow summary for a reproducible deployment.
