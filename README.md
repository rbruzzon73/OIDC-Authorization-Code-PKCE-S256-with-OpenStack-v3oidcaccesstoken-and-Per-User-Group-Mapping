# OIDC Authorization Code + PKCE (S256) with OpenStack v3oidcaccesstoken and Per-User Group Mapping.

- **Lab Integration Result based on the following integration constraints:**
  - **No reverse federation supported by OpenStack**.
  - **Quarterly client-secret rotation too complex:** Rotating a shared `os_client_secret` on customer side every three months introduces excessive operational complexity and drift risk.
  - **No OpenShift API access from customer VMs:** Automated `os_client_secret` reconciliation on OpenStack client VMs is not feasible.

- **Standard OpenStack OIDC Auth Assessment:** `v3oidcpassword`, `v3oidcclientcredentials`, `v3oidcaccesstoken`, and `v3oidcauthcode` typically expect `os_client_secret`; passing passwords directly or sharing a client secret did not fit customer requirements.

- **Two-Part Mitigation Pattern:**
  - **1. Browser-based PKCE login without client secret:** `pkce_oidc_token.py` runs OAuth2/OIDC Authorization Code with PKCE (`S256`) against Keycloak realm `openstack-pkce` (`prompt=login`, `max_age=0`) to retrieve an access token.
  - **2. Token validation, mapping, and isolation:** OpenStack CLI uses `v3oidcaccesstoken` against Keystone; Apache (`mod_auth_openidc` in `oauth20` mode) validates the token with Keycloak and passes `OIDC-preferred_username`.
  - **3. Keystone mapping (`pkce-per-user-mapping`):** Maps `OIDC-groups` claims to Keystone groups in the `Default` domain (`openstack-admins` to `oidc-admin-group`, `pkce1-group` to `pkce1-group`, `pkce2-group` to `pkce2-group`) using `OIDC-preferred_username` for `{0}`, while project/domain isolation (`test-pkce-1`, `test-pkce-2`, `admin`, and `Default`) is enforced by Keystone group role assignments.

- **Token Termination and Session Lifecycle Management:**
  - **Client-side IdP revocation & logout (`pkce_oidc_token.py`):** When `prompt=login` and `max_age=0` are active with logout enabled, performs best-effort `POST <oidc_base>/revoke` (`refresh_token`) and `GET <oidc_base>/logout` (`client_id`, `id_token_hint`), warning to `stderr` without blocking `stdout` token output; does not clear desktop browser cookies.
  - **Access-token TTL & validation:** Actual token lifetime is governed by Keycloak policies; `--token-ttl` / `PKCE_TOKEN_TTL` (e.g., `60`, `120`, `300`s) and `--strict-ttl` check/enforce returned `expires_in`.
  - **Keystone & Apache (mod_auth_openidc) boundaries**: oauth20 verifies bearer token signatures against Keycloak's JWKS (OIDCOAuthVerifyJwksUri) without checking live revocation unless introspection is enabled, while browser/federated mod_auth_openidc cookies expire after OIDCSessionInactivityTimeout (e.g., 300s) of idle time; OIDCLogoutURL is intentionally omitted from federation.conf because it caused keystone-api startup failures.

- **Summary:** Without RHOSO 18 reverse federation or practical `os_client_secret` rotation on customer VMs, PKCE (`S256`) + `v3oidcaccesstoken` + per-user mapping + best-effort revocation/logout and TTL validation is the only viable approach.

## Simple integration Test 

- **1. Command invoked via openstack-client and Use Authentication enforced via URL.**
   ```bash
   [rbruzzon@rbruzzon-platinum ~]$ openstack --os-project-name admin --os-project-domain-name Default flavor create test-pkce-1 --vcpus 2 --ram 4096 --disk 20
   Open this URL in your browser:
   https://idp.rbruzzon.com:8443/realms/openstack-pkce/protocol/openid-connect/auth?client_id=openstack-cli&response_type=code&scope=openid+profile+email&redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcallback&state=OGTjYJ3RBA6nHTnf7JZQ96BUdEhyDltk&code_challenge=IfkBTLUFzqCskR4HVEe2M7br9gJeoAh_8hJO0LihdWk&code_challenge_method=S256&prompt=login&max_age=0
   Keycloak session logout requested.
   ```

   ![User authentication via URL](idp-login.png)

- **2. User Authentication Completed.**

   ![IdP authentication completed](idp-auth-completed.png)


- **3. OpenStack command output returned to the user.**
   ```bash
   +----------------------------+--------------------------------------+
   | Field                      | Value                                |
   +----------------------------+--------------------------------------+
   | OS-FLV-DISABLED:disabled   | False                                |
   | OS-FLV-EXT-DATA:ephemeral  | 0                                    |
   | description                | None                                 |
   | disk                       | 20                                   |
   | id                         | 98952ee9-c551-453a-907e-06569a530ce7 |
   | name                       | test-pkce-1                          |
   | os-flavor-access:is_public | True                                 |
   | properties                 |                                      |
   | ram                        | 4096                                 |
   | rxtx_factor                | 1.0                                  |
   | swap                       |                                      |
   | vcpus                      | 2                                    |
   +----------------------------+--------------------------------------+
   ```

- **4. Server-Side Keycloak Logout and Session State Verification.**
   - In this flow, token revocation and server-side session termination are requested so subsequent CLI runs require fresh login (prompt=login, max_age=0), though existing desktop browser SSO cookies may still persist until an explicit browser RP-initiated logout occurs or Keycloak's SSO idle/max session timeouts expire.

   ![Keycloak realm/user session view after logout](idp-session.png)

   ![Keycloak client session view for openstack-cli](idp-client-session.png)


## Test Environment implemented to support the PKCE (S256) integration.

- Notes:
   - Created ~/.pkce_oidc_token.env with 0400 permissions (read-only for owner).
   - Created ~/pkce_oidc_token.py with 0500 permissions (read/execute for owner).
   - Updated ~/.bashrc to invoke "$HOME/pkce_oidc_token.py".

### OpenStack Client VM

- **1. Package and Certificates installed in the OpenStack Client.**

   - OpenStack client package:

      - Enable Required RHEL 9 and RHOSO 18 Tools Repositories
         ```bash
         sudo subscription-manager repos \
          --enable=rhel-9-for-x86_64-baseos-rpms \
          --enable=rhel-9-for-x86_64-appstream-rpms \
          --enable=rhoso-tools-18-for-rhel-9-x86_64-rpms
         ```

      - Install OpenStack Client
         ```bash
         sudo dnf install -y python3-openstackclient
         ```
         
   - CA to be imported into the OpenStack Client VM 

      - Extract RHOSO CA ('OSP_CACERT') and Keycloak IdP CA ('IDP_CACERT')

         - Extract RHOSO root public CA (OSP_CACERT) from the OCP cluster and transfer it to the OpenStack Client
            ```bash
            oc get secret rootca-public -n openstack \
              -o jsonpath='{.data.ca\.crt}' | base64 -d > rhoso-ca.pem
            ```

         - Extract Keycloak IdP CA from external Keycloak server (IDP_CACERT)
            ```bash
            openssl s_client -showcerts \
              -servername idp.rbruzzon.com \
              -connect idp.rbruzzon.com:8443 </dev/null 2>/dev/null \
              | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){a++}; out="/tmp/kc-cert-"a".pem"; print >out }'

            for f in /tmp/kc-cert-*.pem; do
              echo "=== $f ==="
              openssl x509 -in "$f" -noout -subject -issuer
            done

            # Verify the issuer/CA flag (Basic Constraints: CA:TRUE) before copying, and include the full chain if needed.
            
            cp /tmp/kc-cert-2.pem idp-ca.pem
            rm -f /tmp/kc-cert-*.pem
            ```
           
         - Install Both CAs in System Trust Store and Verify TLS Handshakes     
            ```bash
            sudo cat rhoso-ca.pem > /etc/pki/ca-trust/source/anchors/rhoso-idp-ca.pem
            sudo cat idp-ca.pem >> /etc/pki/ca-trust/source/anchors/rhoso-idp-ca.pem
            sudo chmod 0644 /etc/pki/ca-trust/source/anchors/rhoso-idp-ca.pem
            sudo update-ca-trust extract
            ```

- **1. Customization for v3oidcaccesstoken to be added to the user's .bashrc.**

   ```bash
   openstack() {
     local env_file="$HOME/.pkce_oidc_token.env"
     local new_token
   
     new_token="$(python3 "$HOME/pkce_oidc_token.py")" || return 1
   
     if [ -f "$env_file" ]; then
       set -a
       # shellcheck disable=SC1090
       source "$env_file"
       set +a
     fi

     OS_ACCESS_TOKEN="$new_token" command openstack "$@"
   }
   ```

- **2. Example of .pkce_oidc_token.env file to be created in the user home directory.**

   ```bash
   OS_AUTH_TYPE=v3oidcaccesstoken
   OS_AUTH_URL=https://keystone-public-openstack.apps.ocp4-hub.test.com/v3
   OS_IDENTITY_API_VERSION=3
   OS_IDENTITY_PROVIDER=kcPKCE
   OS_PROTOCOL=openid
   PKCE_OIDC_BASE=https://idp.rbruzzon.com:8443/realms/openstack-pkce/protocol/openid-connect
   PKCE_CLIENT_ID=openstack-cli
   PKCE_REDIRECT_URI=http://127.0.0.1:8080/callback
   PKCE_SCOPE="openid profile email"
   PKCE_PROMPT=login
   PKCE_MAX_AGE=0
   PKCE_TOKEN_TTL=300
   PKCE_STRICT_TTL=false
   PKCE_TIMEOUT=180
   PKCE_LOGOUT_ON_DEFAULT=true
   PKCE_INSECURE=false
   ```

- **3. Example of PKCE helper script (pkce_oidc_token.py) used for the Keycloak access token management.**

   ```bash
   #!/usr/bin/env python3
   from __future__ import annotations
   """Authorization Code + PKCE (S256) helper for Keycloak -> OpenStack v3oidcaccesstoken."""
   
   import argparse
   import base64
   import hashlib
   import os
   import secrets
   import sys
   import threading
   import urllib.parse
   import webbrowser
   from http.server import BaseHTTPRequestHandler, HTTPServer
   from pathlib import Path
   import requests
   import urllib3
   
   __version__ = "1.1.0"
   ENV_FILE_PATH = Path.home() / ".pkce_oidc_token.env"
   
   HELP_EPILOG = f"""\
   Version:
     pkce_oidc_token.py {__version__} (use -V or --version to print and exit)
   
   Config file (~/.pkce_oidc_token.env):
     Loaded before argparse defaults (environment variables and CLI flags override it).
     Lines starting with '#' are comments; blank lines and 'export KEY=VAL' are supported.
   
     Supported keys and defaults:
       PKCE_OIDC_BASE          <REQUIRED: no default; set in env file, env, or --oidc-base>
       PKCE_CLIENT_ID          openstack-cli
       PKCE_REDIRECT_URI       http://127.0.0.1:8080/callback
       PKCE_SCOPE              "openid profile email"
       PKCE_PROMPT             login
       PKCE_MAX_AGE            0
       PKCE_TOKEN_TTL          300
       PKCE_STRICT_TTL         false
       PKCE_TIMEOUT            180
       PKCE_INSECURE           false
       PKCE_LOGOUT_ON_DEFAULT  true
   
     Example ~/.pkce_oidc_token.env:
       PKCE_OIDC_BASE=https://<keycloak-host>/realms/<realm>/protocol/openid-connect
       PKCE_CLIENT_ID=openstack-cli
       PKCE_REDIRECT_URI=http://127.0.0.1:8080/callback
       PKCE_SCOPE="openid profile email"
       PKCE_PROMPT=login
       PKCE_MAX_AGE=0
       PKCE_TOKEN_TTL=120
       PKCE_STRICT_TTL=false
       PKCE_TIMEOUT=180
       PKCE_LOGOUT_ON_DEFAULT=true
       PKCE_INSECURE=false
   
   Examples:
     # 0. Check script version
     pkce_oidc_token.py --version
   
     # 1. Default run (uses ~/.pkce_oidc_token.env, forces login + max_age=0, logs out of Keycloak)
     pkce_oidc_token.py
   
     # 2. Capture access token for OpenStack CLI
     OS_TOKEN=$(pkce_oidc_token.py --no-browser)
   
     # 3. Validate a 60s token lifetime and fail if Keycloak issues a shorter one
     pkce_oidc_token.py --token-ttl 60 --strict-ttl
   
     # 4. Reuse an existing SSO session and keep the Keycloak session open
     pkce_oidc_token.py --prompt "" --max-age "" --no-logout
   
     # 5. Override client, callback port, and TLS verification for a test realm
     pkce_oidc_token.py --client-id openstack-horizon --redirect-uri http://127.0.0.1:18080/callback --insecure
   
   Notes:
     - Token duration (--token-ttl) checks 'expires_in' returned by Keycloak; actual
       lifetimes are controlled by Keycloak realm/client policies.
     - Server-side /logout revokes tokens/sessions on Keycloak, not cookies in your browser.
   """
   
   
   def load_env_file(path: Path) -> dict[str, str]:
       values: dict[str, str] = {}
       if not path.is_file():
           return values
   
       for raw_line in path.read_text(encoding="utf-8").splitlines():
           line = raw_line.strip()
           if not line or line.startswith("#"):
               continue
           if line.startswith("export "):
               line = line[len("export ") :].strip()
           if "=" not in line:
               continue
           key, val = line.split("=", 1)
           key = key.strip()
           val = val.strip()
           if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
               val = val[1:-1]
           values[key] = val
   
       return values
   
   
   def parse_bool(value: str | bool | None, default: bool = False) -> bool:
       if isinstance(value, bool):
           return value
       if value is None:
           return default
       return value.strip().lower() in {"1", "true", "yes", "on"}
   
   
   def build_pkce_pair() -> tuple[str, str]:
       verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
       digest = hashlib.sha256(verifier.encode("ascii")).digest()
       challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
       return verifier, challenge
   
   
   def wait_for_auth_code(host: str, port: int, path: str, expected_state: str, timeout: int) -> str:
       result: dict[str, str | None] = {"code": None, "error": None}
       done = threading.Event()
   
       class CallbackHandler(BaseHTTPRequestHandler):
           def do_GET(self):
               parsed = urllib.parse.urlparse(self.path)
               qs = urllib.parse.parse_qs(parsed.query)
   
               if parsed.path != path:
                   self.send_response(404)
                   self.end_headers()
                   self.wfile.write(b"Not found")
                   return
   
               if "error" in qs:
                   err = qs.get("error", ["unknown_error"])[0]
                   desc = qs.get("error_description", [""])[0]
                   result["error"] = f"{err}: {desc}".strip(": ")
                   self.send_response(400)
                   self.send_header("Content-Type", "text/html; charset=utf-8")
                   self.end_headers()
                   self.wfile.write(b"<h3>Login failed. Check your terminal.</h3>")
                   done.set()
                   return
   
               returned_state = qs.get("state", [""])[0]
               if returned_state != expected_state:
                   result["error"] = "State mismatch (possible CSRF or stale callback)"
                   self.send_response(400)
                   self.send_header("Content-Type", "text/html; charset=utf-8")
                   self.end_headers()
                   self.wfile.write(b"<h3>Invalid state parameter.</h3>")
                   done.set()
                   return
   
               code = qs.get("code", [""])[0]
               if not code:
                   result["error"] = "Missing authorization code in callback"
                   self.send_response(400)
                   self.end_headers()
                   self.wfile.write(b"<h3>Missing authorization code.</h3>")
                   done.set()
                   return
   
               result["code"] = code
               self.send_response(200)
               self.send_header("Content-Type", "text/html; charset=utf-8")
               self.end_headers()
               self.wfile.write(b"<h3>Authentication complete. You can close this browser tab.</h3>")
               done.set()
   
           def log_message(self, format, *args):
               return
   
       server = HTTPServer((host, port), CallbackHandler)
       thread = threading.Thread(target=server.serve_forever, daemon=True)
       thread.start()
   
       try:
           if not done.wait(timeout=timeout):
               raise TimeoutError(f"Timed out after {timeout}s waiting for callback on http://{host}:{port}{path}")
       finally:
           server.shutdown()
           server.server_close()
   
       if result["error"]:
           raise RuntimeError(result["error"])
       if not result["code"]:
           raise RuntimeError("No authorization code received")
   
       return result["code"]
   
   
   def close_keycloak_session(
       oidc_base: str,
       client_id: str,
       id_token: str | None,
       refresh_token: str | None,
       verify: bool,
   ) -> None:
       base = oidc_base.rstrip("/")
   
       if refresh_token:
           try:
               rev_resp = requests.post(
                   f"{base}/revoke",
                   data={
                       "client_id": client_id,
                       "token": refresh_token,
                       "token_type_hint": "refresh_token",
                   },
                   timeout=15,
                   verify=verify,
               )
               if rev_resp.status_code >= 400:
                   print(f"WARN: Token revocation returned HTTP {rev_resp.status_code}", file=sys.stderr)
           except Exception as exc:
               print(f"WARN: Token revocation failed: {exc}", file=sys.stderr)
   
       logout_params = {"client_id": client_id}
       if id_token:
           logout_params["id_token_hint"] = id_token
   
       try:
           logout_resp = requests.get(
               f"{base}/logout",
               params=logout_params,
               timeout=15,
               verify=verify,
               allow_redirects=True,
           )
           if logout_resp.status_code >= 400:
               print(f"WARN: Keycloak logout returned HTTP {logout_resp.status_code}", file=sys.stderr)
           else:
               print("Keycloak session logout requested.", file=sys.stderr)
       except Exception as exc:
           print(f"WARN: Keycloak logout request failed: {exc}", file=sys.stderr)
   
   
   def main() -> int:
       env_cfg = load_env_file(ENV_FILE_PATH)
   
       def cfg(env_key: str, fallback: Optional[str]) -> Optional[str]:
           if env_key in os.environ and os.environ[env_key] != "":
               return os.environ[env_key]
           if env_key in env_cfg and env_cfg[env_key] != "":
               return env_cfg[env_key]
           return fallback
   
       default_oidc_base = cfg("PKCE_OIDC_BASE", None)
       default_client_id = cfg("PKCE_CLIENT_ID", "openstack-cli")
       default_redirect_uri = cfg("PKCE_REDIRECT_URI", "http://127.0.0.1:8080/callback")
       default_scope = cfg("PKCE_SCOPE", "openid profile email")
       default_prompt = cfg("PKCE_PROMPT", "login")
       default_max_age = cfg("PKCE_MAX_AGE", "0")
       default_token_ttl = int(cfg("PKCE_TOKEN_TTL", "300"))
       default_strict_ttl = parse_bool(cfg("PKCE_STRICT_TTL", "false"), default=False)
       default_timeout = int(cfg("PKCE_TIMEOUT", "180"))
       default_insecure = parse_bool(cfg("PKCE_INSECURE", "false"), default=False)
       logout_on_default = parse_bool(cfg("PKCE_LOGOUT_ON_DEFAULT", "true"), default=True)
   
       parser = argparse.ArgumentParser(
           description="Run PKCE login against Keycloak and print access token.",
           epilog=HELP_EPILOG,
           formatter_class=argparse.RawDescriptionHelpFormatter,
       )
       parser.add_argument(
           "-V",
           "--version",
           action="version",
           version=f"%(prog)s {__version__}",
           help="Show program version number and exit",
       )
       parser.add_argument("--oidc-base", default=default_oidc_base, help="Keycloak openid-connect base URL")
       parser.add_argument("--client-id", default=default_client_id, help="Keycloak client ID")
       parser.add_argument("--redirect-uri", default=default_redirect_uri, help="Local redirect URI")
       parser.add_argument("--scope", default=default_scope, help="OAuth2/OIDC scopes")
       parser.add_argument(
           "--prompt",
           default=default_prompt,
           help="OIDC prompt parameter (e.g., 'login' to force reauthentication, '' to omit)",
       )
       parser.add_argument(
           "--max-age",
           default=default_max_age,
           help="OIDC max_age in seconds (e.g., '0' to force fresh authentication, '' to omit)",
       )
       parser.add_argument(
           "--token-ttl",
           type=int,
           default=default_token_ttl,
           help="Desired token lifetime in seconds (validates returned expires_in; e.g., 60, 120, 300)",
       )
       parser.add_argument(
           "--strict-ttl",
           action="store_true",
           default=default_strict_ttl,
           help="Fail if Keycloak returns expires_in shorter than --token-ttl",
       )
       parser.add_argument("--timeout", type=int, default=default_timeout, help="Seconds to wait for browser login")
       parser.add_argument("--no-browser", action="store_true", help="Print auth URL instead of opening browser")
       parser.add_argument("--insecure", action="store_true", default=default_insecure, help="Disable TLS verification")
       parser.add_argument(
           "--no-logout",
           action="store_true",
           help="Skip Keycloak session logout even when prompt='login' and max_age='0'",
       )
       args = parser.parse_args()
   
       if not args.oidc_base:
           raise ValueError(
               "PKCE_OIDC_BASE is required (set it in ~/.pkce_oidc_token.env, environment, or --oidc-base)"
           )
       if args.token_ttl <= 0:
           raise ValueError("--token-ttl must be a positive integer")
   
       verify_tls = not args.insecure
       if args.insecure:
           urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
   
       parsed_redirect = urllib.parse.urlparse(args.redirect_uri)
       host = parsed_redirect.hostname or "127.0.0.1"
       port = parsed_redirect.port or 8080
       path = parsed_redirect.path or "/callback"
   
       verifier, challenge = build_pkce_pair()
       state = secrets.token_urlsafe(24)
   
       auth_params = {
           "client_id": args.client_id,
           "response_type": "code",
           "scope": args.scope,
           "redirect_uri": args.redirect_uri,
           "state": state,
           "code_challenge": challenge,
           "code_challenge_method": "S256",
       }
       if args.prompt:
           auth_params["prompt"] = args.prompt
       if args.max_age != "":
           auth_params["max_age"] = args.max_age
   
       auth_url = f"{args.oidc_base.rstrip('/')}/auth?" + urllib.parse.urlencode(auth_params)
   
       if args.no_browser:
           print(f"Open this URL in your browser:\n{auth_url}", file=sys.stderr)
       else:
           print(f"Opening browser for login...\nIf it doesn't open, visit:\n{auth_url}", file=sys.stderr)
           webbrowser.open(auth_url)
   
       code = wait_for_auth_code(host, port, path, state, args.timeout)
   
       token_url = f"{args.oidc_base.rstrip('/')}/token"
       resp = requests.post(
           token_url,
           data={
               "grant_type": "authorization_code",
               "client_id": args.client_id,
               "code": code,
               "redirect_uri": args.redirect_uri,
               "code_verifier": verifier,
           },
           timeout=30,
           verify=verify_tls,
       )
       resp.raise_for_status()
       payload = resp.json()
   
       access_token = payload.get("access_token")
       if not access_token:
           raise RuntimeError(f"Token response missing access_token: {payload}")
   
       expires_in = payload.get("expires_in")
       if isinstance(expires_in, (int, float)) and expires_in < args.token_ttl:
           msg = f"Keycloak returned expires_in={int(expires_in)}s, which is shorter than --token-ttl={args.token_ttl}s"
           if args.strict_ttl:
               raise RuntimeError(msg)
           print(f"WARN: {msg}", file=sys.stderr)
   
       should_logout = (
           logout_on_default
           and not args.no_logout
           and args.prompt == "login"
           and args.max_age == "0"
       )
       if should_logout:
           close_keycloak_session(
               oidc_base=args.oidc_base,
               client_id=args.client_id,
               id_token=payload.get("id_token"),
               refresh_token=payload.get("refresh_token"),
               verify=verify_tls,
           )
   
       print(access_token)
       return 0
   
   
   if __name__ == "__main__":
       try:
           sys.exit(main())
       except Exception as exc:
           print(f"ERROR: {exc}", file=sys.stderr)
           sys.exit(1)
   ```
   
 
### Simple configuration related to the openstack-pkce realm (Keycloak)

- **1. Realm Summary, Session Timeouts, and Flows.**

   ```bash
   [root@idp kc-export]# python3 -c 'import json; d = json.load(open("/tmp/kc-export/openstack-pkce-realm.json")); print(json.dumps({k: d.get(k) for k in ["realm", "enabled", "sslRequired", "ssoSessionIdleTimeout", "ssoSessionMaxLifespan", "browserFlow", "clientAuthenticationFlow", "directGrantFlow", "loginTheme"]}, indent=2))'
   {
     "realm": "openstack-pkce",
     "enabled": true,
     "sslRequired": "external",
     "ssoSessionIdleTimeout": 1800,
     "ssoSessionMaxLifespan": 36000,
     "browserFlow": "browser",
     "clientAuthenticationFlow": "clients",
     "directGrantFlow": "direct grant",
     "loginTheme": null
   }
   ```

- **2. openstack-cli Client Configuration.**

   ```bash
   [root@idp ~]# python3 -c 'import json; d = json.load(open("/tmp/kc-export/openstack-pkce-realm.json")); cs = [c for c in d.get("clients", []) if c.get("clientId") == "openstack-cli"]; print(json.dumps([{k: c.get(k) for k in ["clientId", "enabled", "publicClient", "standardFlowEnabled", "directAccessGrantsEnabled", "secret", "redirectUris", "webOrigins", "attributes", "authenticationFlowBindingOverrides"]} | {"protocolMappers": [m.get("name") for m in c.get("protocolMappers", [])]} for c in cs], indent=2))'
   [
     {
       "clientId": "openstack-cli",
       "enabled": true,
       "publicClient": true,
       "standardFlowEnabled": true,
       "directAccessGrantsEnabled": false,
       "secret": null,
       "redirectUris": [
         "http://127.0.0.1:8080/callback"
       ],
       "webOrigins": [
         "http://127.0.0.1:8080"
       ],
       "attributes": {
         "client.introspection.response.allow.jwt.claim.enabled": "false",
         "oauth2.device.authorization.grant.enabled": "false",
         "backchannel.logout.revoke.offline.tokens": "false",
         "use.refresh.tokens": "true",
         "oidc.ciba.grant.enabled": "false",
         "client.use.lightweight.access.token.enabled": "false",
         "backchannel.logout.session.required": "true",
         "client_credentials.use_refresh_token": "false",
         "tls.client.certificate.bound.access.tokens": "false",
         "require.pushed.authorization.requests": "false",
         "acr.loa.map": "{}",
         "display.on.consent.screen": "false",
         "pkce.code.challenge.method": "S256",
         "token.response.type.bearer.lower-case": "false"
       },
       "authenticationFlowBindingOverrides": {},
       "protocolMappers": []
     }
   ]
   ```
 
- **3. Groups and Users mapping in IdP**

   | User | Keycloak Group (Live / UI) | Keystone Group (`Default`) | Keystone Roles |
   | :--- | :--- | :--- | :--- |
   | `oidc-admin` | `openstack-admins` (confirmed in Admin Console) | `oidc-admin-group` (via `pkce-per-user-mapping`) | `admin` on `test-pkce-1`, `test-pkce-2`, `admin`, and `Default` |
   | `pkce1` | Expected `pkce1-group` (unconfirmed in screenshots) | `pkce1-group` (via `pkce-per-user-mapping`) | `member` on `test-pkce-1` |
   | `pkce2` | Expected `pkce2-group` (unconfirmed in screenshots) | `pkce2-group` (via `pkce-per-user-mapping`) | `member` on `test-pkce-2` |

### Configuration steps applied to RHOSO.

- **1. Create Projects and Groups in the Default Domain.**
   - Creates two isolated projects (test-pkce-1 and test-pkce-2) and two corresponding groups (pkce1-group and pkce2-group) so permissions can be managed per project.

      ```bash
      openstack project create --domain Default test-pkce-1
      openstack project create --domain Default test-pkce-2

      openstack group create --domain Default pkce1-group
      openstack group create --domain Default pkce2-group
      openstack group create --domain Default oidc-admin-group
      ```

- **2. Assign Project Roles to Each Group.**
   - Grants the member role on test-pkce-1 to pkce1-group and on test-pkce-2 to pkce2-group, then lists the resulting role assignments to confirm isolation.

      ```bash
      openstack role add --group pkce1-group --group-domain Default --project test-pkce-1 member
      openstack role add --group pkce2-group --group-domain Default --project test-pkce-2 member

      openstack role assignment list --group pkce1-group --group-domain Default --names
      openstack role assignment list --group pkce2-group --group-domain Default --names
      ```

- **3. Bind admin to oidc-admin-group.**
   - Grant admin to oidc-admin-group@Default on the target projects and domain.

   ```bash
   openstack role add --group oidc-admin-group --group-domain Default --project test-pkce-1 admin
   openstack role add --group oidc-admin-group --group-domain Default --project test-pkce-2 admin
   openstack role add --group oidc-admin-group --group-domain Default --project admin admin
   openstack role add --group oidc-admin-group --group-domain Default --domain Default admin
   ```

- **4. Write the Federation Attribute Mapping Rules.**
   - Writes `/tmp/pkce-per-user-mapping.json` so `{0}` captures `OIDC-preferred_username` for the federated user name while `OIDC-groups` with `any_one_of` routes `openstack-admins` to `oidc-admin-group`, `pkce1-group` to `pkce1-group`, and `pkce2-group` to `pkce2-group` in the `Default` domain.
   
      ```bash
      cat <<'EOF' > /tmp/pkce-per-user-mapping.json
      [
        {
          "local": [
            {
              "user": { "name": "{0}" },
              "group": { "name": "oidc-admin-group", "domain": { "name": "Default" } }
            }
          ],
          "remote": [
            { "type": "OIDC-preferred_username" },
            { "type": "OIDC-groups", "any_one_of": ["openstack-admins"] }
          ]
        },
        {
          "local": [
            {
              "user": { "name": "{0}" },
              "group": { "name": "pkce1-group", "domain": { "name": "Default" } }
            }
          ],
          "remote": [
            { "type": "OIDC-preferred_username" },
            { "type": "OIDC-groups", "any_one_of": ["pkce1-group"] }
          ]
        },
        {
          "local": [
            {
              "user": { "name": "{0}" },
              "group": { "name": "pkce2-group", "domain": { "name": "Default" } }
            }
          ],
          "remote": [
            { "type": "OIDC-preferred_username" },
            { "type": "OIDC-groups", "any_one_of": ["pkce2-group"] }
          ]
        }
      ]
      EOF
      ```

- **5. Register the Mapping, Identity Provider, and Federation Protocol.**
   - Creates pkce-per-user-mapping from /tmp/pkce-per-user-mapping.json (or updates it if it already exists), registers the kcPKCE identity provider for the openstack-pkce realm, and links the openid protocol to the mapping.

      ```bash
      openstack mapping create pkce-per-user-mapping --rules /tmp/pkce-per-user-mapping.json

      openstack identity provider create kcPKCE \
        --remote-id "https://idp.rbruzzon.com:8443/realms/openstack-pkce" \
        --enable

      openstack federation protocol create openid \
        --identity-provider kcPKCE \
        --mapping pkce-per-user-mapping  
      ```


