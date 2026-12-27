# Logout and page branding

Use a public landing page. A protected destination can immediately start another sign-in.

| Application UI | Integration |
|---|---|
| Link with confirmation | Link to `/.abalone/logout`. The GET shows a form and leaves the session active. |
| Own sign-out button | Submit an empty form with `method="post"` and `action="/.abalone/logout"` from the application origin. |
| Own sign-out button with a chosen destination | Request a token and submit it in a form as shown below. |

Serve the application over HTTPS. Native form submissions must send the application's exact `Origin`. Use `Referrer-Policy: same-origin` on the submitting page instead of `no-referrer`. If your CSP sets `form-action`, allow the submission and the provider, callback and landing origins in its redirect chain. Abalone sets these policies on its own confirmation page.

## Configure the landing page

Add the two application keys to your existing application table. Use the same settings on all browser routes sharing a host.

```toml
[[applications]]
id = "wiki"
audience = "https://wiki.example.com"
logout_redirect_uri = "https://wiki.example.com/goodbye"
logout_redirect_uris = ["https://portal.example.com/exit"]

[pages]
product_name = "Example"
stylesheet_url = "https://assets.example.com/auth.css"

[pages.redirects]
signed_out = "https://www.example.com/goodbye"
```

The selected token destination takes precedence over the application default. Without either, the global destination receives `?code=signed_out`. Without any destination, Abalone shows its signed-out page. Already-ended sessions skip token destinations and use the global fallback.

A same-origin absolute URL or canonical path such as `/goodbye?lang=fr` needs no registration. External destinations must match the application's default or an additional registered URL, including the query string. Use HTTPS URLs of at most 2,048 bytes without credentials, fragments or reserved Abalone paths. Never select a destination that forwards arbitrary user-supplied URLs.

Keep the identity provider's registered post-logout callback at `https://auth.example.com/.abalone/logged-out` and enable return of the [OIDC state parameter](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout). Abalone uses state and the matching central cookie to finish logout and select the destination once. A missing cookie or state, or a delay over five minutes, prevents a custom redirect. Revocation still takes effect. If a new session is already active, the callback leaves it intact and reports that it could not confirm logout.

Use HTTPS landing URLs with DNS names. The host must be compatible with the confirmation form's Content Security Policy. IPv6 literals are unsupported. The absolute URL must fit within 2,048 bytes both before and after URL encoding.

## Submit a token from your application

```html
<form id="logout" method="post" action="/.abalone/logout">
  <input type="hidden" name="csrf">
  <button type="submit">Sign out</button>
</form>
```

Attach this handler in your application's JavaScript. Use a native form submission so the browser follows the provider redirect as a navigation.

```js
const form = document.querySelector("#logout");
form.addEventListener("submit", async event => {
  event.preventDefault();
  try {
    const result = await fetch("/.abalone/logout/token", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uri: "/goodbye?lang=fr", expires_in: 600 })
    });
    if (!result.ok) throw new Error("Could not prepare logout");
    form.elements.csrf.value = (await result.json()).csrf_token;
    form.submit();
  } catch {
    window.location.assign("/.abalone/logout");
  }
});
```

Both fields are optional. The default is 300 seconds, with a range of 1–1,800 seconds and a cap at the session's absolute expiry. Keep tokens out of logs, URLs and persistent storage. With an active session, an expired token on a browser form takes the user to a fresh confirmation. An invalid token or origin is refused. HTML form errors keep their status code. API callers can request JSON. See the [endpoint contract](contracts/endpoints.md#application-logout-tokens).

## Style the pages

Use the built-in responsive light and dark theme, a local `stylesheet_file`, or a browser-loaded `stylesheet_url`. Only one stylesheet source may be configured. The remote server controls caching and sees visitors' IP addresses. Use a dedicated, cookieless origin with no untrusted uploads. CSS can change what users see, and suppressing the referrer still allows eligible cookies for the asset host. Choose local CSS to keep browser requests on your own origin. A local PNG logo is optional. See [page settings](contracts/configuration.md#214-pages) and the [Kubernetes example](../deploy/kubernetes/configmap.yaml).

## Browser regression

The optional `chromium_logout` test uses a local HTTPS edge, synthetic sessions and a test provider. In an isolated environment with Node, Playwright 1.62.0 and matching Chromium available, run `cargo test -p abalone --test e2e chromium_logout -- --ignored --exact`. The test needs only loopback networking. It checks direct remote styling, an HTML rejection, both logout flows and session revocation on another application.
