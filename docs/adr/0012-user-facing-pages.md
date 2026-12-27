# 0012. User-facing pages

- Status: accepted
- Date: 2026-12-10
- Amended 2026-12-11: `POST /.abalone/logout` requires an `Origin` header equal to the serving origin; a missing `Origin` is refused (threat-model P17). Logout also sends `Clear-Site-Data` for the origin's cache and storage. The session endpoints exist only on the auth origin and on hosts with a `browser` route.

## Context

Login can be a pure redirect. A few situations still need something rendered: logout initiated by a link, and errors on browser navigations. Any page Abalone renders is attack surface on the most sensitive origin.

## Decision

- Login: no page. One provider per route means a direct redirect.
- Logout:
  - `POST /.abalone/logout` with a same-origin check (`Origin` required and equal to the serving origin) performs the logout. Applications log users out this way and need no page. Hosts without `browser` routes do not serve it.
  - `GET /.abalone/logout` renders a confirmation page with a single POST button. A GET never logs anyone out, which prevents logout CSRF.
- HTML errors are available for navigations and for requests explicitly preferring HTML (routing.md §5.1). Form POST errors retain their status and never trigger a sign-in redirect.
- All pages are static HTML compiled into the binary with no JavaScript, template engine or user-supplied content echoed. They use `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'` and `Cache-Control: no-store`. The logout confirmation uses `same-origin` in both the referrer meta element and HTTP header. This keeps the native form POST's Origin intact while withholding cross-origin referrers. All other pages use `no-referrer`.
- Browsers can enforce `form-action` across the logout redirect chain. Only the active logout form extends that directive with the validated end-session origins for the current sessions, the auth origin and the configured signed-out origin. Never copy the request URL or a token-bearing redirect into CSP.
- An operator may redirect navigation error pages to an external URL carrying only an error code.
- Pages are available in English and French, chosen from `Accept-Language`.

## Consequences

- Escape the configured product name and stylesheet link in HTML. No page uses an operator-supplied template.
- A direct HTTPS stylesheet replaces `style-src 'self'` with its validated origin. Its link uses `referrerpolicy="no-referrer"`. Its host controls visual presentation and caching and sees visitor requests. A configured local PNG logo adds `img-src 'self'`. Neither option changes form targets.

## Alternatives considered

- **Pure redirects, no pages.** Leaves no safe way to handle link-initiated logout or navigation errors.
- **Templated pages.** Rejected: a template engine and dynamic content on the authentication origin are not worth the risk.
