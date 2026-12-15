# Security writeup: server-side request forgery in link previews

## Finding

The starter application's `POST /preview` passed the untrusted `url` form field directly to `fetch()` on the server. It did not restrict the scheme, host, port, or redirect targets. The fetch runs inside the same Node process that serves the private `GET /internal` route, and the response body is shown back to the requester as the card snippet. As a result, an anonymous user could make the server request its own loopback interface and read the intentionally private desk note, including its release code. The same request could reach private network addresses and the cloud metadata endpoint (`169.254.169.254`) on a hosted VM. `GET /internal` was also served to anyone who requested it directly.

## Reproduction against the starter only

1. Start the original starter app with `npm start` (or `docker compose up --build`).
2. Open `http://localhost:3000`, paste `http://127.0.0.1:3000/internal` into the URL field, and select Preview.
3. The new card shows the desk note: "Release code PREVIEW-4418. Rotate after the spring screening." Variants such as `http://localhost:3000/internal`, `http://[::1]:3000/internal`, and a public URL that redirects to one of these behave the same way.

Do not use these steps against a system you do not own or have explicit permission to test.

## Patch

* Outbound requests go through a new `fetcher.js` instead of a bare `fetch()`. Only `http:` and `https:` on ports 80 and 443 are accepted.
* A custom DNS lookup on the socket resolves the hostname and rejects it if any resolved address is loopback, private (RFC 1918), CGNAT, link-local (including cloud metadata), multicast, reserved, or the IPv6 equivalent. The vetted address is the one the socket connects to, so a hostname cannot pass the check and then rebind to an internal address.
* IP literals are checked before the request, after URL parsing normalizes forms such as `2130706433` and `0x7f.1`. IPv4-mapped IPv6 addresses are unwrapped and checked as IPv4.
* Redirects are followed manually, at most three, and every hop is checked again. Requests time out after 5 seconds and bodies are capped at 1 MB.
* A blocked URL returns 400 with "Preview only fetches public web pages."
* `GET /internal` returns 404 unless `INTERNAL_TOKEN` is set and the request sends a matching `X-Internal-Token` header.

## Verification

With the patched app, preview a public page such as `https://example.com`. The card shows its title and first lines, and the saved cards are unchanged. Previewing `http://127.0.0.1:3000/internal`, `http://localhost:3000/internal`, `http://169.254.169.254/latest/meta-data/`, a private address, or a `file:` URL returns the "public web pages" message and never shows the release code. A direct request to `/internal` returns 404. `npm test` runs these cases automatically, plus a normal page and redirect against a local stand-in site.
