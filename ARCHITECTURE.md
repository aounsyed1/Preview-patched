# Preview architecture

```text
Browser
  |  view home / submit URL
  v
Express (server.js, one Node process)
  |-- GET /           -> public/index.html (static, no outbound request)
  |-- GET /health     -> {"ok": true}
  |-- GET /internal   -> desk note (404 unless INTERNAL_TOKEN header matches)
  |
  '-- POST /preview url=...
          -> fetcher.js: allow http/https on 80/443 only
          -> resolve host, reject non-public addresses
          -> server makes the request, re-checks each redirect
          -> extract <title> + first 240 chars, escape, render page
```

The browser never contacts the previewed site. The Node server process makes the outbound request from the host's network position, which is why an unchecked URL could reach `127.0.0.1`, the private network, or cloud metadata.

Nothing is stored. The saved cards are a fixed list in `server.js`. `GET /` serves the static home page with those cards, and `POST /preview` returns a server-rendered copy of the same page with the fetched card above them. That card exists only in that response.
