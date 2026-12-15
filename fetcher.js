// Outbound fetch for previews, hardened against SSRF.
//
// Rules:
//   - only http: and https:, only the default ports (80 / 443)
//   - every address the request connects to must be a public unicast address
//   - the check runs inside the socket's DNS lookup, so the IP that was checked
//     is the IP that gets connected to (no DNS-rebinding gap)
//   - redirects are followed by hand (max 3) and every hop is checked again
//   - 5 s timeout, 1 MB body cap
const http = require("http");
const https = require("https");
const dns = require("dns");
const net = require("net");

const MAX_REDIRECTS = 3;
const TIMEOUT_MS = 5000;
const MAX_BYTES = 1024 * 1024;
const ALLOWED_PORTS = { "http:": "80", "https:": "443" };

class BlockedError extends Error {}

const blocked = new net.BlockList();
[
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]
].forEach(([a, p]) => blocked.addSubnet(a, p, "ipv4"));
[
  ["::", 128], ["::1", 128], ["64:ff9b::", 96], ["100::", 64],
  ["2001::", 32], ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10],
  ["fec0::", 10], ["ff00::", 8]
].forEach(([a, p]) => blocked.addSubnet(a, p, "ipv6"));

// Note: Node's BlockList matches IPv4 addresses against ::ffff:0:0/96 rules, so
// IPv4-mapped IPv6 (::ffff:a.b.c.d) is unwrapped here instead of listed above.
function isPublicAddress(address) {
  const mapped = /^::ffff:(?:0:)?(.+)$/i.exec(address);
  if (mapped) {
    let v4 = mapped[1];
    if (!net.isIPv4(v4)) {
      const m = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(v4);
      if (!m) return false;
      const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
      v4 = [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");
    }
    return isPublicAddress(v4);
  }
  const family = net.isIP(address);
  if (family === 4) return !blocked.check(address, "ipv4");
  if (family === 6) return !blocked.check(address, "ipv6");
  return false;
}

function createFetcher({ isAllowed = isPublicAddress, enforcePorts = true } = {}) {
  // Called by the socket instead of dns.lookup. Handles both call styles
  // ({ all: true } returns an array; otherwise a single address).
  function guardedLookup(hostname, options, callback) {
    if (typeof options === "function") { callback = options; options = {}; }
    const opts = typeof options === "number" ? { family: options } : { ...options };
    dns.lookup(hostname, { ...opts, all: true }, (err, addresses) => {
      if (err) return callback(err);
      if (!addresses.length || addresses.some((a) => !isAllowed(a.address))) {
        return callback(new BlockedError(`${hostname} resolves to a non-public address`));
      }
      if (opts.all) return callback(null, addresses);
      callback(null, addresses[0].address, addresses[0].family);
    });
  }

  function checkUrl(raw) {
    let url;
    try { url = new URL(raw); } catch { throw new BlockedError("Not a valid URL"); }
    if (!(url.protocol in ALLOWED_PORTS)) throw new BlockedError("Only http and https URLs");
    if (enforcePorts && url.port && url.port !== ALLOWED_PORTS[url.protocol]) {
      throw new BlockedError("Only the default web ports");
    }
    // Node never runs the lookup hook for IP literals, so check those here.
    // WHATWG URL parsing has already normalised 2130706433, 0x7f.1, etc.
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (net.isIP(host) && !isAllowed(host)) throw new BlockedError("Address not allowed");
    return url;
  }

  function requestOnce(url) {
    return new Promise((resolve, reject) => {
      const lib = url.protocol === "https:" ? https : http;
      const req = lib.get(url, {
        lookup: guardedLookup,
        agent: false,
        timeout: TIMEOUT_MS,
        headers: { "user-agent": "PreviewBot/1.0", accept: "text/html,text/plain;q=0.9,*/*;q=0.1" }
      }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          return resolve({ redirect: res.headers.location, status: res.statusCode });
        }
        const chunks = [];
        let size = 0;
        res.on("data", (c) => {
          size += c.length;
          if (size > MAX_BYTES) { req.destroy(); return resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }); }
          chunks.push(c);
        });
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
        res.on("error", reject);
      });
      req.on("timeout", () => req.destroy(new Error("Timed out")));
      req.on("error", reject);
    });
  }

  return async function fetchPreview(raw) {
    let url = checkUrl(raw);
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      const result = await requestOnce(url);
      if (!result.redirect) return result;
      url = checkUrl(new URL(result.redirect, url).toString());
    }
    throw new BlockedError("Too many redirects");
  };
}

module.exports = { createFetcher, isPublicAddress, BlockedError, fetchPreview: createFetcher() };
