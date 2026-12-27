// Offline test edge for the Rust chromium_logout fixture. Never log cookies,
// tokens, browser errors or the provider's request URL.
const { chromium } = require("playwright");
const http = require("node:http");
const https = require("node:https");
const { port, jars, key, cert } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const authCallback = "https://auth.test/.abalone/logged-out";
let step = "start", browser, provider, callback, css, origin;
function check(condition) {
  if (!condition) throw Error();
}
const edge = https.createServer({ key, cert }, (req, res) => {
  const host = req.headers.host;
  const url = new URL(req.url, "https://" + host);
  const params = url.searchParams;
  if (host === "assets.test" && url.pathname === "/live.css") {
    css = !req.headers.referer;
    res.writeHead(200, { "Content-Type": "text/css", "Cache-Control": "no-store" });
    return res.end("main { color: rgb(12, 34, 56) }");
  }
  if (host === "idp-a.test" && url.pathname === "/session/end") {
    provider = params.get("post_logout_redirect_uri") === authCallback && params.has("id_token_hint");
    const next = new URL(authCallback);
    if (params.has("state")) next.searchParams.set("state", params.get("state"));
    res.writeHead(302, { Location: next.href });
    return res.end();
  }
  if (host === "landing.test") return res.end("Signed out");
  if (host === "app2.test" && url.pathname === "/test-client") {
    res.writeHead(200, { "Content-Type": "text/html" });
    return res.end('<form method="post" action="/.abalone/logout"><input type="hidden" name="csrf"><button>Logout</button></form>');
  }
  if (!["auth.test", "app.test", "app2.test"].includes(host)) {
    res.writeHead(404);
    return res.end();
  }
  if (host === "auth.test" && url.pathname === "/.abalone/logged-out") callback = true;
  if (req.method === "POST") origin = req.headers.origin === "https://app2.test";
  const upstream = http.request({
    hostname: "127.0.0.1", port, path: req.url, method: req.method, headers: req.headers,
  }, reply => {
    res.writeHead(reply.statusCode, reply.headers);
    reply.pipe(res);
  });
  upstream.on("error", () => res.destroy());
  req.pipe(upstream);
});

async function exercise(jar, custom) {
  provider = callback = origin = css = false;
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  for (const [domain, cookies] of Object.entries(jar)) {
    for (const [name, value] of Object.entries(cookies)) {
      await ctx.addCookies([{ name, value, domain, path: "/", secure: true, httpOnly: true, sameSite: "Lax" }]);
    }
  }
  const page = await ctx.newPage();
  page.setDefaultTimeout(10000);
  step = "sibling signed in";
  const sibling = "https://app.test/hello";
  check((await page.goto(sibling)).status() === 200);
  if (custom) {
    step = "token request";
    await page.goto("https://app2.test/test-client");
    check(await page.evaluate(async () => {
      const response = await fetch("/.abalone/logout/token", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ expires_in: 600, redirect_uri: "https://landing.test/custom" }),
      });
      const data = await response.json();
      document.querySelector("input").value = data.csrf_token;
      return response.ok && data.expires_in === 600;
    }));
  } else {
    step = "branding";
    const form = "https://app2.test/.abalone/logout";
    await page.goto(form);
    check(css && await page.locator(".brand").innerText() === "Example & Co");
    check(await page.locator("main").evaluate(el => getComputedStyle(el).color) === "rgb(12, 34, 56)");
    step = "HTML rejection";
    await page.locator("input[name=csrf]").evaluate(el => { el.value = "invalid"; });
    const rejected = page.waitForResponse(r => r.request().method() === "POST");
    await page.locator("button").click();
    const denied = await rejected;
    check(denied.status() === 403 && denied.headers()["content-type"].startsWith("text/html"));
    await page.goto(form);
  }
  step = custom ? "custom landing" : "default landing";
  await page.locator("button").click();
  await page.waitForURL("https://landing.test/" + (custom ? "custom" : "bye?code=signed_out"));
  check(provider && callback && origin);
  step = "sibling revoked";
  const result = page.waitForResponse(r => r.url() === sibling);
  const nav = page.goto(sibling).catch(() => {});
  check((await result).status() === 302);
  await nav;
  await ctx.close();
}
async function main() {
  await new Promise(resolve => edge.listen(0, "127.0.0.1", resolve));
  browser = await chromium.launch({ args: [
    "--host-resolver-rules=MAP *.test 127.0.0.1:" + edge.address().port, "--no-proxy-server",
  ] });
  await exercise(jars[0], false);
  await exercise(jars[1], true);
}
main().catch(() => {
  console.error("Chromium logout failed at", step);
  process.exitCode = 1;
}).finally(async () => {
  if (browser) await browser.close();
  edge.closeAllConnections();
  edge.close();
});
