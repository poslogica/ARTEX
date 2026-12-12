// Headless smoke check for the deployed panel UI.
//
// It logs in, opens one task's detail page, reports what the scope-approval
// banner says, and (with --approve) clicks Approve on the first pending target.
// It exists because the UI compiles into the panel image: a web fix that is
// merged but not rebuilt looks exactly like a UI bug.
//
// Run it inside the panel image, on the compose network, as root (the image's
// user cannot read the 600 credentials file; --no-sandbox keeps Chromium happy):
//
//   docker run --rm --user 0:0 --network artex_default \
//     -v "$PWD/scripts/ui-smoke.mjs:/tmp/ui-smoke.mjs:ro" \
//     -v "$HOME/.config/artex/test.env:/run/creds.env:ro" \
//     -w /tmp --entrypoint node artex:basewarden-hardened \
//     /tmp/ui-smoke.mjs --task 34
//
// Credentials are read from the mounted file, never from argv or the
// environment, so they do not show up in `ps` or `docker inspect`.
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE ?? "/usr/local/lib/node_modules/playwright");

function arg(name, fallback) {
  const i = process.argv.indexOf("--" + name);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const base = process.env.BASE_URL ?? "http://artex:8787";
const credsFile = arg("creds", "/run/creds.env");
const taskID = arg("task", "");
const approve = process.argv.includes("--approve");

const creds = Object.fromEntries(
  fs
    .readFileSync(credsFile, "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#") && line.includes("="))
    .map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1).replace(/^["']|["']$/g, "")]),
);
const password = creds.ARTEX_PANEL_PASSWORD;
if (!password) {
  console.error("no ARTEX_PANEL_PASSWORD in " + credsFile);
  process.exit(2);
}

const report = { base, task: taskID, steps: [], consoleErrors: [], pageErrors: [] };
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM ?? "/usr/bin/chromium",
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
});
const page = await (await browser.newContext({ viewport: { width: 1440, height: 900 } })).newPage();
page.on("console", (m) => {
  // COOP is ignored on an http origin; that warning is expected here.
  if (m.type() === "error" && !m.text().includes("Cross-Origin-Opener-Policy")) {
    report.consoleErrors.push(m.text().slice(0, 200));
  }
});
page.on("pageerror", (e) => report.pageErrors.push(String(e).slice(0, 200)));

await page.goto(base + "/login", { waitUntil: "domcontentloaded", timeout: 60_000 });
report.steps.push("login page loaded");

// The panel prefills a readonly username; only the password is typed.
await page.fill('input[type="password"]', password);
await page.locator('[role="checkbox"]').first().click();
await page.getByRole("button", { name: /sign in/i }).click();
await page.waitForURL((u) => !u.pathname.includes("/login"), { timeout: 60_000 });
report.steps.push("logged in");

if (taskID) {
  await page.goto(base + "/function/tasks/detail?id=" + encodeURIComponent(taskID), { waitUntil: "domcontentloaded" });
  await page.waitForTimeout(5000);
  const banner = page.locator('[role="alert"]');
  report.bannerCount = await banner.count();
  report.bannerText = report.bannerCount ? (await banner.first().innerText()).replace(/\s+/g, " ").slice(0, 400) : "";
  report.bodyText = (await page.innerText("body")).replace(/\s+/g, " ").slice(0, 600);
  if (approve) {
    const button = banner.first().locator("button").first();
    if (await button.count()) {
      await button.click();
      await page.waitForTimeout(6000);
      report.bannerAfterApprove = await page.locator('[role="alert"]').count();
      report.steps.push("clicked approve");
    } else {
      report.steps.push("no approve button in the banner");
    }
  }
}

await browser.close();
console.log(JSON.stringify(report, null, 1));
process.exit(report.pageErrors.length > 0 ? 1 : 0);
