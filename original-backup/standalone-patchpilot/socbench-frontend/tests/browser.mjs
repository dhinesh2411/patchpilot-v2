import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, mkdirSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import { chromium } from "playwright";

async function port() {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const number = server.address().port;
  await new Promise((ok) => server.close(ok));
  return number;
}
const apiPort = await port(),
  uiPort = await port(),
  url = "http://127.0.0.1:" + uiPort;
const temp = mkdtempSync(join(tmpdir(), "soc-workbench-browser-"));
const env = {
  ...process.env,
  SOC_DB: join(temp, "browser.sqlite"),
  SOC_SECURE_COOKIES: "0",
  SOC_PUBLIC_ORIGIN: url,
  SOC_SKIP_DOTENV: "1",
  TEST_PASSWORD: randomBytes(30).toString("base64url"),
};
const python = process.env.PYTHON || "python";
const inviteToken = execFileSync(python, ["tests/fixture.py"], {
  env,
  encoding: "utf8",
}).trim();
const children = [
  spawn(
    python,
    [
      "-m",
      "uvicorn",
      "app.main:app",
      "--host",
      "127.0.0.1",
      "--port",
      String(apiPort),
    ],
    { cwd: "../backend", env, windowsHide: true, stdio: "inherit" },
  ),
  spawn(
    process.execPath,
    [
      "node_modules/vite/bin/vite.js",
      "--host",
      "127.0.0.1",
      "--port",
      String(uiPort),
      "--bypass-lock",
    ],
    {
      env: { ...process.env, API_ORIGIN: "http://127.0.0.1:" + apiPort },
      windowsHide: true,
      stdio: "inherit",
    },
  ),
];
let browser;
try {
  for (let n = 0; n < 80; n++) {
    if (children.some((p) => p.exitCode !== null))
      throw Error("A test service exited");
    let ready = false;
    try {
      ready = (await fetch(url + "/api/health")).ok;
    } catch {
      ready = false;
    }
    if (ready) break;
    await delay(250);
  }
  browser = await chromium.launch({
    channel:
      process.env.PW_CHANNEL ||
      (process.platform === "win32" ? "msedge" : undefined),
    headless: true,
  });
  const page = await browser.newPage({
    viewport: { width: 1440, height: 960 },
  });
  const errors = [];
  page.on("pageerror", (err) => errors.push(err.message));
  /** Sidebar navigation; on narrow screens it opens as a drawer from the menu button. */
  async function navigate(name) {
    const burger = page.getByRole("button", { name: "Open navigation" });
    if (await burger.isVisible()) await burger.click();
    await page
      .getByRole("navigation", { name: "Primary" })
      .getByRole("link", { name, exact: true })
      .click();
  }
  await page.goto(url);
  await page.getByLabel("Email address").fill("analyst@example.test");
  await page.getByLabel("Password", { exact: true }).fill(env.TEST_PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("heading", { name: "Executive Dashboard" }).waitFor();
  if (process.env.PW_ARTIFACT_DIR) {
    mkdirSync(process.env.PW_ARTIFACT_DIR, { recursive: true });
    await page.waitForTimeout(1500);
    await page.screenshot({
      path: join(process.env.PW_ARTIFACT_DIR, "soc-dashboard-1440.png"),
      fullPage: true,
    });
  }
  await navigate("Investigations");
  await page
    .getByRole("link", { name: "Unusual device authentication", exact: true })
    .click();
  await page.getByRole("heading", { name: "Decision record" }).waitFor();
  await page.getByText("Live updates", { exact: true }).waitFor();
  // Let the GSAP entrance settle: axe measures mid-fade colours otherwise.
  await page.waitForFunction(
    () =>
      ![...document.querySelectorAll("#main [style]")].some(
        (el) => el.style.opacity !== "" && el.style.opacity !== "1",
      ),
    null,
    { timeout: 5000 },
  );
  await page.addScriptTag({
    path: resolve("node_modules/axe-core/axe.min.js"),
  });
  const audit = await page.evaluate(
    async () =>
      await window.axe.run(document, {
        runOnly: ["wcag2a", "wcag2aa", "wcag21aa"],
      }),
  );
  assert.deepEqual(
    audit.violations
      .filter((v) => ["serious", "critical"].includes(v.impact))
      .map((v) => v.id),
    [],
  );
  const output = process.env.PW_ARTIFACT_DIR;
  if (output) mkdirSync(output, { recursive: true });
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= window.innerWidth,
      ),
    );
    if (output)
      await page.screenshot({
        path: join(output, "investigation-" + width + ".png"),
      });
  }
  const technique = page.getByRole("link", { name: "T1078 · Valid Accounts" });
  assert.equal(
    await technique.getAttribute("href"),
    "https://attack.mitre.org/techniques/T1078",
  );
  await page
    .getByRole("button", { name: "Open source evidence event-18" })
    .click();
  await page
    .getByText("Successful sign-in from a previously unseen device.")
    .waitFor();
  await page.getByRole("button", { name: /^Reports 1/ }).click();
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "PDF", exact: true }).click();
  assert.equal(
    readFileSync(await (await download).path())
      .subarray(0, 5)
      .toString(),
    "%PDF-",
  );
  await navigate("Threat Intel");
  await page
    .getByRole("heading", { name: "Threat Intel", exact: true })
    .waitFor();
  await page
    .getByLabel("Indicator or research objective")
    .fill("Find suspicious authentication activity during the last seven days");
  await page.getByRole("button", { name: "Run research" }).click();
  await page.getByRole("heading", { name: "Research limits" }).waitFor();
  const researchDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download research PDF" }).click();
  assert.equal(
    readFileSync(await (await researchDownload).path())
      .subarray(0, 5)
      .toString(),
    "%PDF-",
  );
  await page.reload();
  await page
    .getByRole("button", {
      name: "Find suspicious authentication activity during the last seven days",
    })
    .click();
  await page.getByRole("heading", { name: "Research limits" }).waitFor();
  if (process.env.PW_ARTIFACT_DIR)
    await page.setViewportSize({ width: 1440, height: 900 });
  for (const [name, heading] of [
    ["CISO Intelligence", "Executive summary"],
    ["SOC Overview", "Autonomous decisions"],
    ["Alert Workflow", "Alert workflow & remediation studio"],
    ["Dashboard", "Executive Dashboard"],
    ["Risks", "Risks"],
    ["KPIs", "KPIs"],
    ["Settings", "Settings & Integrations"],
    ["Endpoints", "Endpoints"],
    ["Reports", "Case reports"],
    ["Operations", "Operations monitor"],
    ["Agents & Policies", "Agents & Policies"],
    ["Investigations", "Investigations"],
    ["Attack Paths", null],
    ["Threat Intel", "Threat Intel"],
    ["Detection Engineering", "Detection Engineering"],
    ["Patch Management", "Patch Management"],
  ]) {
    await navigate(name);
    if (heading)
      await page.getByRole("heading", { name: heading, exact: true }).waitFor();
    const shellCheck = await page.evaluate(() => ({
      sidebars: document.querySelectorAll("aside.sidebar").length,
      topbarWorknavs: document.querySelectorAll("header.topbar .worknav")
        .length,
      worknavs: document.querySelectorAll(".worknav").length,
      navText: document.querySelector(".worknav")?.textContent ?? "",
      hasBannedBrand: /xsiam|cortex/i.test(document.documentElement.outerHTML),
    }));
    assert.equal(shellCheck.sidebars, 1);
    assert.equal(shellCheck.topbarWorknavs, 0);
    assert.equal(shellCheck.worknavs, 1);
    assert.equal(shellCheck.hasBannedBrand, false);
    assert.equal(
      /threat hunting|attack surface/i.test(shellCheck.navText),
      false,
    );
    if (process.env.PW_ARTIFACT_DIR) {
      await page.waitForTimeout(1200);
      const slug = name.toLowerCase().replace(/[^a-z]+/g, "-");
      await page.screenshot({
        path: join(process.env.PW_ARTIFACT_DIR, "page-" + slug + ".png"),
        fullPage: true,
      });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(600);
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= window.innerWidth,
        ),
      );
      await page.screenshot({
        path: join(process.env.PW_ARTIFACT_DIR, "page-" + slug + "-390.png"),
        fullPage: true,
      });
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.waitForTimeout(400);
    }
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await navigate("Endpoints");
  await page.getByRole("heading", { name: "Endpoints", exact: true }).waitFor();
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  );
  await page.setViewportSize({ width: 1440, height: 900 });
  // Legacy hash redirects resolve cleanly.
  for (const [from, to] of [
    ["#/hunt", "#/intel"],
    ["#/inventory", "#/agents"],
    ["#/executive", "#/dashboard"],
  ]) {
    await page.goto(url + "/" + from);
    await page.waitForFunction((expected) => location.hash === expected, to);
  }
  assert.equal(
    await page
      .getByRole("navigation", { name: "Primary" })
      .getByRole("link", { name: /Account|Audit/ })
      .count(),
    0,
  );
  assert.equal(
    await page
      .getByRole("navigation", { name: "Primary" })
      .getByRole("link", { name: /Threat Hunting|Attack Surface/i })
      .count(),
    0,
  );
  // One dark theme, no toggle (the original workbench look).
  assert.equal(
    await page.getByRole("button", { name: /Use (light|dark) theme/ }).count(),
    0,
  );
  // Drawer closes after navigating; page title and actions never overlap.
  assert.equal(
    await page.getByRole("button", { name: "Close navigation" }).count(),
    0,
  );
  const brandBox = await page.locator(".topbar-left").boundingBox();
  const actionsBox = await page.locator(".topbar-actions").boundingBox();
  assert.ok(brandBox && actionsBox);
  assert.ok(
    brandBox.x + brandBox.width <= actionsBox.x + 1 ||
      brandBox.y + brandBox.height <= actionsBox.y + 1,
  );
  // Ctrl+K palette jumps to a page.
  await page.keyboard.press("Control+k");
  await page.locator(".cmdk").getByRole("combobox").fill("attack paths");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => location.hash === "#/attack-path");
  // Desktop: every destination is visible in the sidebar without scrolling, expanded or collapsed.
  await page.setViewportSize({ width: 1440, height: 900 });
  const fits = () =>
    page.evaluate(() => {
      const nav = document.querySelector(".worknav");
      return Boolean(
        nav &&
        nav.scrollHeight <= nav.clientHeight &&
        nav.scrollWidth <= nav.clientWidth,
      );
    });
  assert.ok(await fits());
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  );
  await page.getByRole("button", { name: "Collapse sidebar" }).click();
  assert.ok(await fits());
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  );
  await navigate("Investigations");
  await page.getByRole("heading", { name: "Investigations" }).first().waitFor();
  if (process.env.PW_ARTIFACT_DIR)
    await page.screenshot({
      path: join(process.env.PW_ARTIFACT_DIR, "sidebar-collapsed.png"),
    });
  await page.getByRole("button", { name: "Expand sidebar" }).click();
  await page.locator(".topbar a.identity").click();
  await page
    .getByRole("heading", { name: "Account settings", exact: true })
    .waitFor();
  await page
    .getByRole("heading", { name: "Account activity", exact: true })
    .waitFor();
  await page
    .getByRole("heading", { name: "Recent workspace activity", exact: true })
    .waitFor();
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
  assert.equal((await page.request.get(url + "/api/cases")).status(), 401);
  await page.goto(url + "/#account-link/" + inviteToken);
  await page
    .getByLabel("New password (14 or more characters)")
    .fill(env.TEST_PASSWORD);
  assert.ok(!page.url().includes(inviteToken));
  await page.getByRole("button", { name: "Save password" }).click();
  await page
    .getByText("Password saved. Sign in to open your workspace.")
    .waitFor();
  assert.deepEqual(errors, []);
  console.log(
    "Passed sign-in, investigation, SSE, mobile layout, evidence, PDF, persisted research and logout.",
  );
} finally {
  await browser?.close();
  for (const p of children) {
    if (p.exitCode === null && p.signalCode === null) {
      const done = once(p, "exit");
      p.kill();
      await done;
    }
  }
  rmSync(temp, { recursive: true, force: true });
}
