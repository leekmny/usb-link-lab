// Browser test covering portrait Pi touchscreen capture controls and live Relay<->Dashboard SSE translation.
const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const readline = require("node:readline");
const { chromium } = require(process.env.PLAYWRIGHT_CORE || "playwright-core");

function findPython() {
  if (process.env.PYTHON_BIN) return process.env.PYTHON_BIN;
  for (const candidate of [
    path.resolve(__dirname, "../../.venv/Scripts/python.exe"),
    "python3",
    "python",
  ]) {
    const res = spawnSync(candidate, ["-c", "import sys; print(sys.version_info[0])"], { encoding: "utf8" });
    if (res.status === 0 && res.stdout.trim() === "3") return candidate;
  }
  throw new Error("Python 3 interpreter not found for live Relay/Dashboard browser test");
}

function startLiveLabHarness() {
  const py = findPython();
  const repoRoot = path.resolve(__dirname, "..");
  const script = `
import asyncio, hashlib, json, os, struct, sys, tempfile, threading
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(${JSON.stringify(repoRoot)})
sys.path.insert(0, str(ROOT / "apps" / "raspberrypi"))
sys.path.insert(0, str(ROOT / "capture"))

import relay, translator, dashboard

def frame(ft, mode, seq, item_id, idx, body):
    ctl = ft == 1 or ft >= 5
    ov = 32 if (ctl or mode == 3) else (0 if mode == 0 else 16)
    hdr = struct.pack(">IBBBBQ16sQI", 72 + len(body) + ov, 1, ft, mode, 0, seq, item_id, idx, len(body))
    return hdr + (b"\\xaa" * 32) + body + (b"\\xbb" * ov)

def text_wire(mode, seq, item_hex, text):
    raw = text.encode("utf-8")
    iid = bytes.fromhex(item_hex)
    dig = hashlib.sha256(raw).hexdigest()
    return b"".join([
        frame(1, mode, seq, iid, 0, json.dumps({"mode": mode}, separators=(",",":")).encode()),
        frame(2, mode, seq+1, iid, 0, json.dumps({"kind":"text","name":"","media_type":"text/plain; charset=utf-8","size":len(raw),"chunk_size":65536}, separators=(",",":")).encode()),
        frame(3, mode, seq+2, iid, 0, raw),
        frame(4, mode, seq+3, iid, 1, json.dumps({"bytes":len(raw),"chunks":1,"sha256":dig}, separators=(",",":")).encode()),
    ])

async def main():
    tmp = tempfile.TemporaryDirectory()
    tx_path = Path(tmp.name) / "private" / "translations.json"
    os.environ["ULAB_TRANSLATIONS_PATH"] = str(tx_path)
    up_q = asyncio.Queue()
    up = await asyncio.start_server(lambda r, w: up_q.put_nowait((r, w)), "127.0.0.1", 0)
    cfg = relay.Settings("lab", "127.0.0.1", "127.0.0.1", 43123, up.sockets[0].getsockname()[1])
    app = relay.Relay(cfg, Path(tmp.name) / "status.json", half_close_timeout=0.5, translations=tx_path)
    app.translation_hub.service._http_json = lambda *args, **kwargs: [[["mock translated"]]]
    await app.start_control()
    front = await asyncio.start_server(app.accept, "127.0.0.1", 0)
    front_port = front.sockets[0].getsockname()[1]

    dashboard.TRANSLATION_HUB = translator.TranslationHub()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Page)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    print(json.dumps({"event": "ready", "port": httpd.server_port}), flush=True)

    loop = asyncio.get_running_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            break
        cmd = json.loads(line)
        op = cmd["op"]
        if op == "wire_send":
            dr, ww = await asyncio.open_connection("127.0.0.1", front_port)
            ur, pw = await asyncio.wait_for(up_q.get(), 2.0)
            ch = b"ULAB0001\\x01" + (b"\\x11" * 64)
            sh = b"ULAB0001\\x02" + (b"\\x22" * 64)
            cf = b"ULAB0001\\x03" + (b"\\x33" * 32)
            payload = text_wire(cmd["mode"], 0, cmd["item_hex"], cmd["text"])
            if cmd.get("direction", "c2s") == "c2s":
                ww.write(ch + cf + payload)
                pw.write(sh)
                await asyncio.gather(ww.drain(), pw.drain())
                await asyncio.wait_for(ur.readexactly(len(ch) + len(cf) + len(payload)), 2.0)
                await asyncio.wait_for(dr.readexactly(len(sh)), 2.0)
            else:
                ww.write(ch + cf)
                pw.write(sh + payload)
                await asyncio.gather(ww.drain(), pw.drain())
                await asyncio.wait_for(ur.readexactly(len(ch) + len(cf)), 2.0)
                await asyncio.wait_for(dr.readexactly(len(sh) + len(payload)), 2.0)
            ww.write_eof()
            pw.write_eof()
            await asyncio.wait_for(app.wait_idle(), 2.0)
            await asyncio.wait_for(app.wait_translations(), 2.0)
            dashboard.TRANSLATION_HUB.ingest_relay_file(tx_path)
            ww.close()
            pw.close()
            await asyncio.gather(ww.wait_closed(), pw.wait_closed(), return_exceptions=True)
            print(json.dumps({"ok": True}), flush=True)
        elif op == "force_resync":
            with dashboard.TRANSLATION_HUB._lock:
                dashboard.TRANSLATION_HUB._broadcast_event_locked({"event": "resync_close"})
            print(json.dumps({"ok": True}), flush=True)
        elif op == "fill_100":
            for i in range(100):
                uid = f"{i+1:032x}"
                dashboard.TRANSLATION_HUB.submit_sync(
                    {"msg_id": uid, "sender": "laptop", "text": "안녕하세요"},
                    wire_mode="HMACSHA256",
                    origin="passive_wire",
                )
            print(json.dumps({"ok": True}), flush=True)
        elif op == "restart_dashboard_hub":
            dashboard.TRANSLATION_HUB = translator.TranslationHub()
            dashboard.TRANSLATION_HUB.ingest_relay_file(tx_path)
            print(json.dumps({"ok": True, "items": len(dashboard.TRANSLATION_HUB.snapshot()["items"])}), flush=True)
        elif op == "stop_control":
            await app.control_server.stop()
            print(json.dumps({"ok": True}), flush=True)
        elif op == "quit":
            break

    await asyncio.to_thread(httpd.shutdown)
    httpd.server_close()
    front.close()
    up.close()
    await app.stop()
    await asyncio.gather(front.wait_closed(), up.wait_closed())
    tmp.cleanup()

asyncio.run(main())
`;
  const child = spawn(py, ["-u", "-c", script], { stdio: ["pipe", "pipe", "inherit"] });
  const rl = readline.createInterface({ input: child.stdout });
  const waiters = [];
  rl.on("line", line => {
    const fn = waiters.shift();
    if (fn) fn(JSON.parse(line));
  });
  const nextReply = () =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Harness command timed out")), 10000);
      waiters.push(val => {
        clearTimeout(timer);
        resolve(val);
      });
    });
  return {
    child,
    ready: nextReply(),
    call: async obj => {
      const p = nextReply();
      child.stdin.write(JSON.stringify(obj) + "\n");
      return p;
    },
    close: () => {
      try {
        child.stdin.write(JSON.stringify({ op: "quit" }) + "\n");
        child.stdin.end();
      } catch {}
    },
  };
}

(async () => {
  const browser = await chromium.launch({
    headless: true,
    ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
  });
  try {
    // Phase 1: Original synthetic capture & portrait geometry checks
    const page = await browser.newPage({ viewport: { width: 720, height: 1280 }, hasTouch: true });
    const html = fs.readFileSync(path.join(__dirname, "../apps/raspberrypi/dashboard.html"), "utf8");
    const actions = [];
    const id = "c".repeat(32);
    const payload = {
      relay: {
        state: "listening",
        bytes_windows_to_iphone: 8192,
        bytes_iphone_to_windows: 4096,
        updated_utc: "2026-01-01T12:00:00Z",
      },
      health: { gadget_up: true, iphone_usb: false, temperature: null, memory_percent: 28 },
      capture: {
        interfaces: {
          gadget: { interface: "lab0", filter: "tcp port 43123" },
          usbmon: { interface: "usbmon3", filter: "usb device 2" },
        },
        active: [],
        captures: [],
        free: null,
      },
      token: "synthetic-token",
      local_display: true,
    };
    await page.route("http://127.0.0.1:8765/**", async route => {
      const request = route.request();
      const target = new URL(request.url()).pathname;
      if (target === "/") return route.fulfill({ contentType: "text/html; charset=utf-8", body: html });
      if (target === "/api/status") return route.fulfill({ json: payload });
      if (request.method() === "POST") {
        assert.equal(request.headers()["x-ulab-token"], payload.token);
        const data = request.postDataJSON();
        actions.push([target, data]);
        if (target === "/api/start") {
          payload.capture.active = [id];
          payload.capture.captures = [
            { id, layer: data.layer, result: "capturing", packets: null, dropped: null, size: 0, started_utc: "2026-01-01T12:00:00Z" },
          ];
        }
        if (target === "/api/stop") {
          payload.capture.active = [];
          payload.capture.captures[0].result = "complete";
          payload.capture.captures[0].packets = 2;
        }
        return route.fulfill({ json: { ok: true } });
      }
      return route.fulfill({ status: 404, body: "" });
    });
    await page.goto("http://127.0.0.1:8765/");
    await page.locator("#start:enabled").waitFor();
    assert.equal(await page.locator("#temperature").textContent(), "미확인");
    assert.equal(await page.locator("#iphone").innerText(), "없음");
    assert.equal(await page.locator("#stop").isDisabled(), true);
    await page.locator("#layer").selectOption("usbmon");
    assert.equal(await page.locator("#start").isDisabled(), true);
    await page.locator("#layer").selectOption("gadget");
    await page.locator("#start").click();
    await page.locator("#stop:enabled").waitFor();
    await page.locator("#stop").click();
    await page.locator("a[download]").waitFor();
    assert.equal(actions[0][0], "/api/start");
    assert.equal(actions[0][1].layer, "gadget");
    assert.deepEqual(actions[1], ["/api/stop", { id }]);
    assert.equal(await page.locator("a[download]").getAttribute("href"), "/download/" + id);
    await page.locator("#live").click();
    await page.waitForFunction(() => !document.querySelector("#live").disabled);
    assert.equal(actions.at(-1)[0], "/api/live");
    await page.locator("[data-open]").click();
    assert.deepEqual(actions.at(-1), ["/api/open", { id }]);
    for (const width of [720, 360, 1280]) {
      await page.setViewportSize({ width, height: 1280 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
      const rect = await page.locator("#start").boundingBox();
      assert.ok(rect.height >= 50 && rect.y + rect.height <= 1280);
    }
    if (process.env.UI_TEST_SCREENSHOT) {
      await page.setViewportSize({ width: 720, height: 1280 });
      await page.screenshot({ path: process.env.UI_TEST_SCREENSHOT });
    }
    payload.capture = { interfaces: {}, active: [], captures: [], free: null, unavailable: true };
    payload.local_display = false;
    await page.waitForFunction(() => document.querySelector("#state").textContent === "캡처 서비스 대기");
    assert.equal(await page.locator("#start").isDisabled(), true);
    assert.equal(await page.locator("#live").isDisabled(), true);
    await page.close();

    // Phase 2: Live Python Relay + Dashboard SSE, rule sync, Mode 0 Unauthenticated label, clear, & 100-item DOM cap
    const harness = startLiveLabHarness();
    try {
      const info = await harness.ready;
      const liveUrl = `http://127.0.0.1:${info.port}/`;
      const livePage = await browser.newPage({ viewport: { width: 720, height: 1280 }, hasTouch: true });
      await livePage.goto(liveUrl);

      // Wait for SSE stream connection & offline default
      await livePage.waitForFunction(() =>
        document.querySelector("#tx-summary")?.textContent.includes("실시간 스트림 · offline")
      );

      // Open rules details, check external transmission consent gate, then apply 'en:ja' in offline mode
      await livePage.locator("#tx-rules-box > summary").click();
      await livePage.locator("#tx-provider").selectOption("google_free");
      assert.equal(await livePage.locator("#tx-consent-row").isHidden(), false);
      assert.equal(await livePage.locator("#tx-save-rules").isDisabled(), true);
      await livePage.locator("#tx-provider").selectOption("offline");
      assert.equal(await livePage.locator("#tx-consent-row").isHidden(), true);
      assert.equal(await livePage.locator("#tx-save-rules").isDisabled(), false);

      await livePage.locator("#tx-rules").fill("en:ja,ko:en,default:ko");
      await livePage.locator("#tx-save-rules").click();
      await livePage.waitForFunction(() => !document.querySelector("#tx-save-rules").disabled);

      // Send a real Mode 0 PLAINTEXT ULAB wire transfer ("Hello") through the live Relay
      await harness.call({ op: "wire_send", mode: 0, direction: "c2s", item_hex: "aa".repeat(16), text: "Hello" });
      await livePage.locator('.tx-card[data-msg-id="' + "aa".repeat(16) + '"]').waitFor();
      const mode0Text = await livePage.locator('.tx-card[data-msg-id="' + "aa".repeat(16) + '"]').innerText();
      assert.ok(mode0Text.includes("Unauthenticated content"), "Mode 0 card must state Unauthenticated content");
      assert.ok(mode0Text.includes("패시브 중계 관측"), "Passive wire card must distinguish passive observation");
      assert.ok(mode0Text.includes("こんにちは"), "Relay must apply dashboard-saved en:ja rule");

      // Force SSE resync/disconnect and verify automatic browser SSE reconnection
      await harness.call({ op: "force_resync" });
      await livePage.waitForFunction(() =>
        document.querySelector("#tx-summary")?.textContent.includes("실시간 스트림")
      );
      await harness.call({ op: "wire_send", mode: 3, direction: "s2c", item_hex: "bb".repeat(16), text: "Thank you" });
      await livePage.locator('.tx-card[data-msg-id="' + "bb".repeat(16) + '"]').waitFor();
      const mode3Text = await livePage.locator('.tx-card[data-msg-id="' + "bb".repeat(16) + '"]').innerText();
      assert.equal(mode3Text.includes("Unauthenticated content"), false);
      assert.ok(mode3Text.includes("ありがとうございます"));

      // Clear history -> purges DOM, relay file, and survives simulated dashboard restart
      let releaseStaleStatus, staleStatusReady;
      const staleStatusGate = new Promise(resolve => { releaseStaleStatus = resolve; });
      const waitingForStaleStatus = new Promise(resolve => { staleStatusReady = resolve; });
      await livePage.route("**/api/status", async route => {
        const staleResponse = await route.fetch();
        staleStatusReady();
        await staleStatusGate;
        await route.fulfill({ response: staleResponse });
      }, { times: 1 });
      await waitingForStaleStatus;
      await livePage.locator("#tx-clear").click();
      await livePage.waitForFunction(() => document.querySelectorAll(".tx-card").length === 0);
      releaseStaleStatus();
      await livePage.waitForFunction(() => !fetching);
      assert.equal(await livePage.locator(".tx-card").count(), 0,
        "a pre-clear HTTP snapshot must not restore deleted history");
      const afterRestart = await harness.call({ op: "restart_dashboard_hub" });
      assert.equal(afterRestart.items, 0);
      await livePage.reload();
      await livePage.waitForFunction(() =>
        document.querySelector("#tx-summary")?.textContent.includes("실시간 스트림")
      );
      assert.equal(await livePage.locator(".tx-card").count(), 0);

      // Verify browser enforces 100-card maximum when 100 items + 1 more arrive
      await harness.call({ op: "fill_100" });
      await livePage.waitForFunction(() => document.querySelectorAll(".tx-card").length === 100);
      await livePage.locator("#tx-text").fill("안녕하세요");
      await livePage.locator("#tx-send").click();
      await livePage.waitForFunction(() => {
        const cards = [...document.querySelectorAll(".tx-card")];
        return cards.length === 100 && cards.at(-1)?.innerText.includes("Hello");
      });
      assert.equal(await livePage.locator(".tx-card").count(), 100);
      assert.equal(await livePage.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);

      await livePage.locator("#tx-rules-box > summary").click();
      await livePage.locator("#tx-provider").selectOption("google_free");
      await livePage.locator("#tx-external-consent").check();
      await livePage.locator("#tx-save-rules").click();
      await livePage.waitForFunction(() =>
        document.querySelector("#tx-scope-note").textContent.includes("현재 적용: google_free")
      );
      await harness.call({ op: "wire_send", mode: 3, direction: "c2s", item_hex: "ee".repeat(16), text: "hello ".repeat(901) });
      const partial = livePage.locator('.tx-card[data-msg-id="' + "ee".repeat(16) + '"] .tx-partial');
      await partial.waitFor();
      assert.match(await partial.innerText(), /부분 번역/);

      await livePage.locator("#tx-provider").selectOption("offline");
      assert.match(await livePage.locator("#tx-scope-note").innerText(), /현재 적용: google_free/);
      assert.equal(await livePage.locator("#tx-send").isDisabled(), true);
      await harness.call({ op: "stop_control" });
      await livePage.waitForFunction(() =>
        document.querySelector("#tx-scope-note").textContent.includes("중계기 설정을 확인하지 못")
      );
      await livePage.locator("#tx-provider").selectOption("google_free");
      assert.equal(await livePage.locator("#tx-send").isDisabled(), true,
        "test input must be blocked when applied relay settings cannot be confirmed");

      await livePage.close();
    } finally {
      harness.close();
    }

    console.log("Touch dashboard browser checks passed (synthetic capture + live Relay/SSE translation).");
  } finally {
    await browser.close();
  }
})().catch(e => {
  console.error(e);
  process.exitCode = 1;
});
