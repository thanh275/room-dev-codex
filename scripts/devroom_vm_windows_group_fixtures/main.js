"use strict";

const { app, BrowserWindow, ipcMain } = require("electron");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const outputRoot = process.env.PDX_GROUP_OUTPUT;
if (!outputRoot || !path.isAbsolute(outputRoot)) {
  throw new Error("PDX_GROUP_OUTPUT must be an absolute path");
}

const expectedTitle = "PDX Windows Group Electron Fixture";
fs.mkdirSync(outputRoot, { recursive: true });
app.setPath("userData", path.join(outputRoot, "profile"));
app.commandLine.appendSwitch("force-renderer-accessibility");

let window = null;

function sha256(payload) {
  return crypto.createHash("sha256").update(payload).digest("hex");
}

function writeAtomic(name, value) {
  const target = path.join(outputRoot, name);
  const temporary = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(value)}\n`, { encoding: "utf8", mode: 0o600 });
  fs.renameSync(temporary, target);
}

function nativeHandle() {
  const value = window.getNativeWindowHandle();
  if (value.length >= 8) {
    return Number(value.readBigUInt64LE(0));
  }
  return value.readUInt32LE(0);
}

function readyReceipt() {
  return {
    schema_version: 1,
    case_id: "W05",
    phase: "READY",
    state: "READY",
    pid: process.pid,
    hwnd: nativeHandle(),
    title: window.getTitle(),
    fixture: "pdx-windows-group-electron-v1",
  };
}

app.whenReady().then(async () => {
  window = new BrowserWindow({
    width: 720,
    height: 420,
    show: true,
    title: expectedTitle,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      preload: path.join(__dirname, "preload.js"),
    },
  });
  await window.loadFile(path.join(__dirname, "index.html"));
  window.show();
  window.focus();
  writeAtomic("gui-state.json", readyReceipt());
});

ipcMain.handle("pdx-fixture-complete", async (_event, state) => {
  if (!window || !state || state.state !== "PASS" || state.action !== "fixture-action") {
    throw new Error("invalid fixture completion");
  }
  const image = await window.webContents.capturePage();
  const screenshot = path.join(outputRoot, "capture.png");
  fs.writeFileSync(screenshot, image.toPNG());
  const payload = fs.readFileSync(screenshot);
  writeAtomic("gui-state.json", {
    ...readyReceipt(),
    phase: "PASS",
    state: "PASS",
    input: "Windows.UI.Automation/InvokePattern",
    capture: {
      path: "capture.png",
      bytes: payload.length,
      sha256: sha256(payload),
    },
  });
  setTimeout(() => app.exit(0), 250);
  return true;
});

app.on("window-all-closed", () => app.exit(2));
