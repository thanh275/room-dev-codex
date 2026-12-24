"use strict";

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("pdxFixture", {
  complete(state) {
    return ipcRenderer.invoke("pdx-fixture-complete", state);
  },
});
