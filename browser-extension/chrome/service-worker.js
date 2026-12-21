"use strict";

/* Chrome and Edge run the extension's background code as a service worker. It's the same code as Firefox's
   background page; the open connection to the Local Password Vault app keeps the worker running. */
importScripts("psl.js", "common.js", "background.js");
