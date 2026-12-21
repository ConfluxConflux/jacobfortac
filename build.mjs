// Encrypts content.html with the site password and writes index.html.
// Usage: node build.mjs            (password defaults to "sacramento")
import { readFileSync, writeFileSync } from "node:fs";
import { webcrypto as crypto } from "node:crypto";

const PASSWORD = process.argv[2] ?? "sacramento";
const ITER = 600000;
const norm = s => s.trim().toLowerCase().replace(/\s+/g, " ");
const b64 = u => Buffer.from(u).toString("base64");

const html = readFileSync(new URL("content.html", import.meta.url), "utf8");
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(norm(PASSWORD)), "PBKDF2", false, ["deriveKey"]);
const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" },
  base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(html)));

const payload = JSON.stringify({ salt: b64(salt), iv: b64(iv), iter: ITER, ct: b64(ct) });
const tpl = readFileSync(new URL("template.html", import.meta.url), "utf8");
writeFileSync(new URL("index.html", import.meta.url), tpl.replace("/*PAYLOAD*/null", payload));
console.log("index.html written");
