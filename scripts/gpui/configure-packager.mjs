#!/usr/bin/env node

// Applies optional release signing identity overrides to apps/ec-gpui/Packager.toml
// for CI runs. The checked-in config keeps ad-hoc macOS signing ("-") and no
// Windows certificate so local builds stay unsigned; CI only patches the
// values when the corresponding secrets are provided.
//
// Inputs (all optional, empty values are ignored):
//   APPLE_SIGNING_IDENTITY
//   WINDOWS_CERTIFICATE_THUMBPRINT or IMPORTED_WINDOWS_CERTIFICATE_THUMBPRINT
//   WINDOWS_TIMESTAMP_URL (defaults to http://timestamp.digicert.com)

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = dirname(dirname(scriptDir));
const configPath = join(repoRoot, "apps", "ec-gpui", "Packager.toml");

function nonEmpty(name) {
  const value = process.env[name];
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

let content = readFileSync(configPath, "utf8");
let changed = false;

const appleIdentity = nonEmpty("APPLE_SIGNING_IDENTITY");
if (appleIdentity) {
  const pattern = /^signing-identity\s*=\s*"[^"\n]*"$/m;
  if (!pattern.test(content)) {
    throw new Error("Could not find macOS signing-identity in Packager.toml");
  }
  const next = content.replace(
    pattern,
    `signing-identity = ${JSON.stringify(appleIdentity)}`,
  );
  if (next !== content) {
    content = next;
    changed = true;
  }
  console.log("Using macOS signing identity from APPLE_SIGNING_IDENTITY.");
} else {
  console.log("APPLE_SIGNING_IDENTITY not set; keeping ad-hoc macOS signing (\"-\").");
}

const windowsThumbprint =
  nonEmpty("WINDOWS_CERTIFICATE_THUMBPRINT") ??
  nonEmpty("IMPORTED_WINDOWS_CERTIFICATE_THUMBPRINT");
if (windowsThumbprint) {
  const timestampUrl =
    nonEmpty("WINDOWS_TIMESTAMP_URL") ?? "http://timestamp.digicert.com";
  const sectionPattern = /^\[windows\]\s*$/m;
  if (!sectionPattern.test(content)) {
    content = `${content.trimEnd()}\n\n[windows]\ncertificate-thumbprint = ${JSON.stringify(windowsThumbprint)}\ndigest-algorithm = "sha256"\ntimestamp-url = ${JSON.stringify(timestampUrl)}\n`;
  } else {
    const thumbprintPattern = /^certificate-thumbprint\s*=\s*"[^"\n]*"$/m;
    if (thumbprintPattern.test(content)) {
      content = content.replace(
        thumbprintPattern,
        `certificate-thumbprint = ${JSON.stringify(windowsThumbprint)}`,
      );
    } else {
      content = content.replace(
        sectionPattern,
        `[windows]\ncertificate-thumbprint = ${JSON.stringify(windowsThumbprint)}`,
      );
    }
    const timestampPattern = /^timestamp-url\s*=\s*"[^"\n]*"$/m;
    if (timestampPattern.test(content)) {
      content = content.replace(
        timestampPattern,
        `timestamp-url = ${JSON.stringify(timestampUrl)}`,
      );
    } else if (/^\[windows\]/m.test(content)) {
      content = content.replace(
        /^(\[windows\][^\n]*\n)/m,
        `$1timestamp-url = ${JSON.stringify(timestampUrl)}\n`,
      );
    }
  }
  changed = true;
  console.log("Using Windows certificate thumbprint from secrets.");
} else {
  console.log("No Windows certificate thumbprint set; keeping Windows builds unsigned.");
}

if (changed) {
  writeFileSync(configPath, content);
}
