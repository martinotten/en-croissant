#!/usr/bin/env node

// Applies optional release signing overrides and an optional package channel
// identity to apps/ec-gpui/Packager.toml for CI runs. The checked-in config
// stays preview/ad-hoc/unsigned; CI patches only its checkout.
//
// Usage: node scripts/gpui/configure-packager.mjs [--channel preview|stable]
// With no --channel argument only the optional signing overrides are applied
// (the committed preview identity is left unchanged).
//
// Inputs (all optional, empty values are ignored):
//   APPLE_SIGNING_IDENTITY
//   WINDOWS_CERTIFICATE_THUMBPRINT or IMPORTED_WINDOWS_CERTIFICATE_THUMBPRINT
//   WINDOWS_TIMESTAMP_URL (defaults to http://timestamp.digicert.com)

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = dirname(dirname(scriptDir));
const configPath = join(repoRoot, "apps", "ec-gpui", "Packager.toml");

let channel = null;
const args = process.argv.slice(2);
for (let index = 0; index < args.length; index += 1) {
  const arg = args[index];
  if (arg === "--channel") {
    if (index + 1 >= args.length) {
      throw new Error("--channel requires preview or stable");
    }
    channel = args[index + 1];
    index += 1;
  } else if (arg.startsWith("--channel=")) {
    channel = arg.slice("--channel=".length);
  } else {
    throw new Error(`Unknown argument: ${arg}`);
  }
}
if (channel !== null && channel !== "preview" && channel !== "stable") {
  throw new Error(`Unsupported channel ${JSON.stringify(channel)}; expected preview or stable`);
}

function nonEmpty(name) {
  const value = process.env[name];
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

let content = readFileSync(configPath, "utf8");
let changed = false;

function replaceRequired(label, pattern, replacement) {
  if (!pattern.test(content)) {
    throw new Error(`Could not find ${label} in Packager.toml`);
  }
  const next = content.replace(pattern, replacement);
  if (next !== content) {
    content = next;
    changed = true;
  }
}

function replaceFieldInSection(header, label, pattern, replacement) {
  const headerIndex = content.indexOf(header);
  if (headerIndex < 0) {
    throw new Error(`Could not find ${header} in Packager.toml`);
  }
  const start = headerIndex + header.length;
  const rest = content.slice(start);
  const nextHeader = rest.search(/\n\[/);
  const end = nextHeader === -1 ? content.length : start + nextHeader;
  const section = content.slice(start, end);
  if (!pattern.test(section)) {
    throw new Error(`Could not find ${label} in ${header} in Packager.toml`);
  }
  const nextSection = section.replace(pattern, replacement);
  if (nextSection !== section) {
    content = content.slice(0, start) + nextSection + content.slice(end);
    changed = true;
  }
}

// Stable identity mirrors apps/ec-gpui/src/brand.rs stable_identity block
// (Kingfisher, decided 2026-12-22). The committed Packager.toml keeps preview
// values; --channel stable is still refused if STABLE_IDENTITY_PENDING is
// true or any stable placeholder/identity regression is reintroduced.
const identities = {
  preview: {
    productName: "En Croissant Preview",
    identifier: "org.encroissant.preview",
    fileAssociationDescription: "Portable Game Notation chess game",
    fileAssociationName: "PGN chess game",
    deepLinkScheme: "encroissant-preview",
    deepLinkName: "En Croissant Preview link",
    debPackageName: "en-croissant-preview",
    publisher: "Francisco Salgueiro",
    iconDir: "assets/app-icons",
    icons: ["32x32.png", "128x128.png", "128x128@2x.png", "icon.icns", "icon.ico"],
  },
  stable: {
    productName: "Kingfisher",
    identifier: "io.github.martinotten.kingfisher-chess",
    fileAssociationDescription: "Kingfisher Portable Game Notation chess game",
    fileAssociationName: "Kingfisher PGN chess game",
    deepLinkScheme: "kingfisher-chess",
    deepLinkName: "Kingfisher link",
    debPackageName: "kingfisher-chess",
    // The fork's maintainer ships the stable packages; `authors` in
    // Packager.toml keeps crediting upstream.
    publisher: "Martin Otten",
    iconDir: "assets/app-icons/kingfisher",
    icons: [
      "32x32.png",
      "64x64.png",
      "128x128.png",
      "256x256.png",
      "512x512.png",
      "icon.icns",
      "icon.ico",
    ],
  },
};

if (channel === "stable") {
  const brandSource = readFileSync(join(repoRoot, "apps", "ec-gpui", "src", "brand.rs"), "utf8");
  const pending = /^pub const STABLE_IDENTITY_PENDING:\s*bool\s*=\s*true\s*;$/m.test(brandSource);
  const brandPlaceholder = /replace[-_]stable/i.test(brandSource);
  const placeholder = Object.values(identities.stable).some((value) =>
    /replace[-_]stable/i.test(value),
  );
  if (pending || brandPlaceholder || placeholder) {
    throw new Error(
      "Stable packaging is blocked: STABLE_IDENTITY_PENDING is true or stable identity placeholders were reintroduced in apps/ec-gpui/src/brand.rs or scripts/gpui/configure-packager.mjs. " +
        "Restore the Kingfisher identity in apps/ec-gpui/src/brand.rs, crates/ec-accounts/src/brand.rs, " +
        "scripts/gpui/configure-packager.mjs and docs/gpui/packaging.md#when-the-final-stable-name-is-chosen, and set STABLE_IDENTITY_PENDING = false. " +
        "Local dev builds with EC_GPUI_CHANNEL=stable are still allowed.",
    );
  }
}

if (channel !== null) {
  const identity = identities[channel];
  replaceRequired(
    "product-name",
    /^product-name\s*=\s*"[^"\n]*"$/m,
    `product-name = ${JSON.stringify(identity.productName)}`,
  );
  replaceRequired(
    "identifier",
    /^identifier\s*=\s*"[^"\n]*"$/m,
    `identifier = ${JSON.stringify(identity.identifier)}`,
  );
  replaceRequired(
    "publisher",
    /^publisher\s*=\s*"[^"\n]*"$/m,
    `publisher = ${JSON.stringify(identity.publisher)}`,
  );
  const icons = identity.icons.map((name) => `${identity.iconDir}/${name}`);
  for (const icon of icons) {
    if (!existsSync(join(dirname(configPath), icon))) {
      throw new Error(`Missing app icon ${icon} for the ${channel} channel`);
    }
  }
  replaceRequired(
    "icons",
    /^icons\s*=\s*\[[^\]]*\]$/m,
    `icons = [\n${icons.map((icon) => `  ${JSON.stringify(icon)},\n`).join("")}]`,
  );
  replaceFieldInSection(
    "[[file-associations]]",
    "file-association description",
    /^description\s*=\s*"[^"\n]*"$/m,
    `description = ${JSON.stringify(identity.fileAssociationDescription)}`,
  );
  replaceFieldInSection(
    "[[file-associations]]",
    "file-association name",
    /^name\s*=\s*"[^"\n]*"$/m,
    `name = ${JSON.stringify(identity.fileAssociationName)}`,
  );
  replaceFieldInSection(
    "[[deep-link-protocols]]",
    "deep-link schemes",
    /^schemes\s*=\s*\[[^\]\n]*\]$/m,
    `schemes = [${JSON.stringify(identity.deepLinkScheme)}]`,
  );
  replaceFieldInSection(
    "[[deep-link-protocols]]",
    "deep-link name",
    /^name\s*=\s*"[^"\n]*"$/m,
    `name = ${JSON.stringify(identity.deepLinkName)}`,
  );
  replaceFieldInSection(
    "[deb]",
    "deb package-name",
    /^package-name\s*=\s*"[^"\n]*"$/m,
    `package-name = ${JSON.stringify(identity.debPackageName)}`,
  );
  console.log(`Using ${channel} package identity.`);
}

const appleIdentity = nonEmpty("APPLE_SIGNING_IDENTITY");
if (appleIdentity) {
  replaceRequired(
    "macOS signing-identity",
    /^signing-identity\s*=\s*"[^"\n]*"$/m,
    `signing-identity = ${JSON.stringify(appleIdentity)}`,
  );
  console.log("Using macOS signing identity from APPLE_SIGNING_IDENTITY.");
} else {
  console.log('APPLE_SIGNING_IDENTITY not set; keeping ad-hoc macOS signing ("-").');
}

const windowsThumbprint =
  nonEmpty("WINDOWS_CERTIFICATE_THUMBPRINT") ?? nonEmpty("IMPORTED_WINDOWS_CERTIFICATE_THUMBPRINT");
if (windowsThumbprint) {
  const timestampUrl = nonEmpty("WINDOWS_TIMESTAMP_URL") ?? "http://timestamp.digicert.com";
  const sectionPattern = /^\[windows\]\s*$/m;
  if (!sectionPattern.test(content)) {
    content = `${content.trimEnd()}\n\n[windows]\ncertificate-thumbprint = ${JSON.stringify(windowsThumbprint)}\ndigest-algorithm = "sha256"\ntimestamp-url = ${JSON.stringify(timestampUrl)}\n`;
  } else {
    const sectionStart = content.indexOf("[windows]");
    const afterHeader = content.slice(sectionStart);
    const nextHeader = afterHeader.slice("[windows]".length).search(/\n\[/);
    const end = nextHeader === -1 ? content.length : sectionStart + "[windows]".length + nextHeader;
    let section = content.slice(sectionStart, end);
    const thumbprintPattern = /^certificate-thumbprint\s*=\s*"[^"\n]*"$/m;
    if (thumbprintPattern.test(section)) {
      section = section.replace(
        thumbprintPattern,
        `certificate-thumbprint = ${JSON.stringify(windowsThumbprint)}`,
      );
    } else {
      section = section.replace(
        "[windows]",
        `[windows]\ncertificate-thumbprint = ${JSON.stringify(windowsThumbprint)}`,
      );
    }
    const timestampPattern = /^timestamp-url\s*=\s*"[^"\n]*"$/m;
    if (timestampPattern.test(section)) {
      section = section.replace(
        timestampPattern,
        `timestamp-url = ${JSON.stringify(timestampUrl)}`,
      );
    } else {
      section = section.replace(
        "[windows]",
        `[windows]\ntimestamp-url = ${JSON.stringify(timestampUrl)}`,
      );
    }
    content = content.slice(0, sectionStart) + section + content.slice(end);
  }
  changed = true;
  console.log("Using Windows certificate thumbprint from secrets.");
} else {
  console.log("No Windows certificate thumbprint set; keeping Windows builds unsigned.");
}

if (changed) {
  writeFileSync(configPath, content);
}
