/// <reference types="node" />
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

// The repo does not depend on @types/bun; declare the used surface.
declare const Bun: {
  JSONC: { parse: (text: string) => unknown };
  TOML: { parse: (text: string) => unknown };
};

type JsonObject = Record<string, unknown>;

export type PackageEntry = { path: string; pkg: unknown };

/**
 * Crate directory names (relative to `crates/`) the root workspace `exclude`s: those are standalone
 * projects with their own lockfile and versioning, so they take no part in workspace member
 * checks.
 */
export function excludedCrates(cargoToml: unknown): Set<string> {
  const excludeList = asRecord(asRecord(cargoToml)["workspace"])["exclude"];
  return new Set(
    (Array.isArray(excludeList) ? excludeList : [])
      .filter((v): v is string => typeof v === "string")
      .map((v) => v.replace(/^crates\//, "")),
  );
}

/**
 * App directory names (relative to `apps/`) that are standalone projects with their own lockfile
 * and versioning — like the workspace-`exclude`d crates, they take no part in package version
 * checks (which read `packages/` only) or in `sync-versions`. Register every `apps/` project here
 * so the exclusion is a deliberate list, not an accident of directory layout.
 */
export const STANDALONE_APPS: ReadonlySet<string> = new Set(["native-smoke"]);

/**
 * Assert every `apps/` project is registered in `STANDALONE_APPS` and marked private — an
 * unregistered app could silently drift into publishable/workspaces territory.
 */
export function checkStandaloneApps(apps: PackageEntry[]): string[] {
  const errors: string[] = [];
  for (const { path, pkg } of apps) {
    const dir = path.slice("apps/".length, -"/package.json".length);
    if (!STANDALONE_APPS.has(dir)) {
      errors.push(
        `${path}: not registered in STANDALONE_APPS — apps/ projects are excluded from version checks and must be listed explicitly`,
      );
    }
    if (asRecord(pkg)["private"] !== true) {
      errors.push(`${path}: standalone apps must declare "private": true`);
    }
  }
  return errors;
}

function isRecord(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown): JsonObject {
  return isRecord(value) ? value : {};
}

function escapeRegExp(text: string): string {
  return text.replaceAll(/[.*+?^${}()|[\]\\]/g, String.raw`\$&`);
}

/**
 * Lockstep check: every workspace package manifest's `version` must equal
 * `[workspace.package].version`, every workspace member must inherit `version.workspace = true`,
 * every internal path dependency (`crates/` in the workspace manifest, `../` in member manifests)
 * must pin `=<version>`, the version string may appear nowhere else in Cargo.toml (bumpp rewrites
 * every occurrence), internal `@qntx/*` dependencies must use `^<version>` in dependencies and
 * peerDependencies and `<version>` in devDependencies, every `[[package]]` in Cargo.lock without a
 * `source` (a workspace member) must record the workspace version, and every `workspaces` entry in
 * bun.lock must record the package.json version of its workspace directory. The private workspace
 * root is not passed in and takes no part. `lockToml` is `null` when no Cargo.lock exists yet — the
 * workspace has no crates — and its checks are skipped.
 */
export function checkVersion(
  packages: PackageEntry[],
  cargoToml: unknown,
  cargoText: string,
  memberTomls: Record<string, unknown>,
  lockToml: unknown,
  bunLock: unknown,
): string[] {
  const errors: string[] = [];
  const workspace = asRecord(asRecord(cargoToml)["workspace"]);
  const { version: cargoVersion } = asRecord(workspace["package"]);

  if (typeof cargoVersion !== "string") {
    errors.push("Cargo.toml: missing string [workspace.package].version");
  }

  const internalVersions = new Map<string, string>();
  for (const { pkg } of packages) {
    const { name, version } = asRecord(pkg);
    if (typeof name === "string" && typeof version === "string") {
      internalVersions.set(name, version);
    }
  }

  for (const { path, pkg } of packages) {
    const manifest = asRecord(pkg);
    const { version } = manifest;
    if (typeof version !== "string") {
      errors.push(`${path}: missing string "version"`);
      continue;
    }
    if (typeof cargoVersion === "string" && version !== cargoVersion) {
      errors.push(`version mismatch: ${path} has ${version}, Cargo.toml has ${cargoVersion}`);
    }
    for (const [section, prefix] of [
      ["dependencies", "^"],
      ["peerDependencies", "^"],
      ["devDependencies", ""],
    ] as const) {
      const deps = asRecord(manifest[section]);
      for (const [name, spec] of Object.entries(deps)) {
        const depVersion = internalVersions.get(name);
        if (depVersion === undefined) {
          continue;
        }
        const expected = `${prefix}${depVersion}`;
        if (spec !== expected) {
          errors.push(
            `${path}: ${section}["${name}"] must be "${expected}", got ${JSON.stringify(spec)}`,
          );
        }
      }
    }
  }

  // Every workspace member inherits the workspace version, and an internal
  // `../` path dependency pins `=<version>` exactly.
  for (const [path, member] of Object.entries(memberTomls)) {
    const { version } = asRecord(asRecord(member)["package"]);
    if (version !== "workspace" && asRecord(version)["workspace"] !== true) {
      errors.push(`${path}: must inherit version via version.workspace = true`);
    }
    for (const section of ["dependencies", "dev-dependencies", "build-dependencies"] as const) {
      const deps = asRecord(asRecord(member)[section]);
      for (const [name, spec] of Object.entries(deps)) {
        const entry = asRecord(spec);
        if (typeof entry["path"] !== "string" || !entry["path"].startsWith("../")) {
          continue;
        }
        const expected = `=${typeof cargoVersion === "string" ? cargoVersion : ""}`;
        if (entry["version"] !== expected) {
          errors.push(
            `${path}: internal dependency "${name}" must use version "${expected}", got ${JSON.stringify(entry["version"])}`,
          );
        }
      }
    }
  }

  let internalDeps = 0;
  const dependencies = asRecord(workspace["dependencies"]);
  for (const [name, spec] of Object.entries(dependencies)) {
    const entry = asRecord(spec);
    const { path } = entry;
    if (typeof path !== "string" || !path.startsWith("crates/")) {
      continue;
    }
    internalDeps += 1;
    const expected = `=${typeof cargoVersion === "string" ? cargoVersion : ""}`;
    if (entry["version"] !== expected) {
      errors.push(
        `Cargo.toml: internal dependency "${name}" must use version "${expected}", got ${JSON.stringify(entry["version"])}`,
      );
    }
  }

  if (typeof cargoVersion === "string") {
    // Lines pinning a git dependency (`git =`) are excluded: their `=<v>` constraint is the
    // upstream crate's version, which can coincide with the lockstep version (openmls is
    // `=0.6.0` upstream) without being a stale reference the bump should have rewritten.
    const countable = cargoText
      .split("\n")
      .filter((line) => !line.includes("git = "))
      .join("\n");
    const occurrences =
      countable.match(new RegExp(`\\b${escapeRegExp(cargoVersion)}\\b`, "g"))?.length ?? 0;
    const expected = 1 + internalDeps;
    if (occurrences !== expected) {
      errors.push(
        `Cargo.toml: "${cargoVersion}" appears ${occurrences} times, expected ${expected} ([workspace.package] plus internal path dependencies)`,
      );
    }

    // Workspace members appear in Cargo.lock as [[package]] entries without
    // a `source`; their recorded version must be the workspace version
    // (sync-versions runs `cargo update --workspace` during the bump).
    const lockPackages = asRecord(lockToml)["package"];
    for (const entry of Array.isArray(lockPackages) ? lockPackages : []) {
      const member = asRecord(entry);
      if ("source" in member) {
        continue;
      }
      const { name, version } = member;
      if (typeof name === "string" && version !== cargoVersion) {
        errors.push(
          `Cargo.lock: workspace member "${name}" has version ${JSON.stringify(version)}, expected "${cargoVersion}"`,
        );
      }
    }
  }

  // bun.lock mirrors each workspace manifest's `version` under `workspaces`
  // keyed by directory; drift means sync-versions' `bun install
  // --lockfile-only` refresh was skipped.
  const workspaces = asRecord(asRecord(bunLock)["workspaces"]);
  for (const { path, pkg } of packages) {
    const dir = path.slice(0, -"/package.json".length);
    const { version } = asRecord(pkg);
    const entry = workspaces[dir];
    if (entry === undefined) {
      errors.push(`bun.lock: missing workspaces["${dir}"] entry`);
      continue;
    }
    const lockVersion = asRecord(entry)["version"];
    if (lockVersion !== version) {
      errors.push(
        `bun.lock: workspaces["${dir}"] has version ${JSON.stringify(lockVersion)}, expected ${JSON.stringify(version)}`,
      );
    }
  }

  return errors;
}

if (import.meta.main) {
  const packages: PackageEntry[] = readdirSync("packages", { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => {
      const path = join("packages", entry.name, "package.json");
      return { path, pkg: JSON.parse(readFileSync(path, "utf8")) as unknown };
    });
  const cargoText = readFileSync("Cargo.toml", "utf8");
  const excluded = excludedCrates(Bun.TOML.parse(cargoText));
  const memberTomls: Record<string, unknown> = {};
  if (existsSync("crates")) {
    for (const entry of readdirSync("crates", { withFileTypes: true })) {
      if (!entry.isDirectory() || excluded.has(entry.name)) {
        continue;
      }
      const path = join("crates", entry.name, "Cargo.toml");
      memberTomls[path] = Bun.TOML.parse(readFileSync(path, "utf8"));
    }
  }
  const apps: PackageEntry[] = existsSync("apps")
    ? readdirSync("apps", { withFileTypes: true })
        .filter((entry) => entry.isDirectory())
        .map((entry) => {
          const path = join("apps", entry.name, "package.json");
          return { path, pkg: JSON.parse(readFileSync(path, "utf8")) as unknown };
        })
    : [];
  const errors = [
    ...checkVersion(
      packages,
      Bun.TOML.parse(cargoText),
      cargoText,
      memberTomls,
      // No crates yet → no Cargo.lock; lockfile checks resume when the first
      // crate lands and the lockfile exists.
      existsSync("Cargo.lock") ? Bun.TOML.parse(readFileSync("Cargo.lock", "utf8")) : null,
      Bun.JSONC.parse(readFileSync("bun.lock", "utf8")),
    ),
    ...checkStandaloneApps(apps),
  ];
  for (const error of errors) {
    console.error(`check-version: ${error}`);
  }
  if (errors.length > 0) {
    process.exitCode = 1;
  }
}
