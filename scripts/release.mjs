#!/usr/bin/env node
// Release planner/applier for @peterwwillis/pi-permission-modes.
//
// Default is a read-only dry run. `--apply` updates package.json,
// package-lock.json and CHANGELOG.md, commits `chore(release): X.Y.Z` and
// creates the tag `vX.Y.Z` locally. Pushing, creating the GitHub Release and
// npm publishing belong to .github/workflows/release.yml.

import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const BOT_NAME = "github-actions[bot]";
const BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com";
const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/;
// Only an entry that *starts* with the marker (or a `### Breaking` section)
// counts; a prose mention inside another bullet must not force a major bump.
const BREAKING_RE = /^(?:[-*]\s+)?(?:\*\*)?BREAKING[ -]CHANGE\b/m;
// Documentation and repository tooling: not shipped behavior. A push that
// only touches these waits for the next code release instead of cutting one.
const NON_RELEASE_RE = /^(?:docs\/|misc\/|\.github\/|scripts\/|README\.md$|CHANGELOG\.md$|CONTRIBUTING\.md$|SECURITY\.md$|LICENSE$|\.gitignore$|\.gitattributes$)/;

export function parseVersion(value) {
  const match = SEMVER_RE.exec(String(value).trim());
  if (!match) throw new Error(`not a semantic version: ${value}`);
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) };
}

export function compareVersions(a, b) {
  const left = parseVersion(a);
  const right = parseVersion(b);
  for (const key of ["major", "minor", "patch"]) {
    if (left[key] !== right[key]) return left[key] < right[key] ? -1 : 1;
  }
  return 0;
}

export function bumpVersion(version, bump) {
  const parsed = parseVersion(version);
  if (bump === "major") return `${parsed.major + 1}.0.0`;
  if (bump === "minor") return `${parsed.major}.${parsed.minor + 1}.0`;
  if (bump === "patch") return `${parsed.major}.${parsed.minor}.${parsed.patch + 1}`;
  throw new Error(`unknown bump kind: ${bump}`);
}

function hasEntries(lines) {
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/^###\s+/.test(trimmed)) continue;
    if (trimmed.startsWith("<!--")) continue;
    return true;
  }
  return false;
}

function subsections(body) {
  const result = [];
  let current = { title: null, lines: [] };
  for (const line of body) {
    const match = /^###\s+(.+?)\s*$/.exec(line);
    if (match) {
      if (current.title !== null) result.push(current);
      current = { title: match[1].toLowerCase(), lines: [] };
    } else {
      current.lines.push(line);
    }
  }
  if (current.title !== null) result.push(current);
  return result;
}

export function parseChangelog(text) {
  const lines = text.split("\n");
  const start = lines.findIndex((line) => /^## \[Unreleased\]\s*$/.test(line));
  if (start === -1) throw new Error("CHANGELOG.md has no `## [Unreleased]` heading");
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^##\s+/.test(lines[i])) {
      end = i;
      break;
    }
  }
  // Trim blank lines at the edges of the Unreleased body.
  const body = lines.slice(start + 1, end);
  let bodyStart = 0;
  while (bodyStart < body.length && body[bodyStart].trim() === "") bodyStart += 1;
  let bodyEnd = body.length;
  while (bodyEnd > bodyStart && body[bodyEnd - 1].trim() === "") bodyEnd -= 1;
  const content = body.slice(bodyStart, bodyEnd);
  const parsedSubsections = subsections(content);
  const added = parsedSubsections.find((section) => section.title === "added");
  const breaking = parsedSubsections.find((section) => section.title === "breaking");
  return {
    lines,
    start,
    end,
    body,
    content,
    hasEntries: hasEntries(content),
    hasAddedEntries: Boolean(added && hasEntries(added.lines)),
    hasBreaking: BREAKING_RE.test(content.join("\n")) || Boolean(breaking && hasEntries(breaking.lines)),
  };
}

export function decideBump(parsed) {
  if (!parsed.hasEntries) return null;
  if (parsed.hasBreaking) return "major";
  if (parsed.hasAddedEntries) return "minor";
  return "patch";
}

export function moveUnreleasedToVersion(text, version) {
  const parsed = parseChangelog(text);
  const before = parsed.lines.slice(0, parsed.start + 1);
  const after = parsed.lines.slice(parsed.end);
  const output = [
    ...before,
    "",
    `## [${version}]`,
    "",
    ...parsed.content,
    "",
    ...after,
  ];
  return output.join("\n");
}

function git(root, args, options = {}) {
  return execFileSync("git", ["-C", root, ...args], {
    encoding: "utf8",
    stdio: options.stdio ?? ["ignore", "pipe", "pipe"],
  }).trim();
}

export function isNonReleasePath(filePath) {
  return NON_RELEASE_RE.test(filePath);
}

function changedFilesSince(root, tag) {
  const output = git(root, ["diff", "--name-only", `${tag}..HEAD`]);
  return output ? output.split("\n").map((file) => file.trim()).filter(Boolean) : [];
}

function versionTags(root) {
  const output = git(root, ["tag", "--list", "v*"]);
  if (!output) return [];
  return output
    .split("\n")
    .map((tag) => tag.trim())
    .filter((tag) => SEMVER_RE.test(tag))
    .map((tag) => ({ tag, version: tag.replace(/^v/, "") }))
    .sort((a, b) => compareVersions(a.version, b.version));
}

function tagExists(root, tag) {
  try {
    git(root, ["rev-parse", "--verify", "--quiet", `refs/tags/${tag}`]);
    return true;
  } catch {
    return false;
  }
}

function headSubject(root) {
  try {
    return git(root, ["log", "-1", "--format=%s"]);
  } catch {
    return "";
  }
}

function readJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}

function writeJson(file, value) {
  writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

export function planRelease(root) {
  const packagePath = path.join(root, "package.json");
  const lockPath = path.join(root, "package-lock.json");
  const changelogPath = path.join(root, "CHANGELOG.md");
  const pkg = readJson(packagePath);
  const packageVersion = pkg.version;
  parseVersion(packageVersion);

  const changelogText = readFileSync(changelogPath, "utf8");
  const parsedChangelog = parseChangelog(changelogText);
  const bump = decideBump(parsedChangelog);
  const tags = versionTags(root);
  const latest = tags.length ? tags[tags.length - 1] : null;
  const subject = headSubject(root);

  let nextVersion = null;
  let reason = "";
  let shouldRelease = false;
  let bumpKind = null;

  if (/^chore\(release\):/.test(subject)) {
    reason = "HEAD is already a chore(release) commit";
  } else {
    const packageIsAhead = !latest || compareVersions(packageVersion, latest.version) > 0;
    if (packageIsAhead && latest) {
      nextVersion = packageVersion;
      bumpKind = "manual";
      shouldRelease = true;
      reason = "package.json version is ahead of the latest tag";
    } else if (packageIsAhead && !latest) {
      if (!parsedChangelog.hasEntries) {
        reason = "no tags and CHANGELOG Unreleased has no entries";
      } else {
        nextVersion = packageVersion;
        bumpKind = "manual";
        shouldRelease = true;
        reason = "no version tag exists yet";
      }
    } else if (compareVersions(packageVersion, latest.version) < 0) {
      reason = `package.json ${packageVersion} is behind latest tag ${latest.tag}`;
    } else if (!parsedChangelog.hasEntries) {
      reason = "CHANGELOG Unreleased has no entries";
    } else {
      const changed = changedFilesSince(root, latest.tag);
      if (changed.length > 0 && changed.every(isNonReleasePath)) {
        reason = `only documentation/tooling files changed since ${latest.tag}`;
      } else {
        bumpKind = bump;
        nextVersion = bumpVersion(latest.version, bump);
        shouldRelease = true;
        reason = `Unreleased entries call for a ${bump} bump from ${latest.version}`;
      }
    }
  }

  if (shouldRelease && nextVersion && tagExists(root, `v${nextVersion}`)) {
    shouldRelease = false;
    reason = `tag v${nextVersion} already exists`;
  }

  const releaseNotes = parsedChangelog.content.length
    ? `${parsedChangelog.content.join("\n")}\n`
    : "";

  return {
    root,
    packagePath,
    lockPath,
    changelogPath,
    packageVersion,
    latestTag: latest ? latest.tag : null,
    latestVersion: latest ? latest.version : null,
    nextVersion,
    bump: bumpKind,
    shouldRelease,
    reason,
    unreleasedHasEntries: parsedChangelog.hasEntries,
    hasBreaking: parsedChangelog.hasBreaking,
    hasAddedEntries: parsedChangelog.hasAddedEntries,
    releaseNotes,
    changelogLineCount: parsedChangelog.content.length,
  };
}

export function applyRelease(plan, options = {}) {
  if (!plan.shouldRelease) throw new Error("applyRelease called for a skipped release");
  const { root, nextVersion } = plan;

  const status = git(root, ["status", "--porcelain"]);
  if (status) throw new Error("working tree is not clean; refusing to apply a release");

  const pkg = readJson(plan.packagePath);
  pkg.version = nextVersion;
  writeJson(plan.packagePath, pkg);

  const lock = readJson(plan.lockPath);
  lock.version = nextVersion;
  if (!lock.packages || !lock.packages[""]) {
    throw new Error("package-lock.json has no root packages[\"\"] entry");
  }
  lock.packages[""].version = nextVersion;
  writeJson(plan.lockPath, lock);

  const changelogText = readFileSync(plan.changelogPath, "utf8");
  writeFileSync(plan.changelogPath, moveUnreleasedToVersion(changelogText, nextVersion));

  if (options.notesFile) {
    mkdirSync(path.dirname(options.notesFile), { recursive: true });
    writeFileSync(options.notesFile, plan.releaseNotes);
  }

  git(root, ["add", "--", "package.json", "package-lock.json", "CHANGELOG.md"]);
  git(
    root,
    [
      "-c",
      `user.name=${BOT_NAME}`,
      "-c",
      `user.email=${BOT_EMAIL}`,
      "-c",
      "commit.gpgsign=false",
      "commit",
      "-m",
      `chore(release): ${nextVersion}`,
    ],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  const tag = `v${nextVersion}`;
  git(root, ["tag", tag]);

  return { version: nextVersion, tag };
}

function parseArgs(argv) {
  const options = {
    mode: "dry-run",
    root: process.cwd(),
    githubOutput: null,
    notesFile: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      const value = argv[i + 1];
      if (value === undefined) throw new Error(`missing value for ${arg}`);
      i += 1;
      return value;
    };
    if (arg === "--dry-run") options.mode = "dry-run";
    else if (arg === "--apply") options.mode = "apply";
    else if (arg === "--root") options.root = path.resolve(next());
    else if (arg === "--github-output") options.githubOutput = path.resolve(next());
    else if (arg === "--notes-file") options.notesFile = path.resolve(next());
    else if (arg === "--help" || arg === "-h") options.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return options;
}

function appendGithubOutput(file, values) {
  if (!file) return;
  let body = "";
  for (const [key, value] of Object.entries(values)) {
    const text = String(value ?? "");
    if (text.includes("\n")) {
      body += `${key}<<EOF\n${text}\nEOF\n`;
    } else {
      body += `${key}=${text}\n`;
    }
  }
  appendFileSync(file, body);
}

function printSummary(plan, mode) {
  console.log(`[release] mode: ${mode}`);
  console.log(`[release] package.json: ${plan.packageVersion}`);
  console.log(`[release] latest tag: ${plan.latestTag ?? "(none)"}`);
  console.log(`[release] unreleased entries: ${plan.unreleasedHasEntries ? "yes" : "no"}`);
  console.log(`[release] breaking change: ${plan.hasBreaking ? "yes" : "no"}`);
  console.log(`[release] next version: ${plan.nextVersion ?? "(none)"} (${plan.bump ?? "no bump"})`);
  console.log(`[release] decision: ${plan.shouldRelease ? "release" : "skip"} - ${plan.reason}`);
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log(
      [
        "Usage: node scripts/release.mjs [--dry-run | --apply] [options]",
        "",
        "  --dry-run         Plan the release without changing any files (default).",
        "  --apply           Update version files and CHANGELOG, commit and tag locally.",
        "  --root <dir>      Repository root (default: current directory).",
        "  --github-output <file>  Append should_release/version/tag to a GitHub output file.",
        "  --notes-file <file>     Write release notes to this file when applying.",
      ].join("\n"),
    );
    return;
  }

  const plan = planRelease(options.root);
  printSummary(plan, options.mode);

  if (options.mode === "dry-run") {
    const summary = {
      shouldRelease: plan.shouldRelease,
      reason: plan.reason,
      packageVersion: plan.packageVersion,
      latestTag: plan.latestTag,
      nextVersion: plan.nextVersion,
      bump: plan.bump,
      unreleasedHasEntries: plan.unreleasedHasEntries,
      hasBreaking: plan.hasBreaking,
      hasAddedEntries: plan.hasAddedEntries,
      changelogEntries: plan.changelogLineCount,
      releaseNotes: plan.releaseNotes,
      wouldUpdate: plan.shouldRelease
        ? ["package.json", "package-lock.json", "CHANGELOG.md"]
        : [],
    };
    console.log(JSON.stringify(summary, null, 2));
    appendGithubOutput(
      options.githubOutput,
      plan.shouldRelease
        ? {
            should_release: "true",
            version: plan.nextVersion,
            tag: `v${plan.nextVersion}`,
            reason: plan.reason,
          }
        : { should_release: "false", reason: plan.reason },
    );
    return;
  }

  if (!plan.shouldRelease) {
    appendGithubOutput(options.githubOutput, {
      should_release: "false",
      reason: plan.reason,
    });
    return;
  }

  const applied = applyRelease(plan, { notesFile: options.notesFile });
  appendGithubOutput(options.githubOutput, {
    should_release: "true",
    version: applied.version,
    tag: applied.tag,
    reason: plan.reason,
  });
  console.log(`[release] committed chore(release): ${applied.version} and tagged ${applied.tag}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    console.error(`[release] error: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
