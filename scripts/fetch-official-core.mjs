#!/usr/bin/env node
/**
 * Fetch and SHA-256-verify the pinned official CluvexStudio/Aether release
 * binaries for Windows Desktop or Android.
 *
 * Usage:
 *   node scripts/fetch-official-core.mjs --platform windows [--dry-run]
 *   node scripts/fetch-official-core.mjs --platform android [--dry-run]
 */

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  copyFileSync,
  createWriteStream,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('.', import.meta.url)), '..');
const MANIFEST_PATH = join(ROOT, 'packaging', 'core-version.json');
const CACHE_DIR = join(ROOT, '.cache', 'official-core');

function parseArgs(argv) {
  let platform = null;
  let dryRun = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--platform' && i + 1 < argv.length) {
      platform = argv[i + 1];
      i += 1;
    } else if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '-h' || arg === '--help') {
      console.log('Usage: node scripts/fetch-official-core.mjs --platform <windows|android> [--dry-run]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (platform !== 'windows' && platform !== 'android') {
    throw new Error('--platform must be "windows" or "android"');
  }
  return { platform, dryRun };
}

function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  return hash.digest('hex').toLowerCase();
}

async function downloadVerified(url, destPath, expectedSha256) {
  const want = expectedSha256.toLowerCase();
  if (existsSync(destPath)) {
    const got = sha256File(destPath);
    if (got === want) {
      console.log(`Using cached archive ${destPath} (sha256 verified)`);
      return;
    }
    rmSync(destPath, { force: true });
  }
  mkdirSync(resolve(destPath, '..'), { recursive: true });
  console.log(`Downloading ${url} ...`);
  const resp = await fetch(url, {
    headers: { 'User-Agent': 'AetherNext-Fetcher/1.0' },
    redirect: 'follow',
  });
  if (!resp.ok || !resp.body) {
    throw new Error(`Failed to download ${url}: HTTP ${resp.status} ${resp.statusText}`);
  }
  const partPath = `${destPath}.part`;
  await pipeline(Readable.fromWeb(resp.body), createWriteStream(partPath));
  const got = sha256File(partPath);
  if (got !== want) {
    rmSync(partPath, { force: true });
    throw new Error(`SHA-256 mismatch for ${url}: expected ${want}, got ${got}`);
  }
  if (existsSync(destPath)) rmSync(destPath, { force: true });
  copyFileSync(partPath, destPath);
  rmSync(partPath, { force: true });
  console.log(`Verified ${destPath} (${got})`);
}

function extractArchive(archivePath, extractDir) {
  rmSync(extractDir, { recursive: true, force: true });
  mkdirSync(extractDir, { recursive: true });
  if (archivePath.endsWith('.zip')) {
    if (process.platform === 'win32') {
      const escZip = archivePath.replace(/'/g, "''");
      const escDst = extractDir.replace(/'/g, "''");
      execFileSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory('${escZip}', '${escDst}')`,
        ],
        { stdio: 'inherit' },
      );
    } else {
      execFileSync('unzip', ['-q', '-o', archivePath, '-d', extractDir], { stdio: 'inherit' });
    }
    return;
  }
  execFileSync('tar', ['-xzf', archivePath, '-C', extractDir], { stdio: 'inherit' });
}

function findRoot(extractDir, expectedFile) {
  if (existsSync(join(extractDir, expectedFile))) return extractDir;
  for (const entry of readdirSync(extractDir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      const candidate = join(extractDir, entry.name);
      if (existsSync(join(candidate, expectedFile))) return candidate;
    }
  }
  throw new Error(`Could not locate ${expectedFile} inside extracted archive ${extractDir}`);
}

function copyTree(srcDir, destDir) {
  if (!existsSync(srcDir)) return;
  mkdirSync(destDir, { recursive: true });
  for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
    const src = join(srcDir, entry.name);
    const dst = join(destDir, entry.name);
    if (entry.isDirectory()) {
      copyTree(src, dst);
    } else if (entry.isFile()) {
      copyFileSync(src, dst);
    }
  }
}

async function stageWindows(manifest, dryRun) {
  const asset = manifest.assets['windows-x86_64'];
  const url = `https://github.com/${manifest.repo}/releases/download/${manifest.tag}/${asset.file}`;
  if (dryRun) {
    console.log(`[dry-run] windows-x86_64 -> ${url} (sha256=${asset.sha256})`);
    return;
  }
  const archive = join(CACHE_DIR, manifest.tag, asset.file);
  const extractDir = join(CACHE_DIR, manifest.tag, 'extract-windows');
  await downloadVerified(url, archive, asset.sha256);
  extractArchive(archive, extractDir);

  const root = findRoot(extractDir, 'aether.exe');
  const resourcesDir = join(ROOT, 'apps', 'desktop', 'src-tauri', 'resources');
  mkdirSync(resourcesDir, { recursive: true });
  copyFileSync(join(root, 'aether.exe'), join(resourcesDir, 'aether.exe'));

  const ptSrc = join(root, 'pt');
  const ptDst = join(resourcesDir, 'pt');
  rmSync(ptDst, { recursive: true, force: true });
  mkdirSync(ptDst, { recursive: true });
  for (const bin of ['lyrebird.exe', 'psiphon-tunnel-core.exe']) {
    const src = join(ptSrc, bin);
    if (!existsSync(src)) throw new Error(`Missing ${bin} in official Windows archive`);
    copyFileSync(src, join(ptDst, bin));
  }

  const licSrc = join(root, 'LICENSES');
  const licDst = join(resourcesDir, 'LICENSES');
  rmSync(licDst, { recursive: true, force: true });
  copyTree(licSrc, licDst);

  writeFileSync(join(resourcesDir, 'core-version.txt'), `${manifest.version}\n`, 'utf8');
  const sizeMb = (statSync(join(resourcesDir, 'aether.exe')).size / (1024 * 1024)).toFixed(1);
  console.log(`Staged official Windows core v${manifest.version} (${sizeMb} MiB) + pt/ + LICENSES/`);
}

async function stageAndroid(manifest, dryRun) {
  const abis = [
    ['arm64-v8a', manifest.assets['android-arm64-v8a']],
    ['armeabi-v7a', manifest.assets['android-armeabi-v7a']],
    ['x86_64', manifest.assets['android-x86_64']],
  ];
  for (const [abi, asset] of abis) {
    const url = `https://github.com/${manifest.repo}/releases/download/${manifest.tag}/${asset.file}`;
    if (dryRun) {
      console.log(`[dry-run] android/${abi} -> ${url} (sha256=${asset.sha256})`);
      continue;
    }
    const archive = join(CACHE_DIR, manifest.tag, asset.file);
    const extractDir = join(CACHE_DIR, manifest.tag, `extract-android-${abi}`);
    await downloadVerified(url, archive, asset.sha256);
    extractArchive(archive, extractDir);

    const root = findRoot(extractDir, 'aether');
    const jniDir = join(ROOT, 'apps', 'android', 'android', 'app', 'src', 'main', 'jniLibs', abi);
    mkdirSync(jniDir, { recursive: true });
    copyFileSync(join(root, 'aether'), join(jniDir, 'libaether.so'));

    const lyrebird = join(root, 'pt', 'lyrebird');
    const psiphon = join(root, 'pt', 'psiphon-tunnel-core');
    if (!existsSync(lyrebird) || !existsSync(psiphon)) {
      throw new Error(`Missing pluggable transports in official Android ${abi} archive`);
    }
    copyFileSync(lyrebird, join(jniDir, 'liblyrebird.so'));
    copyFileSync(psiphon, join(jniDir, 'libpsiphon.so'));
    console.log(`Staged official Android ${abi} (libaether.so, liblyrebird.so, libpsiphon.so)`);
  }
  if (!dryRun) {
    const assetsDir = join(ROOT, 'apps', 'android', 'android', 'app', 'src', 'main', 'assets');
    mkdirSync(assetsDir, { recursive: true });
    writeFileSync(join(assetsDir, 'core-version.txt'), `${manifest.version}\n`, 'utf8');
  }
}

async function main() {
  const { platform, dryRun } = parseArgs(process.argv.slice(2));
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  if (platform === 'windows') {
    await stageWindows(manifest, dryRun);
  } else {
    await stageAndroid(manifest, dryRun);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
