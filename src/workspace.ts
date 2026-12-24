/**
 * Research workspace: one directory per authorized program containing the
 * configuration plus a gitignored .bbr/ data directory.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type { ProgramConfig } from './config.ts';
import { defaultConfig, loadConfig } from './config.ts';
import { Inventory } from './inventory.ts';
import type { Finding, ResourceRecord, Scenario, TestResult } from './models.ts';

export function readJson<T>(path: string, fallback: T): T {
  if (!existsSync(path)) return fallback;
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T;
  } catch {
    throw new Error(`Corrupt JSON file: ${path}`);
  }
}

export function writeJsonAtomic(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
  renameSync(tmp, path);
}

function restrictPermissions(path: string, mode: number, isDir = false): void {
  if (process.platform === 'win32') return;
  try {
    chmodSync(path, mode);
  } catch {
    // Best effort; permissions are a defense-in-depth measure.
  }
  if (isDir) {
    try {
      chmodSync(path, mode);
    } catch {
      // ignore
    }
  }
}

export class Workspace {
  readonly root: string;

  constructor(root: string) {
    this.root = resolve(root);
  }

  get configPath(): string {
    return join(this.root, 'bbr.json');
  }

  get dataDir(): string {
    return join(this.root, '.bbr');
  }

  get inventoryPath(): string {
    return join(this.dataDir, 'inventory.json');
  }

  get scenariosPath(): string {
    return join(this.dataDir, 'scenarios.json');
  }

  get findingsPath(): string {
    return join(this.dataDir, 'findings.json');
  }

  get testResultsPath(): string {
    return join(this.dataDir, 'test-results.json');
  }

  get resourcesPath(): string {
    return join(this.dataDir, 'resources.json');
  }

  get evidenceDir(): string {
    return join(this.dataDir, 'evidence');
  }

  get auditPath(): string {
    return join(this.dataDir, 'audit.log');
  }

  get secretsPath(): string {
    return join(this.dataDir, 'secrets.json');
  }

  get reportsDir(): string {
    return join(this.root, 'reports');
  }

  exists(): boolean {
    return existsSync(this.configPath);
  }

  static init(root: string, config?: ProgramConfig, force = false): Workspace {
    const workspace = new Workspace(root);
    if (workspace.exists() && !force) {
      throw new Error(`Workspace already initialized: ${workspace.configPath}`);
    }
    mkdirSync(workspace.dataDir, { recursive: true });
    mkdirSync(workspace.reportsDir, { recursive: true });
    restrictPermissions(workspace.dataDir, 0o700, true);
    const cfg = config ?? defaultConfig('My Authorized Program');
    writeJsonAtomic(workspace.configPath, cfg);
    if (!existsSync(workspace.inventoryPath)) {
      new Inventory().save(workspace.inventoryPath);
    }
    return workspace;
  }

  loadConfig(): ProgramConfig {
    if (!this.exists()) {
      throw new Error(
        `No bbr.json found in ${this.root}. Run "bbr init" first or pass --workspace.`,
      );
    }
    return loadConfig(this.configPath);
  }

  saveConfig(config: ProgramConfig): void {
    writeJsonAtomic(this.configPath, config);
  }

  inventory(): Inventory {
    return Inventory.load(this.inventoryPath);
  }

  saveInventory(inventory: Inventory): void {
    inventory.save(this.inventoryPath);
  }

  loadScenarios(): Scenario[] {
    return readJson<Scenario[]>(this.scenariosPath, []);
  }

  saveScenarios(scenarios: Scenario[]): void {
    writeJsonAtomic(this.scenariosPath, scenarios);
  }

  loadFindings(): Finding[] {
    return readJson<Finding[]>(this.findingsPath, []);
  }

  saveFindings(findings: Finding[]): void {
    writeJsonAtomic(this.findingsPath, findings);
  }

  upsertFinding(finding: Finding): void {
    const findings = this.loadFindings();
    const index = findings.findIndex((existing) => existing.id === finding.id);
    if (index >= 0) {
      findings[index] = finding;
    } else {
      findings.push(finding);
    }
    this.saveFindings(findings);
  }

  loadTestResults(): TestResult[] {
    return readJson<TestResult[]>(this.testResultsPath, []);
  }

  saveTestResults(results: TestResult[]): void {
    writeJsonAtomic(this.testResultsPath, results);
  }

  appendTestResults(newResults: TestResult[]): void {
    this.saveTestResults([...this.loadTestResults(), ...newResults]);
  }

  loadResources(): ResourceRecord[] {
    return readJson<ResourceRecord[]>(this.resourcesPath, []);
  }

  saveResources(resources: ResourceRecord[]): void {
    writeJsonAtomic(this.resourcesPath, resources);
  }

  ensureEvidenceDir(): string {
    mkdirSync(this.evidenceDir, { recursive: true });
    restrictPermissions(this.evidenceDir, 0o700, true);
    return this.evidenceDir;
  }
}
