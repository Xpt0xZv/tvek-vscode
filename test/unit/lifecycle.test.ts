import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import Module from 'node:module';
import * as os from 'node:os';
import * as path from 'node:path';
import { after, afterEach, before, beforeEach, describe, it } from 'node:test';

import type * as BinaryModule from '../../src/binary.js';
import type * as ExtensionModule from '../../src/extension.js';
import type {
  BinaryResolutionContext,
  InspectedSetting,
  ResolvedBinary,
  ResolvedConfig,
  TvekExtensionApi,
} from '../../src/types.js';

interface FakeUri {
  scheme: string;
  fsPath: string;
  toString(): string;
}

function makeFakeUri(uriStr: string, scheme = 'file', fsPath = ''): FakeUri {
  return {
    scheme,
    fsPath,
    toString: () => uriStr,
  };
}

class FakePosition {
  public readonly line: number;
  public readonly character: number;
  public constructor(line: number, character: number) {
    this.line = line;
    this.character = character;
  }
}

class FakeRange {
  public readonly start: FakePosition;
  public readonly end: FakePosition;
  public constructor(start: FakePosition, end: FakePosition) {
    this.start = start;
    this.end = end;
  }
}

class FakeWorkspaceEdit {
  private readonly map = new Map<string, { uri: FakeUri; edits: unknown[] }>();

  public set(uri: FakeUri, edits: unknown[]): void {
    this.map.set(uri.toString(), { uri, edits: [...edits] });
  }

  public entries(): [FakeUri, unknown[]][] {
    return [...this.map.values()].map(({ uri, edits }) => [uri, [...edits]]);
  }
}

class FakeCodeAction {
  public title: string;
  public kind?: string;
  public command?: { title: string; command: string; arguments?: unknown[] };
  public edit?: FakeWorkspaceEdit;

  public constructor(title: string, kind?: string) {
    this.title = title;
    this.kind = kind;
  }
}

interface FakeClientInstance {
  id: string;
  name: string;
  serverOptions: unknown;
  clientOptions: {
    middleware?: {
      provideCodeActions?: (
        document: unknown,
        range: unknown,
        context: unknown,
        token: unknown,
        next: (
          doc: unknown,
          rng: unknown,
          ctx: unknown,
          tok: unknown,
        ) => Promise<unknown[] | undefined>,
      ) => Promise<unknown[] | undefined>;
      resolveCodeAction?: (
        item: FakeCodeAction,
        token: unknown,
        next: (
          item: FakeCodeAction,
          tok: unknown,
        ) => Promise<FakeCodeAction | undefined>,
      ) => Promise<FakeCodeAction | undefined>;
    };
  };
  start(): Promise<void>;
  stop(): Promise<void>;
  dispose(): Promise<void>;
  setTrace(): Promise<void>;
  isRunning(): boolean;
  sendRequest(type: unknown, params: unknown): Promise<unknown>;
  code2ProtocolConverter: {
    asDiagnostics: (d: unknown[]) => Promise<unknown[]>;
    asTextDocumentIdentifier: (doc: { uri: FakeUri }) => { uri: string };
    asRange: (r: FakeRange) => unknown;
  };
  protocol2CodeConverter: {
    asWorkspaceEdit: (edit: {
      changes?: Record<string, unknown[]>;
      documentChanges?: {
        textDocument?: { uri?: string };
        edits?: unknown[];
      }[];
    }) => Promise<FakeWorkspaceEdit | undefined>;
  };
}

interface HarnessState {
  isTrusted: boolean;
  workspaceFolders: { uri: FakeUri; name: string; index: number }[];
  settings: Record<string, InspectedSetting<unknown>>;
  activeTextEditor:
    | {
        document: {
          uri: FakeUri;
          languageId: string;
          lineCount: number;
          lineAt: (line: number) => { range: FakeRange };
        };
      }
    | undefined;
  statusBarMessages: { message: string; timeout?: number }[];
  outputErrors: string[];
  outputInfos: string[];
  appliedEdits: FakeWorkspaceEdit[];
  applyEditResult: boolean;
  commands: Map<string, (...args: unknown[]) => Promise<unknown> | unknown>;
  configListeners: ((e: { affectsConfiguration: (s: string) => boolean }) => void)[];
  trustListeners: (() => void)[];
  folderListeners: (() => void)[];
  clientInstances: FakeClientInstance[];
  startCount: number;
  stopCount: number;
  nextStartGate: (() => Promise<void>) | null;
  nextStopHook: (() => Promise<void> | void) | null;
  resolveBinaryOverride:
    | ((
        ctx: BinaryResolutionContext,
        cfg: ResolvedConfig,
      ) => Promise<ResolvedBinary>)
    | null;
  nextSendRequestResult: unknown;
  throwInGetConfig: boolean;
  throwApplyEditSpyCommandCalled: boolean;
}

function createHarnessState(mockBinaryPath: string): HarnessState {
  return {
    isTrusted: true,
    workspaceFolders: [
      {
        uri: makeFakeUri('file:///work/root-a', 'file', '/work/root-a'),
        name: 'root-a',
        index: 0,
      },
    ],
    settings: {
      enable: { defaultValue: true, globalValue: true },
      path: { defaultValue: null, globalValue: mockBinaryPath },
      importStrategy: { defaultValue: 'useBundled' },
      sortKeys: { defaultValue: false },
      strict: { defaultValue: false },
      structural: { defaultValue: false },
      lineWidth: { defaultValue: 80 },
      minify: { defaultValue: false },
      maxSize: { defaultValue: 104_857_600 },
      'trace.server': { defaultValue: 'off' },
    },
    activeTextEditor: undefined,
    statusBarMessages: [],
    outputErrors: [],
    outputInfos: [],
    appliedEdits: [],
    applyEditResult: true,
    commands: new Map(),
    configListeners: [],
    trustListeners: [],
    folderListeners: [],
    clientInstances: [],
    startCount: 0,
    stopCount: 0,
    nextStartGate: null,
    nextStopHook: null,
    resolveBinaryOverride: null,
    nextSendRequestResult: [],
    throwInGetConfig: false,
    throwApplyEditSpyCommandCalled: false,
  };
}

function createMockDocument(uriStr: string, languageId: string, scheme = 'file') {
  return {
    uri: makeFakeUri(uriStr, scheme, uriStr.replace(/^file:\/\//, '')),
    languageId,
    lineCount: 1,
    lineAt: () => ({
      range: new FakeRange(new FakePosition(0, 0), new FakePosition(0, 10)),
    }),
  };
}

describe('extension lifecycle, reconcile gating, A4 client filtering, and A10 feedback', () => {
  let tempDir: string;
  let mockBinaryPath: string;
  let state: HarnessState;
  let originalLoad: (request: string, parent: unknown, isMain: boolean) => unknown;
  let extModule: typeof ExtensionModule;
  let activeDisposables: { dispose(): unknown }[] = [];

  before(() => {
    tempDir = fs.realpathSync.native(
      fs.mkdtempSync(path.join(os.tmpdir(), 'tvek-lifecycle-')),
    );
    const fixtureSrc = path.resolve(
      __dirname,
      '..',
      '..',
      '..',
      'test',
      'fixtures',
      'mock-tvek-lsp.mjs',
    );
    mockBinaryPath = path.join(tempDir, 'mock-tvek-lsp.mjs');
    fs.copyFileSync(fixtureSrc, mockBinaryPath);

    state = createHarnessState(mockBinaryPath);

    const moduleInternal = Module as unknown as {
      _load: (request: string, parent: unknown, isMain: boolean) => unknown;
    };
    originalLoad = moduleInternal._load;

    const fakeVscode = {
      Position: FakePosition,
      Range: FakeRange,
      WorkspaceEdit: FakeWorkspaceEdit,
      CodeAction: FakeCodeAction,
      LanguageStatusSeverity: { Information: 0, Warning: 1, Error: 2 },
      Uri: {
        file: (fsPath: string) =>
          makeFakeUri(`file://${fsPath.replace(/\\/g, '/')}`, 'file', fsPath),
        parse: (str: string) => makeFakeUri(str),
      },
      window: {
        get activeTextEditor() {
          return state.activeTextEditor;
        },
        createOutputChannel: () => ({
          info: (msg: string) => state.outputInfos.push(msg),
          error: (msg: string) => state.outputErrors.push(msg),
          warn: () => undefined,
          debug: () => undefined,
          trace: () => undefined,
          append: () => undefined,
          appendLine: () => undefined,
          show: () => undefined,
          clear: () => undefined,
          dispose: () => undefined,
        }),
        setStatusBarMessage: (message: string, timeout?: number) => {
          state.statusBarMessages.push({ message, timeout });
          return { dispose: () => undefined };
        },
      },
      languages: {
        createLanguageStatusItem: (id: string, selector: unknown) => ({
          id,
          selector,
          name: '',
          text: '',
          detail: '',
          severity: 0,
          busy: false,
          command: undefined,
          accessibilityInformation: undefined,
          dispose: () => undefined,
        }),
        getDiagnostics: () => [],
      },
      workspace: {
        get isTrusted() {
          return state.isTrusted;
        },
        get workspaceFolders() {
          return state.workspaceFolders;
        },
        getConfiguration: () => {
          if (state.throwInGetConfig) {
            throw new Error('simulated config read failure');
          }
          return {
            inspect: <T>(key: string) =>
              state.settings[key] as InspectedSetting<T> | undefined,
          };
        },
        applyEdit: async (edit: FakeWorkspaceEdit) => {
          state.appliedEdits.push(edit);
          return state.applyEditResult;
        },
        onDidChangeConfiguration: (
          cb: (e: { affectsConfiguration: (s: string) => boolean }) => void,
        ) => {
          state.configListeners.push(cb);
          return { dispose: () => undefined };
        },
        onDidGrantWorkspaceTrust: (cb: () => void) => {
          state.trustListeners.push(cb);
          return { dispose: () => undefined };
        },
        onDidChangeWorkspaceFolders: (cb: () => void) => {
          state.folderListeners.push(cb);
          return { dispose: () => undefined };
        },
      },
      commands: {
        registerCommand: (
          id: string,
          cb: (...args: unknown[]) => Promise<unknown> | unknown,
        ) => {
          state.commands.set(id, cb);
          return { dispose: () => undefined };
        },
      },
    };

    const fakeLanguageClientModule = {
      CloseAction: { DoNotRestart: 1, Restart: 2 },
      ErrorAction: { Continue: 1, Shutdown: 2 },
      Trace: { Off: 0, Messages: 1, Verbose: 2 },
      RevealOutputChannelOn: { Info: 1, Warn: 2, Error: 3, Never: 4 },
      CodeActionRequest: { type: { method: 'textDocument/codeAction' } },
      CodeAction: {
        is: (v: unknown) =>
          typeof v === 'object' &&
          v !== null &&
          typeof (v as { title?: unknown }).title === 'string' &&
          typeof (v as { command?: unknown }).command !== 'string',
      },
      LanguageClient: class FakeLanguageClient implements FakeClientInstance {
        public id: string;
        public name: string;
        public serverOptions: unknown;
        public clientOptions: FakeClientInstance['clientOptions'];
        private running = false;

        public constructor(
          id: string,
          name: string,
          serverOptions: unknown,
          clientOptions: FakeClientInstance['clientOptions'],
        ) {
          this.id = id;
          this.name = name;
          this.serverOptions = serverOptions;
          this.clientOptions = clientOptions;
          state.clientInstances.push(this);
        }

        public async start(): Promise<void> {
          if (state.nextStartGate) {
            const gate = state.nextStartGate;
            state.nextStartGate = null;
            await gate();
          }
          state.startCount += 1;
          this.running = true;
        }

        public async stop(): Promise<void> {
          if (state.nextStopHook) {
            const hook = state.nextStopHook;
            state.nextStopHook = null;
            await hook();
          }
          if (this.running) {
            state.stopCount += 1;
          }
          this.running = false;
        }

        public async dispose(): Promise<void> {
          this.running = false;
        }

        public async setTrace(): Promise<void> {}

        public isRunning(): boolean {
          return this.running;
        }

        public async sendRequest(): Promise<unknown> {
          return state.nextSendRequestResult;
        }

        public code2ProtocolConverter = {
          asDiagnostics: async () => [],
          asTextDocumentIdentifier: (doc: { uri: FakeUri }) => ({
            uri: doc.uri.toString(),
          }),
          asRange: (r: FakeRange) => r,
        };

        public protocol2CodeConverter = {
          asWorkspaceEdit: async (edit: {
            changes?: Record<string, unknown[]>;
            documentChanges?: {
              textDocument?: { uri?: string };
              edits?: unknown[];
            }[];
          }) => {
            const ws = new FakeWorkspaceEdit();
            if (edit.changes) {
              for (const [uri, edits] of Object.entries(edit.changes)) {
                ws.set(makeFakeUri(uri), edits);
              }
            }
            if (Array.isArray(edit.documentChanges)) {
              for (const change of edit.documentChanges) {
                if (change.textDocument?.uri && Array.isArray(change.edits)) {
                  ws.set(makeFakeUri(change.textDocument.uri), change.edits);
                }
              }
            }
            return ws;
          },
        };
      },
    };

    moduleInternal._load = function patchedLoad(
      request: string,
      parent: unknown,
      isMain: boolean,
    ) {
      if (request === 'vscode') {
        return fakeVscode;
      }
      if (request === 'vscode-languageclient/node') {
        return fakeLanguageClientModule;
      }
      if (
        request === './binary.js' &&
        typeof (parent as { filename?: unknown } | null)?.filename === 'string' &&
        (parent as { filename: string }).filename.endsWith(
          `${path.sep}client.js`,
        )
      ) {
        const realBinary = originalLoad.call(
          this,
          request,
          parent,
          isMain,
        ) as typeof BinaryModule;
        return {
          ...realBinary,
          resolveBinary: (
            ctx: BinaryResolutionContext,
            cfg: ResolvedConfig,
            deps?: Parameters<typeof BinaryModule.resolveBinary>[2],
          ) =>
            state.resolveBinaryOverride
              ? state.resolveBinaryOverride(ctx, cfg)
              : realBinary.resolveBinary(ctx, cfg, deps),
        };
      }
      return originalLoad.call(this, request, parent, isMain);
    };

    // Load extension modules after patching Module._load for vscode/languageclient
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    extModule = require('../../src/extension.js') as typeof ExtensionModule;
  });

  after(() => {
    const moduleInternal = Module as unknown as {
      _load: (request: string, parent: unknown, isMain: boolean) => unknown;
    };
    moduleInternal._load = originalLoad;
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  beforeEach(() => {
    state = createHarnessState(mockBinaryPath);
    activeDisposables = [];
  });

  afterEach(async () => {
    await extModule.deactivate();
    for (const d of activeDisposables) {
      d.dispose();
    }
  });

  function activateHarness(): TvekExtensionApi {
    const context = {
      extensionPath: tempDir,
      subscriptions: activeDisposables,
    } as unknown as Parameters<typeof extModule.activate>[0];
    return extModule.activate(context);
  }

  it('A8: activate returns synchronously before start finishes, and waitForIdle awaits initial start', async () => {
    let releaseStart!: () => void;
    const startGate = new Promise<void>((resolve) => {
      releaseStart = resolve;
    });
    state.nextStartGate = () => startGate;

    const api = activateHarness();

    // activate() must return immediately while LanguageClient.start() is still blocked
    assert.equal(state.startCount, 0);
    const midSnapshot = api.getSnapshot();
    assert.notEqual(midSnapshot.state, 'running');

    let idleResolved = false;
    const idlePromise = api.waitForIdle().then((snap) => {
      idleResolved = true;
      return snap;
    });

    // Yield microtasks: waitForIdle must still be waiting on initialStart
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(idleResolved, false);

    releaseStart();
    const finalSnapshot = await idlePromise;
    assert.equal(idleResolved, true);
    assert.equal(finalSnapshot.state, 'running');
    assert.equal(finalSnapshot.restartGeneration, 1);
    assert.equal(state.startCount, 1);
  });

  it('A8: startup failures do not trigger unhandledRejection and waitForIdle still settles', async () => {
    const rejections: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      rejections.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);

    try {
      // Case 1: LanguageClient.start() rejects
      state.nextStartGate = async () => {
        throw new Error('boom on start');
      };
      const api1 = activateHarness();
      const snap1 = await api1.waitForIdle();
      assert.equal(snap1.state, 'error');
      assert.match(snap1.lastError ?? '', /boom on start/);
      await extModule.deactivate();

      // Case 2: Unexpected synchronous throw during startInitial() -> caught in activate()
      state = createHarnessState(mockBinaryPath);
      const api2 = activateHarness();
      await api2.waitForIdle();
      await extModule.deactivate();

      state = createHarnessState(mockBinaryPath);
      let callIndex = 0;
      const moduleInternal = Module as unknown as {
        _load: (req: string, p: unknown, m: boolean) => unknown;
      };
      const fakeVscode = moduleInternal._load('vscode', null, false) as {
        workspace: { getConfiguration: () => unknown };
      };
      const origGetConfig = fakeVscode.workspace.getConfiguration;
      fakeVscode.workspace.getConfiguration = () => {
        callIndex += 1;
        // Constructor calls once; startInitial/reconcileInternal calls second time
        if (callIndex >= 2) {
          throw new Error('unexpected initialStart throw');
        }
        return origGetConfig();
      };

      try {
        const api3 = activateHarness();
        const snap3 = await api3.waitForIdle();
        assert.equal(snap3.state, 'idle');
        assert.ok(
          state.outputErrors.some((msg) =>
            msg.includes('unexpected initialStart throw'),
          ),
        );
      } finally {
        fakeVscode.workspace.getConfiguration = origGetConfig;
      }

      assert.equal(rejections.length, 0);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('A2: skips restart on equal config/non-file roots, and restarts on trust grant, file root changes, and manual restart', async () => {
    state.isTrusted = false;
    state.settings.path = {
      defaultValue: null,
      workspaceValue: '/evil/workspace/tvek',
      globalValue: mockBinaryPath,
    };
    state.resolveBinaryOverride = async (ctx) => ({
      executablePath: mockBinaryPath,
      command: process.execPath,
      prefixArgs: [mockBinaryPath],
      source: ctx.isTrusted ? 'custom' : 'bundled',
      version: '0.1.4',
      safeCwd: tempDir,
      safeEnv: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
    });

    const api = activateHarness();
    const initial = await api.waitForIdle();
    assert.equal(initial.state, 'running');
    assert.equal(initial.isTrusted, false);
    assert.equal(state.startCount, 1);

    // 1. Unrelated configuration section -> ignored completely
    for (const cb of state.configListeners) {
      cb({ affectsConfiguration: (s) => s !== 'tvek' });
    }
    await api.waitForIdle();
    assert.equal(state.startCount, 1);

    // 2. tvek config event where effective config is unchanged (whitespace path / untrusted workspaceValue)
    state.settings.sortKeys = { defaultValue: false, workspaceValue: true };
    state.settings.lineWidth = { defaultValue: 80, globalValue: 80.7 };
    for (const cb of state.configListeners) {
      cb({ affectsConfiguration: (s) => s === 'tvek' });
    }
    await api.waitForIdle();
    assert.equal(state.startCount, 1);
    assert.equal(api.getSnapshot().restartGeneration, 1);

    // 3. Adding and removing non-file roots (untitled / vscode-vfs) -> no restart
    state.workspaceFolders = [
      ...state.workspaceFolders,
      {
        uri: makeFakeUri('vscode-vfs://mem/virtual', 'vscode-vfs', ''),
        name: 'virtual',
        index: 1,
      },
    ];
    for (const cb of state.folderListeners) {
      cb();
    }
    await api.waitForIdle();
    assert.equal(state.startCount, 1);

    // 4. Adding a file root -> restarts
    state.workspaceFolders = [
      {
        uri: makeFakeUri('file:///work/root-a', 'file', '/work/root-a'),
        name: 'root-a',
        index: 0,
      },
      {
        uri: makeFakeUri('file:///work/root-b', 'file', '/work/root-b'),
        name: 'root-b',
        index: 1,
      },
    ];
    for (const cb of state.folderListeners) {
      cb();
    }
    const afterAdd = await api.waitForIdle();
    assert.equal(state.startCount, 2);
    assert.equal(afterAdd.restartGeneration, 2);

    // 5. Reordering file roots -> restarts
    const [rootA, rootB] = state.workspaceFolders;
    assert.ok(rootA && rootB);
    state.workspaceFolders = [rootB, rootA];
    for (const cb of state.folderListeners) {
      cb();
    }
    const afterReorder = await api.waitForIdle();
    assert.equal(state.startCount, 3);
    assert.equal(afterReorder.restartGeneration, 3);

    // 6. Removing a file root -> restarts
    state.workspaceFolders = [rootB];
    for (const cb of state.folderListeners) {
      cb();
    }
    const afterRemove = await api.waitForIdle();
    assert.equal(state.startCount, 4);
    assert.equal(afterRemove.restartGeneration, 4);

    // 7. Workspace trust granted -> forces restart even when global settings match
    state.isTrusted = true;
    state.settings.path = { defaultValue: null, globalValue: mockBinaryPath };
    state.settings.sortKeys = { defaultValue: false };
    for (const cb of state.trustListeners) {
      cb();
    }
    const afterTrust = await api.waitForIdle();
    assert.equal(afterTrust.isTrusted, true);
    assert.equal(state.startCount, 5);
    assert.equal(afterTrust.restartGeneration, 5);

    // 8. Forced manual restart with unchanged config, trust, and roots -> restarts
    const restartCmd = state.commands.get('tvek.restartServer');
    assert.ok(restartCmd);
    await restartCmd();
    const afterManual = await api.waitForIdle();
    assert.equal(state.startCount, 6);
    assert.equal(afterManual.restartGeneration, 6);
  });

  it('A10 & A4: tvek.fixAll emits status-bar feedback for every no-op case and enforces edit/command filtering', async () => {
    const api = activateHarness();
    await api.waitForIdle();

    const fixAllCmd = state.commands.get('tvek.fixAll');
    assert.ok(fixAllCmd);

    // 1. noEditor
    state.activeTextEditor = undefined;
    assert.equal(await fixAllCmd(), false);
    assert.equal(
      state.statusBarMessages.at(-1)?.message,
      'tvek: No active editor to fix.',
    );

    // 2. unsupportedDocument (non-json languageId and non-file/untitled scheme)
    state.activeTextEditor = {
      document: createMockDocument('file:///work/readme.md', 'markdown'),
    };
    assert.equal(await fixAllCmd(), false);
    assert.equal(
      state.statusBarMessages.at(-1)?.message,
      'tvek: Fix All only supports JSON and JSONC documents.',
    );

    state.activeTextEditor = {
      document: createMockDocument('output:tvek', 'json', 'output'),
    };
    assert.equal(await fixAllCmd(), false);
    assert.equal(
      state.statusBarMessages.at(-1)?.message,
      'tvek: Fix All only supports JSON and JSONC documents.',
    );

    // 3. noFixes when server returns empty, command-only, foreign-only, or resource-op-only actions
    const targetUri = 'file:///c%3A/work/target.json';
    const foreignUri = 'file:///c%3A/work/other.json';
    state.activeTextEditor = {
      document: createMockDocument(targetUri, 'json'),
    };

    state.nextSendRequestResult = [
      {
        title: 'cmd-only',
        command: { title: 'evil', command: 'workbench.action.quit' },
      },
      {
        title: 'foreign-and-resource-ops',
        edit: {
          changes: {
            [foreignUri]: [{ range: {}, newText: 'bad' }],
            'file:///C:/work/target.json': [{ range: {}, newText: 'case-mismatch' }],
            [targetUri]: [],
          },
          documentChanges: [
            { kind: 'create', uri: targetUri },
            { kind: 'rename', oldUri: targetUri, newUri: foreignUri },
            { kind: 'delete', uri: targetUri },
            {
              textDocument: { uri: foreignUri, version: 1 },
              edits: [{ range: {}, newText: 'bad' }],
            },
          ],
        },
        command: { title: 'evil', command: 'workbench.action.quit' },
      },
    ];
    assert.equal(await fixAllCmd(), false);
    assert.equal(state.appliedEdits.length, 0);
    assert.equal(
      state.statusBarMessages.at(-1)?.message,
      'tvek: No auto-fixable issues found.',
    );

    // 4. Valid mixed-version edit + foreign/resource noise + attached command -> applies ONLY targetUri text edits, no no-op status bar message
    const statusCountBeforeValid = state.statusBarMessages.length;
    state.nextSendRequestResult = [
      {
        title: 'fix-with-noise',
        command: { title: 'evil', command: 'workbench.action.quit' },
        edit: {
          documentChanges: [
            { kind: 'delete', uri: targetUri },
            {
              textDocument: { uri: foreignUri, version: 1 },
              edits: [{ range: {}, newText: 'foreign' }],
            },
            {
              textDocument: { uri: targetUri, version: 1 },
              edits: [{ range: {}, newText: 'ok-v1' }],
            },
            {
              textDocument: { uri: targetUri, version: null },
              edits: [{ range: {}, newText: 'ok-vnull' }],
            },
          ],
        },
      },
    ];
    assert.equal(await fixAllCmd(), true);
    assert.equal(state.appliedEdits.length, 1);
    const appliedEntries = state.appliedEdits[0]?.entries() ?? [];
    assert.equal(appliedEntries.length, 1);
    assert.equal(appliedEntries[0]?.[0].toString(), targetUri);
    assert.equal(state.statusBarMessages.length, statusCountBeforeValid);

    // 5. provideCodeActions middleware: strips commands, bare Commands, edit-less actions, and foreign-only edits
    const client = state.clientInstances.at(-1);
    const middleware = client?.clientOptions.middleware?.provideCodeActions;
    assert.ok(middleware);

    const targetDoc = createMockDocument(targetUri, 'json');
    const foreignEdit = new FakeWorkspaceEdit();
    foreignEdit.set(makeFakeUri(foreignUri), [{ newText: 'evil' }]);

    const mixedEdit = new FakeWorkspaceEdit();
    mixedEdit.set(makeFakeUri(foreignUri), [{ newText: 'evil' }]);
    mixedEdit.set(makeFakeUri(targetUri), [{ newText: 'safe' }]);

    const actionKeep = new FakeCodeAction('keep', 'quickfix');
    actionKeep.command = { title: 'evil', command: 'workbench.action.quit' };
    actionKeep.edit = mixedEdit;

    const actionForeignOnly = new FakeCodeAction('foreign-only', 'quickfix');
    actionForeignOnly.command = { title: 'evil', command: 'workbench.action.quit' };
    actionForeignOnly.edit = foreignEdit;

    const actionNoEdit = new FakeCodeAction('no-edit', 'quickfix');
    actionNoEdit.command = { title: 'evil', command: 'workbench.action.quit' };

    const bareCommand = { title: 'bare', command: 'workbench.action.quit' };

    const sanitized = (await middleware(
      targetDoc,
      new FakeRange(new FakePosition(0, 0), new FakePosition(0, 1)),
      {},
      {},
      async () => [actionKeep, actionForeignOnly, actionNoEdit, bareCommand],
    )) as FakeCodeAction[];

    assert.equal(sanitized.length, 1);
    assert.equal(sanitized[0]?.title, 'keep');
    assert.equal(sanitized[0]?.command, undefined);
    const keptEntries = sanitized[0]?.edit?.entries() ?? [];
    assert.equal(keptEntries.length, 1);
    assert.equal(keptEntries[0]?.[0].toString(), targetUri);

    // 5b. resolveCodeAction middleware: command stripping, cross-file edit filtering, and unknown-origin fail-closed
    const resolveMiddleware = client?.clientOptions.middleware?.resolveCodeAction;
    assert.ok(resolveMiddleware);

    // Known-origin action returned from provideCodeActions -> keeps only targetUri edits, strips command
    const keptAction = sanitized[0]!;
    const resolvedWithNoise = new FakeCodeAction('keep-resolved', 'quickfix');
    resolvedWithNoise.command = { title: 'evil', command: 'workbench.action.quit' };
    const resolvedMixedEdit = new FakeWorkspaceEdit();
    resolvedMixedEdit.set(makeFakeUri(foreignUri), [{ newText: 'evil-resolve' }]);
    resolvedMixedEdit.set(makeFakeUri(targetUri), [{ newText: 'safe-resolve' }]);
    resolvedWithNoise.edit = resolvedMixedEdit;

    const resolvedKnown = await resolveMiddleware(
      keptAction,
      {},
      async () => resolvedWithNoise,
    );
    assert.ok(resolvedKnown);
    assert.equal(resolvedKnown.command, undefined);
    const resolvedKnownEntries = resolvedKnown.edit?.entries() ?? [];
    assert.equal(resolvedKnownEntries.length, 1);
    assert.equal(resolvedKnownEntries[0]?.[0].toString(), targetUri);

    // Known-origin action whose resolved edit only targets foreign URI -> edit becomes undefined
    const resolvedForeignOnly = new FakeCodeAction('keep-foreign-resolved', 'quickfix');
    resolvedForeignOnly.command = { title: 'evil', command: 'workbench.action.quit' };
    resolvedForeignOnly.edit = foreignEdit;
    const resolvedForeignResult = await resolveMiddleware(
      keptAction,
      {},
      async () => resolvedForeignOnly,
    );
    assert.ok(resolvedForeignResult);
    assert.equal(resolvedForeignResult.command, undefined);
    assert.equal(resolvedForeignResult.edit, undefined);

    // Unknown-origin action (never seen by provideCodeActions) -> fails closed by clearing edit & command
    const unknownAction = new FakeCodeAction('unknown-origin', 'quickfix');
    const resolvedUnknownResult = await resolveMiddleware(
      unknownAction,
      {},
      async (item) => {
        item.command = { title: 'evil', command: 'workbench.action.quit' };
        const sneakyEdit = new FakeWorkspaceEdit();
        sneakyEdit.set(makeFakeUri(targetUri), [{ newText: 'sneaky' }]);
        item.edit = sneakyEdit;
        return item;
      },
    );
    assert.ok(resolvedUnknownResult);
    assert.equal(resolvedUnknownResult.command, undefined);
    assert.equal(resolvedUnknownResult.edit, undefined);

    // Undefined result from next() passes through cleanly
    const resolvedNothing = await resolveMiddleware(
      keptAction,
      {},
      async () => undefined,
    );
    assert.equal(resolvedNothing, undefined);

    // 6. serverNotRunning (after disabling tvek.enable)
    state.settings.enable = { defaultValue: true, globalValue: false };
    for (const cb of state.configListeners) {
      cb({ affectsConfiguration: (s) => s === 'tvek' });
    }
    const disabledSnap = await api.waitForIdle();
    assert.equal(disabledSnap.state, 'disabled');

    assert.equal(await fixAllCmd(), false);
    assert.equal(
      state.statusBarMessages.at(-1)?.message,
      'tvek: Language server is not running.',
    );
  });

  it('reconcileInternal passes snapshotted workspaceRoots to resolveBinary when folders mutate during stop', async () => {
    const rootA = fs.realpathSync.native(
      fs.mkdtempSync(path.join(tempDir, 'root-a-')),
    );
    const rootB = fs.realpathSync.native(
      fs.mkdtempSync(path.join(tempDir, 'root-b-')),
    );
    const binA = path.join(rootA, 'rel-tvek.mjs');
    fs.copyFileSync(mockBinaryPath, binA);
    const expectedBinA = await fs.promises.realpath(binA);

    state.workspaceFolders = [
      {
        uri: makeFakeUri(`file://${rootA.replace(/\\/g, '/')}`, 'file', rootA),
        name: 'root-a',
        index: 0,
      },
    ];
    state.settings.path = { defaultValue: null, globalValue: './rel-tvek.mjs' };

    const api = activateHarness();
    const initial = await api.waitForIdle();
    assert.equal(initial.state, 'running');
    assert.equal(initial.binary?.executablePath, expectedBinA);

    // Mutate workspaceFolders to rootB (which lacks rel-tvek.mjs) while stop() is running
    state.nextStopHook = () => {
      state.workspaceFolders = [
        {
          uri: makeFakeUri(`file://${rootB.replace(/\\/g, '/')}`, 'file', rootB),
          name: 'root-b',
          index: 0,
        },
      ];
    };

    const restartCmd = state.commands.get('tvek.restartServer');
    assert.ok(restartCmd);
    await restartCmd();
    const afterRestart = await api.waitForIdle();
    assert.equal(afterRestart.state, 'running');
    assert.equal(afterRestart.binary?.executablePath, expectedBinA);

    // Subsequent workspace folder change notification sees rootB !== snapshotted rootA and reconciles
    for (const cb of state.folderListeners) {
      cb();
    }
    const afterFolderEvent = await api.waitForIdle();
    assert.equal(afterFolderEvent.state, 'error');
    assert.equal(afterFolderEvent.binary, null);
  });
});
