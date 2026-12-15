import * as vscode from 'vscode';

import { TvekClientManager } from './client.js';
import { registerCommands } from './commands.js';
import { LanguageStatusPresenter } from './status.js';
import type { TvekExtensionApi } from './types.js';

let activeManager: TvekClientManager | null = null;

export function activate(
  context: vscode.ExtensionContext,
): TvekExtensionApi {
  const outputChannel = vscode.window.createOutputChannel('tvek', {
    log: true,
  });
  const statusPresenter = new LanguageStatusPresenter();
  const manager = new TvekClientManager(
    context.extensionPath,
    outputChannel,
    statusPresenter,
  );
  activeManager = manager;

  registerCommands(context, manager, outputChannel);

  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration('tvek')) {
        manager.scheduleConfigReload();
      }
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      void manager.onWorkspaceTrustGranted();
    }),
    vscode.workspace.onDidChangeWorkspaceFolders(() => {
      manager.scheduleConfigReload();
    }),
  );

  const initialStart = manager.startInitial().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    outputChannel.error(`Unexpected error during tvek startup: ${message}`);
  });

  return {
    getSnapshot: () => manager.getSnapshot(),
    waitForIdle: async () => {
      await initialStart;
      return manager.waitForIdle();
    },
  };
}

export async function deactivate(): Promise<void> {
  const manager = activeManager;
  activeManager = null;
  if (manager) {
    await manager.dispose();
  }
}
