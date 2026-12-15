import * as vscode from 'vscode';

import type { TvekClientManager } from './client.js';
import type { FixAllNoOpReason } from './types.js';

export const COMMAND_RESTART_SERVER = 'tvek.restartServer';
export const COMMAND_FIX_ALL = 'tvek.fixAll';
export const COMMAND_SHOW_LOGS = 'tvek.showLogs';

const FIX_ALL_STATUS_TIMEOUT_MS = 3_000;

export function getFixAllNoOpMessage(
  reason: 'noEditor' | FixAllNoOpReason,
): string {
  switch (reason) {
    case 'noEditor':
      return 'tvek: No active editor to fix.';
    case 'unsupportedDocument':
      return 'tvek: Fix All only supports JSON and JSONC documents.';
    case 'serverNotRunning':
      return 'tvek: Language server is not running.';
    case 'noFixes':
      return 'tvek: No auto-fixable issues found.';
  }
}

export function registerCommands(
  context: vscode.ExtensionContext,
  manager: TvekClientManager,
  outputChannel: vscode.OutputChannel,
): void {
  context.subscriptions.push(
    vscode.commands.registerCommand(COMMAND_RESTART_SERVER, async () => {
      await manager.restart();
    }),
    vscode.commands.registerCommand(COMMAND_FIX_ALL, async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.setStatusBarMessage(
          getFixAllNoOpMessage('noEditor'),
          FIX_ALL_STATUS_TIMEOUT_MS,
        );
        return false;
      }
      const result = await manager.fixAllInDocument(editor.document);
      if (!result.applied) {
        vscode.window.setStatusBarMessage(
          getFixAllNoOpMessage(result.reason),
          FIX_ALL_STATUS_TIMEOUT_MS,
        );
      }
      return result.applied;
    }),
    vscode.commands.registerCommand(COMMAND_SHOW_LOGS, () => {
      outputChannel.show(true);
    }),
  );
}
