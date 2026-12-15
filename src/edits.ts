import type {
  TextDocumentEdit as LspTextDocumentEdit,
  WorkspaceEdit as LspWorkspaceEdit,
} from 'vscode-languageclient/node';

/**
 * Filters `[uri, edits]` entries (such as `vscode.WorkspaceEdit.entries()`) down to
 * non-empty text-edit arrays whose URI matches `targetUriString`.
 */
export function filterTextEditEntries<U, E>(
  entries: readonly (readonly [U, readonly E[]])[],
  getUriString: (uri: U) => string,
  targetUriString: string,
): [U, E[]][] {
  const kept: [U, E[]][] = [];
  for (const [uri, edits] of entries) {
    if (getUriString(uri) === targetUriString && edits.length > 0) {
      kept.push([uri, [...edits]]);
    }
  }
  return kept;
}

function isTargetTextDocumentEdit(
  change: NonNullable<LspWorkspaceEdit['documentChanges']>[number],
  targetUri: string,
): change is LspTextDocumentEdit {
  if (typeof change !== 'object' || change === null || 'kind' in change) {
    return false;
  }
  return (
    typeof change.textDocument === 'object' &&
    change.textDocument !== null &&
    change.textDocument.uri === targetUri &&
    Array.isArray(change.edits) &&
    change.edits.length > 0
  );
}

/**
 * Filters an LSP `WorkspaceEdit` to retain only text edits targeting `targetUri`.
 * Drops all `CreateFile` / `RenameFile` / `DeleteFile` resource operations and
 * any edits targeting other URIs. Returns `undefined` if no edits remain.
 */
export function filterLspWorkspaceEdit(
  edit: LspWorkspaceEdit,
  targetUri: string,
): LspWorkspaceEdit | undefined {
  let filteredChanges: LspWorkspaceEdit['changes'];
  if (edit.changes && Object.hasOwn(edit.changes, targetUri)) {
    const targetEdits = edit.changes[targetUri];
    if (Array.isArray(targetEdits) && targetEdits.length > 0) {
      filteredChanges = { [targetUri]: [...targetEdits] };
    }
  }

  let filteredDocumentChanges: LspTextDocumentEdit[] | undefined;
  if (Array.isArray(edit.documentChanges)) {
    const kept = edit.documentChanges.filter((change) =>
      isTargetTextDocumentEdit(change, targetUri),
    );
    if (kept.length > 0) {
      filteredDocumentChanges = kept.map((entry) => ({
        ...entry,
        edits: [...entry.edits],
      }));
    }
  }

  if (filteredChanges === undefined && filteredDocumentChanges === undefined) {
    return undefined;
  }

  return {
    ...(filteredChanges !== undefined ? { changes: filteredChanges } : {}),
    ...(filteredDocumentChanges !== undefined
      ? { documentChanges: filteredDocumentChanges }
      : {}),
    ...(edit.changeAnnotations !== undefined
      ? { changeAnnotations: edit.changeAnnotations }
      : {}),
  };
}
