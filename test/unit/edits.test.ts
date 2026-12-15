import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type {
  CreateFile,
  DeleteFile,
  RenameFile,
  TextDocumentEdit,
  TextEdit,
  WorkspaceEdit,
} from 'vscode-languageclient/node';

import {
  filterLspWorkspaceEdit,
  filterTextEditEntries,
} from '../../src/edits.js';

function makeTextEdit(newText: string): TextEdit {
  return {
    range: {
      start: { line: 0, character: 0 },
      end: { line: 0, character: 1 },
    },
    newText,
  };
}

describe('WorkspaceEdit target-document filtering', () => {
  const targetUri = 'file:///workspace/target.json';
  const otherUri = 'file:///workspace/other.json';

  it('filterTextEditEntries retains only non-empty entries matching targetUri', () => {
    const editA = makeTextEdit('a');
    const editB = makeTextEdit('b');
    const entries: [{ toString(): string }, TextEdit[]][] = [
      [{ toString: () => otherUri }, [editA]],
      [{ toString: () => targetUri }, []],
      [{ toString: () => targetUri }, [editB]],
    ];

    const kept = filterTextEditEntries(
      entries,
      (uri) => uri.toString(),
      targetUri,
    );

    assert.equal(kept.length, 1);
    assert.equal(kept[0]?.[0].toString(), targetUri);
    assert.deepEqual(kept[0]?.[1], [editB]);
  });

  it('filterLspWorkspaceEdit keeps targetUri changes and drops foreign URIs', () => {
    const targetEdit = makeTextEdit('fixed');
    const foreignEdit = makeTextEdit('pwned');
    const wsEdit: WorkspaceEdit = {
      changes: {
        [targetUri]: [targetEdit],
        [otherUri]: [foreignEdit],
      },
    };

    const filtered = filterLspWorkspaceEdit(wsEdit, targetUri);
    assert.deepEqual(filtered, {
      changes: {
        [targetUri]: [targetEdit],
      },
    });
  });

  it('filterLspWorkspaceEdit drops create/rename/delete resource operations even on targetUri', () => {
    const targetEdit = makeTextEdit('ok');
    const createOp: CreateFile = { kind: 'create', uri: targetUri };
    const renameOp: RenameFile = {
      kind: 'rename',
      oldUri: targetUri,
      newUri: otherUri,
    };
    const deleteOp: DeleteFile = { kind: 'delete', uri: targetUri };
    const foreignDocEdit: TextDocumentEdit = {
      textDocument: { uri: otherUri, version: 1 },
      edits: [makeTextEdit('nope')],
    };
    const targetDocEdit: TextDocumentEdit = {
      textDocument: { uri: targetUri, version: 1 },
      edits: [targetEdit],
    };

    const wsEdit: WorkspaceEdit = {
      documentChanges: [
        createOp,
        foreignDocEdit,
        renameOp,
        targetDocEdit,
        deleteOp,
      ],
    };

    const filtered = filterLspWorkspaceEdit(wsEdit, targetUri);
    assert.deepEqual(filtered, {
      documentChanges: [targetDocEdit],
    });
  });

  it('filterLspWorkspaceEdit returns undefined when nothing for targetUri survives', () => {
    const resourceOnly: WorkspaceEdit = {
      documentChanges: [
        { kind: 'create', uri: otherUri },
        { kind: 'delete', uri: targetUri },
      ],
    };
    assert.equal(filterLspWorkspaceEdit(resourceOnly, targetUri), undefined);

    const foreignOnly: WorkspaceEdit = {
      changes: { [otherUri]: [makeTextEdit('x')] },
    };
    assert.equal(filterLspWorkspaceEdit(foreignOnly, targetUri), undefined);

    const emptyEdits: WorkspaceEdit = {
      changes: { [targetUri]: [] },
      documentChanges: [
        { textDocument: { uri: targetUri, version: null }, edits: [] },
      ],
    };
    assert.equal(filterLspWorkspaceEdit(emptyEdits, targetUri), undefined);

    // Prototype property names must not be treated as valid URI keys
    assert.equal(filterLspWorkspaceEdit({ changes: {} }, 'toString'), undefined);
    assert.equal(filterLspWorkspaceEdit({ changes: {} }, 'constructor'), undefined);
    assert.equal(filterLspWorkspaceEdit({ changes: {} }, '__proto__'), undefined);
  });

  it('filterLspWorkspaceEdit preserves mixed TextDocumentEdit versions and changeAnnotations for targetUri only', () => {
    const editV1 = makeTextEdit('v1');
    const editVNull = makeTextEdit('vnull');
    const editV2 = makeTextEdit('v2');
    const foreignV1 = makeTextEdit('foreign');
    const annotations = {
      fix: { label: 'Auto-fix', needsConfirmation: false },
    };

    const wsEdit: WorkspaceEdit = {
      changes: {
        [targetUri]: [makeTextEdit('from-changes')],
        [otherUri]: [makeTextEdit('foreign-changes')],
      },
      documentChanges: [
        { textDocument: { uri: targetUri, version: 1 }, edits: [editV1] },
        { textDocument: { uri: otherUri, version: 1 }, edits: [foreignV1] },
        { textDocument: { uri: targetUri, version: null }, edits: [editVNull] },
        { kind: 'rename', oldUri: targetUri, newUri: otherUri },
        { textDocument: { uri: targetUri, version: 2 }, edits: [editV2] },
      ],
      changeAnnotations: annotations,
    };

    const filtered = filterLspWorkspaceEdit(wsEdit, targetUri);
    assert.deepEqual(filtered, {
      changes: { [targetUri]: [makeTextEdit('from-changes')] },
      documentChanges: [
        { textDocument: { uri: targetUri, version: 1 }, edits: [editV1] },
        { textDocument: { uri: targetUri, version: null }, edits: [editVNull] },
        { textDocument: { uri: targetUri, version: 2 }, edits: [editV2] },
      ],
      changeAnnotations: annotations,
    });
  });

  it('filterLspWorkspaceEdit and filterTextEditEntries fail closed on URI case and percent-encoding variants', () => {
    const winCanonical = 'file:///c%3A/workspace/target.json';
    const winUpperUnencoded = 'file:///C:/workspace/target.json';
    const winLowerUnencoded = 'file:///c:/workspace/target.json';
    const caseDiff = 'file:///c%3A/workspace/Target.json';
    const encodedDot = 'file:///c%3A/workspace/target%2Ejson';

    const edit: WorkspaceEdit = {
      changes: {
        [winUpperUnencoded]: [makeTextEdit('a')],
        [winLowerUnencoded]: [makeTextEdit('b')],
        [caseDiff]: [makeTextEdit('c')],
        [encodedDot]: [makeTextEdit('d')],
      },
      documentChanges: [
        { textDocument: { uri: winUpperUnencoded, version: 1 }, edits: [makeTextEdit('e')] },
        { textDocument: { uri: caseDiff, version: null }, edits: [makeTextEdit('f')] },
        { textDocument: { uri: encodedDot, version: 2 }, edits: [makeTextEdit('g')] },
      ],
    };

    assert.equal(filterLspWorkspaceEdit(edit, winCanonical), undefined);

    const entries: [{ toString(): string }, TextEdit[]][] = [
      [{ toString: () => winUpperUnencoded }, [makeTextEdit('a')]],
      [{ toString: () => caseDiff }, [makeTextEdit('b')]],
      [{ toString: () => encodedDot }, [makeTextEdit('c')]],
    ];
    assert.deepEqual(
      filterTextEditEntries(entries, (u) => u.toString(), winCanonical),
      [],
    );
  });

  it('filterLspWorkspaceEdit drops malformed documentChanges and returns defensive array copies', () => {
    const originalEdit = makeTextEdit('safe');
    const wsEdit = {
      changes: { [targetUri]: [originalEdit] },
      documentChanges: [
        null,
        { textDocument: null, edits: [makeTextEdit('bad1')] },
        { textDocument: { uri: targetUri, version: 0 }, edits: 'not-an-array' },
        { textDocument: { uri: targetUri, version: 0 }, edits: [originalEdit] },
      ],
    } as unknown as WorkspaceEdit;

    const filtered = filterLspWorkspaceEdit(wsEdit, targetUri);
    assert.ok(filtered?.changes?.[targetUri]);
    assert.equal(filtered.documentChanges?.length, 1);

    // Mutating returned arrays must not mutate the input WorkspaceEdit
    filtered.changes[targetUri].push(makeTextEdit('extra'));
    assert.equal((wsEdit.changes?.[targetUri] ?? []).length, 1);
  });
});
