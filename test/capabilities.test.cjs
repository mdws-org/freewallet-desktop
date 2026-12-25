'use strict';
// The page may read and write only files the user picks in a native dialog.
// The shell keeps the Auto-BTCpay limits in its data folder, and they bind only
// while the page cannot write there.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const dir = path.join(__dirname, '..', 'src-tauri', 'capabilities');

test('no capability gives the page a file path of its own', () => {
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
  assert.ok(files.length >= 1);
  for (const file of files) {
    const cap = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
    for (const p of cap.permissions) {
      const id = typeof p === 'string' ? p : p.identifier;
      if (!id.startsWith('fs:')) continue;
      assert.equal(typeof p, 'string', file + ': ' + id + ' carries a scope');
      assert.ok(['fs:allow-write-text-file', 'fs:allow-read-text-file', 'fs:allow-stat'].includes(id), file + ': ' + id + ' is not one of the three file commands the backup dialogs use');
    }
  }
});
