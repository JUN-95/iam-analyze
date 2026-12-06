#!/usr/bin/env node
'use strict';

const { run } = require('../src/cli');

run(process.argv.slice(2), {
  out: { write: (s) => process.stdout.write(s) },
  err: { write: (s) => process.stderr.write(s) }
}).then((code) => {
  process.exitCode = code;
}).catch((error) => {
  process.stderr.write(`${error && error.message ? error.message : String(error)}\n`);
  process.exitCode = 2;
});
