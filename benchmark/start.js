'use strict';
// Runs server.js and starts it again whenever it exits. The vulnerable routes really are
// exploitable: a scanner's code or command injection payload can crash the process or break
// its globals (for example by replacing URL). Restarting keeps the rest of a long scan useful.
const { spawn } = require('child_process');
const path = require('path');

let restarts = 0;
function run() {
  const child = spawn(process.execPath, [path.join(__dirname, 'server.js')], { stdio: 'inherit', env: process.env });
  child.on('exit', (code, signal) => {
    restarts += 1;
    console.log(`[supervisor] server exited (${signal || code}); restart #${restarts}`);
    setTimeout(run, 300);
  });
}
run();
