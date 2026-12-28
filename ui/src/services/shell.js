import path from '@/utils/path'
import { getClient } from '@/utils/appmeshClient'

function runFinished(vueComp) {
  vueComp.index = -1;
  if (vueComp.timer) {
    clearInterval(vueComp.timer);
    vueComp.timer = null;
  }
  vueComp.input = '';
  vueComp.inputDisabled = false;
  vueComp.$nextTick(() => {
    let shell = vueComp.$refs['shell_div'];
    if (shell) shell.scrollTop = shell.scrollHeight;
    if (vueComp.$refs["input"]) vueComp.$refs["input"].focus();
  });
}

const SHELL_METACHARACTERS = /[|&;<>()`$]/;
const LS_UNSAFE_FLAG = /^-[a-zA-Z0-9]*[CxmbFpQdIRTw][a-zA-Z0-9]*$/;
const LS_UNSAFE_LONG = /^--(classify|file-type|escape|quote-name|quoting-style|indicator-style|color|hyperlink|recursive|directory|ignore|tabsize|width|help|version|format=(columns|horizontal|commas))(=.*)?$/;
const LS_LONG_FLAG = /^-[a-zA-Z0-9]*l[a-zA-Z0-9]*$/;
const LS_NUMERIC_COLUMN = /^-[a-zA-Z0-9]*[is][a-zA-Z0-9]*$/;
const LS_PERMS = /^[-dlbcps][rwxsStT-]{9}[.+@]?$/;
const LS_WORD_FIELD = /^[^\d\s]+$/;
const LS_CLOCK_OR_YEAR = /^(\d{1,2}:\d{2}|\d{4})$/;

function tokenizeCommand(command) {
  if (SHELL_METACHARACTERS.test(command)) return null;
  const tokens = [];
  let current = "";
  let started = false;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (ch === "'" || ch === '"') {
      const end = command.indexOf(ch, i + 1);
      if (end === -1) return null;
      current += command.slice(i + 1, end);
      i = end;
      started = true;
    } else if (ch === "\\") {
      if (i + 1 >= command.length) return null;
      current += command[++i];
      started = true;
    } else if (/\s/.test(ch)) {
      if (started) tokens.push(current);
      current = "";
      started = false;
    } else {
      current += ch;
      started = true;
    }
  }
  if (started) tokens.push(current);
  return tokens;
}

function parseLsCommand(command) {
  const tokens = tokenizeCommand(command);
  if (!tokens || tokens[0] !== "ls") return null;

  let longFormat = false;
  let numericColumn = false;
  let endOfFlags = false;
  const operands = [];
  for (const token of tokens.slice(1)) {
    if (endOfFlags) {
      operands.push(token);
    } else if (token === "--") {
      endOfFlags = true;
    } else if (token.startsWith("-") && token.length > 1) {
      if (LS_UNSAFE_FLAG.test(token) || LS_UNSAFE_LONG.test(token)) return null;
      if (token === "--format=long" || LS_LONG_FLAG.test(token)) longFormat = true;
      if (LS_NUMERIC_COLUMN.test(token)) numericColumn = true;
    } else {
      operands.push(token);
    }
  }
  if (numericColumn && !longFormat) return null;
  if (operands.length > 1) return null;
  const operand = operands[0];
  if (operand && (/[*?[{]/.test(operand) || operand.startsWith("~"))) return null;
  return { longFormat, operand };
}

function resolveLsDir(workingDir, operand) {
  const base = workingDir || ".";
  if (!operand || operand === ".") return base;
  const resolved = operand.startsWith("/") ? path.posix.normalize(operand) : path.posix.join(base, operand);
  return resolved.length > 1 ? resolved.replace(/\/+$/, "") : resolved;
}

function splitFields(line) {
  const fields = [];
  const re = /\S+/g;
  let match;
  while ((match = re.exec(line)) !== null) fields.push({ value: match[0], start: match.index });
  return fields;
}

function parseLongFormatLine(line) {
  const fields = splitFields(line);
  const permsOffset = fields.findIndex((field, index) => index <= 1 && LS_PERMS.test(field.value));
  if (permsOffset === -1) return null;
  const isSymlink = fields[permsOffset].value.startsWith("l");
  for (let i = permsOffset + 4; i <= permsOffset + 6 && i + 3 < fields.length; i++) {
    if (!LS_WORD_FIELD.test(fields[i].value)) continue;
    if (!/^\d{1,2}$/.test(fields[i + 1].value)) continue;
    if (!LS_CLOCK_OR_YEAR.test(fields[i + 2].value)) continue;
    const name = line.slice(fields[i + 3].start);
    const arrow = name.indexOf(" -> ");
    return isSymlink && arrow !== -1 ? name.slice(0, arrow) : name;
  }
  return null;
}

function refreshShellContents(vueComp, content, command) {
  if (command.startsWith("cd ")) {
    const path = String(content).trim();
    if (path.startsWith("/") && !/[\r\n]/.test(path)) {
      vueComp.shellApp.working_dir = path;
    }
  }
  if (typeof content === 'string') {
    try {
      content = JSON.parse(content);
    } catch {
      // not JSON, keep the raw text
    }
  }
  if (typeof content === 'object' && content !== null) {
    vueComp.shellContents.push({ type: "json", content });
    vueComp.$nextTick(() => {
      const shell = vueComp.$refs['shell_div'];
      if (!shell) return;
      shell.scrollTop = shell.scrollHeight;
      // json-viewer renders its tree asynchronously; scroll again once it settles
      setTimeout(() => { shell.scrollTop = shell.scrollHeight; }, 50);
    });
    return;
  }
  content = String(content);
  const ls = parseLsCommand(command);
  if (ls) {
    const lines = content.split(/\r?\n/);
    if (lines[lines.length - 1] === "") lines.pop();
    if (lines.some((line) => /^ls:\s/.test(line))) {
      vueComp.shellContents.push({ content });
    } else {
      const dir = resolveLsDir(vueComp.shellApp.working_dir, ls.operand);
      lines.forEach((line) => {
        if (line.trim() === "") return;
        const fileName = ls.longFormat ? parseLongFormatLine(line) : line;
        if (fileName) {
          vueComp.shellContents.push({ content: line, dir, fileName, type: "file" });
        } else {
          vueComp.shellContents.push({ content: line });
        }
      });
    }
  } else {
    vueComp.shellContents.push({ content });
  }

  vueComp.$nextTick(() => {
    const shell = vueComp.$refs['shell_div'];
    if (shell) shell.scrollTop = shell.scrollHeight;
  });
}

function nextRunAppName() {
  return "uishell-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
}

export default {
  run: function (vueComp) {
    const rawCommand = vueComp.input.replace(/^ +/g, "");
    let command = rawCommand;
    if (command.startsWith("cd ")) {
      command = command + ";pwd";
    }
    vueComp.shellApp.command = command;
    vueComp.shellApp.name = nextRunAppName();
    vueComp.runningApp = vueComp.shellApp.name;
    vueComp.stopped = false;
    const runToken = {};
    vueComp.runToken = runToken;
    const ownedByThisRun = () => vueComp.runToken === runToken;
    vueComp.$nextTick(() => {
      const shell = vueComp.$refs['shell_div'];
      if (shell) shell.scrollTop = shell.scrollHeight;
    });

    const outputHandler = (output) => {
      if (ownedByThisRun()) refreshShellContents(vueComp, output, rawCommand);
    };
    const failed = (error) => outputHandler("# Failed: " + error.message);
    const settled = () => {
      if (!ownedByThisRun()) return;
      vueComp.runningApp = "";
      vueComp.stopped = false;
      runFinished(vueComp);
    };

    if (vueComp.isSync) {
      const runName = vueComp.shellApp.name;
      getClient().runApp(vueComp.shellApp, outputHandler, vueComp.timeout)
        .catch(failed)
        .finally(() => {
          getClient().deleteApp(runName).catch(() => {});
          settled();
        });
    } else {
      getClient().runAppNowait(vueComp.shellApp, vueComp.timeout)
        .then((run) => {
          if (!ownedByThisRun()) return;
          vueComp.runningApp = run.appName;
          return run.wait(outputHandler);
        })
        .catch(failed)
        .finally(settled);
    }
  },
  stop: function (vueComp) {
    const appName = vueComp.runningApp;
    if (!appName || vueComp.stopped) return false;
    vueComp.stopped = true;
    vueComp.runToken = null;
    const removeApp = (attempt) => {
      getClient()
        .deleteApp(appName)
        .then((removed) => {
          if (!removed && attempt < 5) setTimeout(() => removeApp(attempt + 1), 120);
        })
        .catch(() => {
        });
    };
    removeApp(0);
    vueComp.shellContents.push({ content: "# Terminated" });
    vueComp.$nextTick(() => {
      const shell = vueComp.$refs['shell_div'];
      if (shell) shell.scrollTop = shell.scrollHeight;
    });
    runFinished(vueComp);
    return true;
  },
}
