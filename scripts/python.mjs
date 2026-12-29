/** Busca Python 3.11 o posterior y ejecuta con él lo que se le pida. En Windows prueba también con WSL. */
import { spawn, spawnSync } from "node:child_process";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

const cwd = dirname(dirname(fileURLToPath(import.meta.url)));
const probe = ["-c", "import sys; print('listo' if sys.version_info >= (3, 11) else 'viejo')"];
const options = [["python3"], ["python"], ["py", "-3"]];
if (process.platform === "win32") options.push(["wsl.exe", "--", "python3"]);

const found = options.find(([command, ...first]) =>
  spawnSync(command, [...first, ...probe], { cwd, encoding: "utf8" }).stdout?.trim() === "listo");
if (!found) {
  console.error("Hace falta Python 3.11 o posterior. Descárgalo de https://www.python.org/downloads/");
  process.exit(1);
}
const [command, ...first] = found;
const child = spawn(command, [...first, ...process.argv.slice(2)], { cwd, stdio: "inherit" });
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
child.on("exit", (code) => process.exit(code ?? 0));
