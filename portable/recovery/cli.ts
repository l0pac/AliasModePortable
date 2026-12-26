import { execute, type Command, type Options } from "./lab";
import { reason, requireLab } from "./windows";

async function main() {
  const [name, command, ...args] = process.argv.slice(2);
  requireLab(name && command && ["init","launch","serve","edit","update","rollback"].includes(command), "USAGE");
  const options: Options = {};
  if (command === "update") {
    const version = args.shift();
    requireLab(version && /^[123]$/.test(version), "VERSION");
    options.version = Number(version);
  }
  if (command === "rollback" && args[0] === "--confirm") {
    args.shift();
    options.confirm = true;
  }
  const crash = args.shift();
  requireLab(!args.length && (crash === undefined || /^--crash=[a-z-]+$/.test(crash)), "USAGE");
  options.cut = phase => {
    if (crash === "--crash=" + phase) process.exit(86);
    if (phase === "serving") console.log("SERVING");
  };
  return execute(name, command as Command, options);
}

try {
  console.log(JSON.stringify(await main()));
} catch (error) {
  console.error(reason(error));
  process.exitCode = 1;
}
