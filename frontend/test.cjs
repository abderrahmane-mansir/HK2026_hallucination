const result = require("esbuild").buildSync({
  entryPoints: ["telemetry.test.ts"],
  platform: "node",
  bundle: true,
  write: false,
});
require("node:vm").runInNewContext(result.outputFiles[0].text, {
  require,
  process,
  crypto: require("node:crypto").webcrypto,
  console,
});
