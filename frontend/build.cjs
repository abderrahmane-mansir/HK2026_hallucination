const fs = require("node:fs");
const path = require("node:path");
const out = path.resolve(__dirname, "../api/app/ui");
require("esbuild").buildSync({
  entryPoints: [path.join(__dirname, "App.tsx")],
  outfile: path.join(out, "veritas.js"),
  bundle: true,
  minify: true,
  target: "es2022",
  define: { "process.env.NODE_ENV": '"production"' },
  legalComments: "eof",
});
fs.copyFileSync(
  path.join(__dirname, "index.html"),
  path.join(out, "index.html"),
);
const packages = ["react", "react-dom", "scheduler", "lucide-react"];
fs.writeFileSync(
  path.join(out, "licenses.txt"),
  packages
    .map((name) => {
      const folder = path.dirname(require.resolve(name + "/package.json"));
      const license = fs.readdirSync(folder).find((f) => /^license/i.test(f));
      return name + "\n" + fs.readFileSync(path.join(folder, license), "utf8");
    })
    .join("\n\n"),
);
