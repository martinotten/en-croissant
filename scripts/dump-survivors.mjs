// Lists the surviving/timed-out/no-coverage mutants of reports/mutation/mutation.json
// with the exact source substring Stryker mutated (the report's own instrumented source).
import fs from "node:fs";

const report = JSON.parse(fs.readFileSync("reports/mutation/mutation.json", "utf8"));
const wanted = process.argv.slice(2);

for (const [name, file] of Object.entries(report.files)) {
  if (wanted.length > 0 && !wanted.some((w) => name.includes(w))) continue;
  const lines = file.source.split("\n");
  const by = {};
  for (const m of file.mutants) by[m.status] = (by[m.status] || 0) + 1;
  console.log(`\n### ${name}  ${JSON.stringify(by)}`);
  for (const m of file.mutants) {
    if (m.status === "Killed") continue;
    const { start, end } = m.location;
    const sub = lines
      .slice(start.line - 1, end.line)
      .map((l, i) =>
        i === 0 && i === end.line - start.line
          ? l.slice(start.column - 1, end.column)
          : i === 0
            ? l.slice(start.column - 1)
            : i === end.line - start.line
              ? l.slice(0, end.column)
              : l,
      )
      .join(" ⏎ ");
    console.log(
      `  L${start.line}:${start.column}-${end.column} [${m.status}] ${m.mutatorName} => ${JSON.stringify(m.replacement).slice(0, 46)} | ${JSON.stringify(sub).slice(0, 130)}`,
    );
  }
}
