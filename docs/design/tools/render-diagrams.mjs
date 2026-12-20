import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sourceDirectory = path.join(root, "diagrams", "src");
const outputDirectory = path.join(root, "diagrams", "rendered");
const configurationPath = path.join(root, "tools", "puppeteer-config.json");
const cliPath = path.join(
  root,
  "node_modules",
  "@mermaid-js",
  "mermaid-cli",
  "src",
  "cli.js"
);

const renderedWidths = new Map([
  ["01-system-context", 760],
  ["02-use-cases", 760],
  ["03-component-class-diagram", 520],
  ["04-langgraph-workflow", 760],
  ["05-experiment-sequence", 760],
  ["06-finding-triage-sequence", 700],
  ["07-deployment-topology", 650],
  ["08-assurance-ladder", 180],
]);

function centerForMarkdown(svg, renderedWidth) {
  const match = svg.match(/viewBox="([^"]+)"/);
  if (!match) {
    throw new Error("Rendered SVG is missing its viewBox");
  }

  const [x, y, width, height] = match[1].split(/\s+/).map(Number);
  const canvasWidth = width * 1000 / renderedWidth;
  const canvasX = x - (canvasWidth - width) / 2;

  return svg
    .replace(/(<svg id="my-svg" )width="[^"]+"/, '$1width="100%"')
    .replace(/style="max-width: [^;]+;/, 'style="max-width: 100%;')
    .replace(match[0], `viewBox="${canvasX} ${y} ${canvasWidth} ${height}"`);
}

fs.mkdirSync(outputDirectory, { recursive: true });

const sources = fs.readdirSync(sourceDirectory)
  .filter((name) => name.endsWith(".mmd"))
  .sort();

for (const sourceName of sources) {
  const inputPath = path.join(sourceDirectory, sourceName);
  const outputPath = path.join(
    outputDirectory,
    `${path.basename(sourceName, ".mmd")}.svg`
  );

  const result = spawnSync(process.execPath, [
    cliPath,
    "-p", configurationPath,
    "-i", inputPath,
    "-o", outputPath,
    "-b", "transparent"
  ], { stdio: "inherit" });

  if (result.status !== 0) {
    throw new Error(`Mermaid rendering failed for ${sourceName}`);
  }

  const stem = path.basename(sourceName, ".mmd");
  const width = renderedWidths.get(stem);
  if (width) {
    const svg = fs.readFileSync(outputPath, "utf8");
    fs.writeFileSync(outputPath, centerForMarkdown(svg, width));
  }
}

console.log(`Rendered ${sources.length} diagrams to ${outputDirectory}`);
