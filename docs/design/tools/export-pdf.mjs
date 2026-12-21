import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const htmlPath = path.join(root, "exports", "IntelligentAdversarialTestingDesign.html");
const pdfPath = path.join(root, "exports", "IntelligentAdversarialTestingDesign.pdf");

function sanitizeExistingPdf() {
  let removedLocalActions = 0;
  const localAction = /\/A\s*<<\/Type \/Action\s*\/S \/URI\s*\/URI \(file:\/\/\/[^)]*\)>>/g;
  let pdfText = fs.readFileSync(pdfPath).toString("latin1")
    .replace(localAction, (action) => {
      removedLocalActions += 1;
      return action.replace(/[^\r\n]/g, " ");
    });

  if (removedLocalActions === 0) {
    throw new Error("Existing PDF contains no local file actions to sanitize.");
  }
  if (pdfText.includes("file:///") || /[A-Za-z]:[\\/]+Users[\\/]+/i.test(pdfText)) {
    throw new Error("Sanitized PDF still contains a local filesystem link.");
  }
  fs.writeFileSync(pdfPath, Buffer.from(pdfText, "latin1"));
  console.log(`Removed ${removedLocalActions} local file actions from the existing PDF.`);
}

if (process.argv.includes("--sanitize-existing")) {
  sanitizeExistingPdf();
  console.log(pdfPath);
  process.exit(0);
}

let puppeteer;

if (process.env.PUPPETEER_MODULE_PATH) {
  const moduleUrl = pathToFileURL(
    path.resolve(process.env.PUPPETEER_MODULE_PATH)
  ).href;
  ({ default: puppeteer } = await import(moduleUrl));
} else {
  try {
    ({ default: puppeteer } = await import("puppeteer"));
  } catch {
    // pnpm may keep Mermaid's peer dependency below the CLI package when
    // install scripts are disabled in a controlled documentation build.
    const pnpmDirectory = path.join(root, "node_modules", ".pnpm");
    const packageDirectory = fs.readdirSync(pnpmDirectory)
      .find((name) => name.startsWith("puppeteer@"));

    if (!packageDirectory) {
      throw new Error("The Puppeteer package is not installed.");
    }

    const fallback = pathToFileURL(path.join(
      pnpmDirectory,
      packageDirectory,
      "node_modules",
      "puppeteer",
      "lib",
      "puppeteer",
      "puppeteer.js"
    )).href;
    ({ default: puppeteer } = await import(fallback));
  }
}

if (!fs.existsSync(htmlPath)) {
  throw new Error("Build the HTML export before generating the PDF.");
}

const launchOptions = {
  headless: true,
  args: [
    "--no-sandbox",
    "--disable-gpu",
    "--disable-software-rasterizer",
    "--disable-gpu-sandbox",
    "--disable-dev-shm-usage"
  ]
};

if (process.env.PUPPETEER_EXECUTABLE_PATH) {
  launchOptions.executablePath = process.env.PUPPETEER_EXECUTABLE_PATH;
}

const browser = await puppeteer.launch(launchOptions);

try {
  const page = await browser.newPage();
  await page.goto(pathToFileURL(htmlPath).href, { waitUntil: "networkidle0" });
  const removedLocalLinks = await page.evaluate(() => {
    const links = [...document.querySelectorAll("a[href]")]
      .filter((link) => link.href.startsWith("file:"));
    for (const link of links) {
      link.removeAttribute("href");
    }
    return links.length;
  });
  await page.pdf({
    path: pdfPath,
    format: "A4",
    printBackground: true,
    displayHeaderFooter: false,
    preferCSSPageSize: true
  });

  const stableDocumentDate = "D:20260927085801+00'00'";
  const stableNodeIds = new Map();
  let pdfText = fs.readFileSync(pdfPath).toString("latin1")
    .replace(/D:\d{14}\+00'00'/g, stableDocumentDate)
    .replace(/node\d{8}/g, (nodeId) => {
      if (!stableNodeIds.has(nodeId)) {
        stableNodeIds.set(
          nodeId,
          `node${String(stableNodeIds.size + 1).padStart(8, "0")}`
        );
      }
      return stableNodeIds.get(nodeId);
    });
  fs.writeFileSync(pdfPath, Buffer.from(pdfText, "latin1"));
  if (pdfText.includes("file:///") || /[A-Za-z]:[\\/]+Users[\\/]+/i.test(pdfText)) {
    throw new Error("Generated PDF contains a local filesystem link.");
  }
  console.log(`Removed ${removedLocalLinks} local file links from the print DOM.`);
} finally {
  await browser.close();
}

console.log(pdfPath);
