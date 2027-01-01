// Frontend smoke test: dashboard must reference the core API endpoints.
const fs = require("fs");
const html = fs.readFileSync(__dirname + "/../index.html", "utf8");
const required = ["/api/overview", "/api/alerts", "/api/incidents", "/api/graph",
  "/api/demo/seed", "Engine Proof"];
for (const needle of required) {
  if (!html.includes(needle)) { console.error("missing", needle); process.exit(1); }
}
console.log("frontend smoke test passed:", required.length, "checks");
