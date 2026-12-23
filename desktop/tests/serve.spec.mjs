import { expect, test } from "@playwright/test";
import { request } from "node:http";

// Sends the path exactly as written; fetch and page.goto would normalise it first.
const status = (baseURL, path) =>
  new Promise((resolve, reject) => {
    const { hostname, port } = new URL(baseURL);
    request({ hostname, port, path }, (res) => resolve(res.resume().statusCode)).on("error", reject).end();
  });

test("the test server serves the UI", async ({ baseURL }) => {
  for (const path of ["/", "/index.html", "/x/../index.html"]) expect(await status(baseURL, path), path).toBe(200);
});

test("the test server stays inside the UI folder", async ({ baseURL }) => {
  const up = ["../", "..\\", "%2e%2e/", "%2e%2e\\", "..%2f", "..%5c", "%2e%2e%2f", "%2e%2e%5c", "..%255c"];
  for (const u of up)
    for (const path of [`/${u}package.json`, `/assets/${u}${u}package.json`, `//x/${u}package.json`]) expect(await status(baseURL, path), path).toBe(404);
});
