import { expect, test as base } from "@playwright/test";

// Chromium drops every request in flight when a network interface changes, as when Docker starts or stops a container.
// Node does not, so it makes them instead.
export const test = base.extend({
  context: async ({ context }, use) => {
    await context.route("**/*", async (route) => route.fulfill({ response: await route.fetch() }));
    await use(context);
    await context.unrouteAll({ behavior: "ignoreErrors" });
  },
});
export { expect };
