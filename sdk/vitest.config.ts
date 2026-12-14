import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    pool: "threads",
    poolOptions: {
      threads: {
        maxThreads: 2,
        minThreads: 1
      }
    },
    include: ["test/**/*.test.ts"]
  }
});
