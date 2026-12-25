import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

export default defineWorkersConfig({
  test: {
    poolOptions: {
      workers: {
        isolatedStorage: false,
        wrangler: { configPath: "./wrangler.toml" },
        miniflare: {
          bindings: {
            OPENAI_APPS_CHALLENGE: "test-openai-challenge-token-0123456789",
            ADMIN_PROVISION_SECRET: "test-admin-secret-for-unit-tests",
          },
        },
      },
    },
  },
});
