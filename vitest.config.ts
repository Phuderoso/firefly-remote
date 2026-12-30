import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

export default defineWorkersConfig({
  test: {
    // Rate-limit loops in worker.test.ts and launch-status.test.ts exceed the 5s default on a busy runner.
    testTimeout: 15_000,
    poolOptions: {
      workers: {
        isolatedStorage: false,
        wrangler: { configPath: "./wrangler.toml" },
        miniflare: {
          bindings: {
            OPENAI_APPS_CHALLENGE: "test-openai-challenge-token-0123456789",
            ADMIN_PROVISION_SECRET: "test-admin-secret-for-unit-tests",
            RATE_LIMIT_IP_HMAC_KEY: "test-rate-limit-ip-hmac-key-not-a-secret",
          },
        },
      },
    },
  },
});
