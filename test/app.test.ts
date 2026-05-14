import crypto from "node:crypto";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config.js";

function createConfig(): AppConfig {
  return {
    adminApiKey: "test-admin-key-123",
    encryptionKey: crypto.randomBytes(32),
    baseUrl: "https://example.test",
    port: 3000,
  };
}

describe("token link API", () => {
  it("serves the local generator web UI", async () => {
    const app = createApp(createConfig());

    await request(app)
      .get("/")
      .expect(200)
      .expect("content-type", /html/)
      .expect(({ text }) => {
        expect(text).toContain("Generator Link Token");
      });
  });

  it("creates an opaque link without exposing the access token", async () => {
    const app = createApp(createConfig());

    const response = await request(app)
      .post("/api/links")
      .set("authorization", "Bearer test-admin-key-123")
      .send({
        accessToken: "secret-access-token",
        ttlSeconds: 300,
        oneTime: true,
      })
      .expect(201);

    expect(response.body.url).toMatch(/^https:\/\/example\.test\/r\//);
    expect(response.body.url).not.toContain("secret-access-token");
    expect(response.body.id).toEqual(expect.any(String));
  });

  it("rejects link creation without an admin API key", async () => {
    const app = createApp(createConfig());

    await request(app)
      .post("/api/links")
      .send({
        accessToken: "secret-access-token",
        ttlSeconds: 300,
        oneTime: true,
      })
      .expect(401);
  });

  it("redeems a one-time link only once", async () => {
    const app = createApp(createConfig());

    const createResponse = await request(app)
      .post("/api/links")
      .set("authorization", "Bearer test-admin-key-123")
      .send({
        accessToken: "secret-access-token",
        ttlSeconds: 300,
        oneTime: true,
      })
      .expect(201);

    await request(app)
      .post(`/r/${createResponse.body.id}/redeem`)
      .send({})
      .expect(200)
      .expect(({ body }) => {
        expect(body.accessToken).toBe("secret-access-token");
      });

    await request(app)
      .post(`/r/${createResponse.body.id}/redeem`)
      .send({})
      .expect(410)
      .expect(({ body }) => {
        expect(body.error).toBe("already_redeemed");
      });
  });

  it("requires a passphrase when one is configured", async () => {
    const app = createApp(createConfig());

    const createResponse = await request(app)
      .post("/api/links")
      .set("authorization", "Bearer test-admin-key-123")
      .send({
        accessToken: "secret-access-token",
        ttlSeconds: 300,
        oneTime: false,
        passphrase: "correct horse",
      })
      .expect(201);

    await request(app)
      .post(`/r/${createResponse.body.id}/redeem`)
      .send({ passphrase: "wrong horse" })
      .expect(401)
      .expect(({ body }) => {
        expect(body.error).toBe("invalid_passphrase");
      });

    await request(app)
      .post(`/r/${createResponse.body.id}/redeem`)
      .send({ passphrase: "correct horse" })
      .expect(200)
      .expect(({ body }) => {
        expect(body.accessToken).toBe("secret-access-token");
      });
  });

  it("blocks expired links", async () => {
    const app = createApp(createConfig());

    const createResponse = await request(app)
      .post("/api/links")
      .set("authorization", "Bearer test-admin-key-123")
      .send({
        accessToken: "secret-access-token",
        ttlSeconds: 60,
        oneTime: false,
      })
      .expect(201);

    const originalNow = Date.now;
    Date.now = () => new Date(createResponse.body.expiresAt).getTime() + 1_000;

    try {
      await request(app)
        .post(`/r/${createResponse.body.id}/redeem`)
        .send({})
        .expect(410)
        .expect(({ body }) => {
          expect(body.error).toBe("expired");
        });
    } finally {
      Date.now = originalNow;
    }
  });

  it("revokes links", async () => {
    const app = createApp(createConfig());

    const createResponse = await request(app)
      .post("/api/links")
      .set("authorization", "Bearer test-admin-key-123")
      .send({
        accessToken: "secret-access-token",
        ttlSeconds: 300,
        oneTime: false,
      })
      .expect(201);

    await request(app)
      .delete(`/api/links/${createResponse.body.id}`)
      .set("authorization", "Bearer test-admin-key-123")
      .expect(204);

    await request(app)
      .post(`/r/${createResponse.body.id}/redeem`)
      .send({})
      .expect(410)
      .expect(({ body }) => {
        expect(body.error).toBe("revoked");
      });
  });
});
