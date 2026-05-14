import crypto from "node:crypto";
import { z } from "zod";

const envSchema = z.object({
  ADMIN_API_KEY: z.string().min(16).default("dev-admin-key-change-me"),
  TOKEN_ENCRYPTION_KEY: z.string().optional(),
  BASE_URL: z.string().url().default("http://localhost:3000"),
  PORT: z.coerce.number().int().positive().default(3000),
});

export type AppConfig = {
  adminApiKey: string;
  encryptionKey: Buffer;
  baseUrl: string;
  port: number;
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = envSchema.parse(env);

  return {
    adminApiKey: parsed.ADMIN_API_KEY,
    encryptionKey: parseEncryptionKey(parsed.TOKEN_ENCRYPTION_KEY),
    baseUrl: parsed.BASE_URL.replace(/\/$/, ""),
    port: parsed.PORT,
  };
}

export function parseEncryptionKey(value: string | undefined): Buffer {
  if (!value) {
    if (process.env.NODE_ENV === "production") {
      throw new Error("TOKEN_ENCRYPTION_KEY is required in production");
    }

    return crypto
      .createHash("sha256")
      .update("development-only-token-encryption-key")
      .digest();
  }

  const decoded = Buffer.from(value, "base64");
  if (decoded.length !== 32) {
    throw new Error("TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key");
  }

  return decoded;
}
