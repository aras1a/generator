import crypto from "node:crypto";

const algorithm = "aes-256-gcm";

export type EncryptedValue = {
  cipherText: string;
  iv: string;
  tag: string;
};

export function encryptText(plainText: string, key: Buffer): EncryptedValue {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(algorithm, key, iv);
  const cipherText = Buffer.concat([
    cipher.update(plainText, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return {
    cipherText: cipherText.toString("base64url"),
    iv: iv.toString("base64url"),
    tag: tag.toString("base64url"),
  };
}

export function decryptText(encrypted: EncryptedValue, key: Buffer): string {
  const decipher = crypto.createDecipheriv(
    algorithm,
    key,
    Buffer.from(encrypted.iv, "base64url"),
  );
  decipher.setAuthTag(Buffer.from(encrypted.tag, "base64url"));

  const plainText = Buffer.concat([
    decipher.update(Buffer.from(encrypted.cipherText, "base64url")),
    decipher.final(),
  ]);

  return plainText.toString("utf8");
}

export function hashPassphrase(passphrase: string): string {
  return crypto.createHash("sha256").update(passphrase, "utf8").digest("hex");
}

export function verifyPassphrase(
  passphrase: string,
  expectedHash: string,
): boolean {
  const actual = Buffer.from(hashPassphrase(passphrase), "hex");
  const expected = Buffer.from(expectedHash, "hex");

  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
