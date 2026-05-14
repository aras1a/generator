import { randomUUID } from "node:crypto";
import { decryptText, encryptText, hashPassphrase, verifyPassphrase } from "./crypto.js";

export type CreateTokenLinkInput = {
  accessToken: string;
  ttlSeconds: number;
  oneTime: boolean;
  passphrase?: string;
  metadata?: Record<string, string>;
};

export type TokenLinkPublic = {
  id: string;
  expiresAt: string;
  oneTime: boolean;
  redeemed: boolean;
  revoked: boolean;
  metadata?: Record<string, string>;
};

type TokenLinkRecord = TokenLinkPublic & {
  encryptedToken: {
    cipherText: string;
    iv: string;
    tag: string;
  };
  passphraseHash?: string;
};

export type RedeemTokenLinkInput = {
  id: string;
  passphrase?: string;
};

export class TokenLinkStore {
  private readonly records = new Map<string, TokenLinkRecord>();

  constructor(private readonly encryptionKey: Buffer) {}

  create(input: CreateTokenLinkInput): TokenLinkPublic {
    const id = randomUUID();
    const record: TokenLinkRecord = {
      id,
      encryptedToken: encryptText(input.accessToken, this.encryptionKey),
      expiresAt: new Date(Date.now() + input.ttlSeconds * 1000).toISOString(),
      oneTime: input.oneTime,
      redeemed: false,
      revoked: false,
      metadata: input.metadata,
      passphraseHash: input.passphrase
        ? hashPassphrase(input.passphrase)
        : undefined,
    };

    this.records.set(id, record);

    return this.toPublicRecord(record);
  }

  get(id: string): TokenLinkPublic | undefined {
    const record = this.records.get(id);
    return record ? this.toPublicRecord(record) : undefined;
  }

  revoke(id: string): boolean {
    const record = this.records.get(id);
    if (!record) {
      return false;
    }

    record.revoked = true;
    return true;
  }

  redeem(input: RedeemTokenLinkInput): string {
    const record = this.records.get(input.id);
    if (!record) {
      throw new TokenLinkError("not_found", "Link was not found");
    }

    if (record.revoked) {
      throw new TokenLinkError("revoked", "Link has been revoked");
    }

    if (Date.parse(record.expiresAt) <= Date.now()) {
      throw new TokenLinkError("expired", "Link has expired");
    }

    if (record.oneTime && record.redeemed) {
      throw new TokenLinkError("already_redeemed", "Link has already been redeemed");
    }

    if (record.passphraseHash) {
      if (!input.passphrase) {
        throw new TokenLinkError("passphrase_required", "Passphrase is required");
      }

      if (!verifyPassphrase(input.passphrase, record.passphraseHash)) {
        throw new TokenLinkError("invalid_passphrase", "Passphrase is invalid");
      }
    }

    const token = decryptText(record.encryptedToken, this.encryptionKey);
    if (record.oneTime) {
      record.redeemed = true;
    }

    return token;
  }

  private toPublicRecord(record: TokenLinkRecord): TokenLinkPublic {
    return {
      id: record.id,
      expiresAt: record.expiresAt,
      oneTime: record.oneTime,
      redeemed: record.redeemed,
      revoked: record.revoked,
      metadata: record.metadata,
    };
  }
}

export class TokenLinkError extends Error {
  constructor(
    readonly code:
      | "not_found"
      | "revoked"
      | "expired"
      | "already_redeemed"
      | "passphrase_required"
      | "invalid_passphrase",
    message: string,
  ) {
    super(message);
    this.name = "TokenLinkError";
  }
}
