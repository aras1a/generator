import express, { type Request, type Response, type NextFunction } from "express";
import helmet from "helmet";
import path from "node:path";
import { z } from "zod";
import type { AppConfig } from "./config.js";
import { TokenLinkError, TokenLinkStore } from "./tokenLinkStore.js";

const publicDir = path.resolve(process.cwd(), "public");

const createLinkSchema = z.object({
  accessToken: z.string().min(1),
  ttlSeconds: z.number().int().min(60).max(86_400).default(900),
  oneTime: z.boolean().default(true),
  passphrase: z.string().min(8).optional(),
  metadata: z.record(z.string(), z.string()).optional(),
});

const redeemSchema = z.object({
  passphrase: z.string().optional(),
});

export function createApp(config: AppConfig, store = new TokenLinkStore(config.encryptionKey)) {
  const app = express();

  app.use(helmet());
  app.use(express.json({ limit: "32kb" }));
  app.use(express.static(publicDir));

  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  app.post("/api/links", requireAdminApiKey(config), (req, res, next) => {
    try {
      const input = createLinkSchema.parse(req.body);
      const link = store.create(input);

      res.status(201).json({
        ...link,
        url: `${config.baseUrl}/r/${link.id}`,
      });
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/links/:id", requireAdminApiKey(config), (req, res) => {
    const id = getPathParam(req.params.id, res);
    if (!id) {
      return;
    }

    const link = store.get(id);
    if (!link) {
      res.status(404).json({ error: "not_found" });
      return;
    }

    res.json(link);
  });

  app.delete("/api/links/:id", requireAdminApiKey(config), (req, res) => {
    const id = getPathParam(req.params.id, res);
    if (!id) {
      return;
    }

    if (!store.revoke(id)) {
      res.status(404).json({ error: "not_found" });
      return;
    }

    res.status(204).send();
  });

  app.post("/r/:id/redeem", (req, res, next) => {
    try {
      const id = getPathParam(req.params.id, res);
      if (!id) {
        return;
      }

      const input = redeemSchema.parse(req.body ?? {});
      const accessToken = store.redeem({
        id,
        passphrase: input.passphrase,
      });

      res.json({ accessToken });
    } catch (error) {
      next(error);
    }
  });

  app.use(errorHandler);

  return app;
}

function getPathParam(
  value: string | string[] | undefined,
  res: Response,
): string | undefined {
  if (typeof value !== "string") {
    res.status(400).json({ error: "invalid_path_parameter" });
    return undefined;
  }

  return value;
}

function requireAdminApiKey(config: AppConfig) {
  return (req: Request, res: Response, next: NextFunction) => {
    const authorization = req.header("authorization");
    const apiKey = authorization?.startsWith("Bearer ")
      ? authorization.slice("Bearer ".length)
      : undefined;

    if (apiKey !== config.adminApiKey) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }

    next();
  };
}

function errorHandler(
  error: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction,
) {
  if (error instanceof z.ZodError) {
    res.status(400).json({
      error: "validation_failed",
      details: z.treeifyError(error),
    });
    return;
  }

  if (error instanceof TokenLinkError) {
    const statusByCode: Record<TokenLinkError["code"], number> = {
      not_found: 404,
      revoked: 410,
      expired: 410,
      already_redeemed: 410,
      passphrase_required: 401,
      invalid_passphrase: 401,
    };

    res.status(statusByCode[error.code]).json({
      error: error.code,
      message: error.message,
    });
    return;
  }

  res.status(500).json({ error: "internal_server_error" });
}
