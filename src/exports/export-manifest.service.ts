import { createHash, createHmac, timingSafeEqual } from "crypto";
import {
  BadRequestException,
  ForbiddenException,
  Injectable,
} from "@nestjs/common";

export interface ExportManifestFileEntry {
  path: string;
  sha256: string;
  byteSize: number;
}

export interface ExportIntegrityManifest {
  version: "1.0";
  manifestId: string;
  tenantId: string;
  schemaVersion: string;
  keyId: string;
  createdAt: string;
  expiresAt: string;
  files: ExportManifestFileEntry[];
  signature: string;
}

@Injectable()
export class ExportManifestService {
  signManifest(input: {
    manifestId: string;
    tenantId: string;
    schemaVersion: string;
    keyId: string;
    signingSecret: string;
    files: ExportManifestFileEntry[];
    createdAt?: Date;
    ttlSeconds?: number;
  }): ExportIntegrityManifest {
    if (!input.tenantId?.trim() || !input.keyId?.trim() || !input.signingSecret?.trim()) {
      throw new BadRequestException("tenantId, keyId, and signingSecret are required");
    }
    if (!input.files.length) {
      throw new BadRequestException("At least one export file entry is required");
    }

    const createdAt = input.createdAt ?? new Date();
    const ttlSeconds = input.ttlSeconds ?? 3600;
    if (ttlSeconds <= 0) {
      throw new BadRequestException("ttlSeconds must be positive");
    }
    const expiresAt = new Date(createdAt.getTime() + ttlSeconds * 1000);

    const normalizedFiles = [...input.files]
      .map((f) => ({
        path: f.path,
        sha256: f.sha256.toLowerCase(),
        byteSize: f.byteSize,
      }))
      .sort((a, b) => a.path.localeCompare(b.path));

    const payload = this.canonicalPayload({
      version: "1.0",
      manifestId: input.manifestId,
      tenantId: input.tenantId,
      schemaVersion: input.schemaVersion,
      keyId: input.keyId,
      createdAt: createdAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      files: normalizedFiles,
    });

    const signature = createHmac("sha256", input.signingSecret)
      .update(payload)
      .digest("hex");

    return {
      version: "1.0",
      manifestId: input.manifestId,
      tenantId: input.tenantId,
      schemaVersion: input.schemaVersion,
      keyId: input.keyId,
      createdAt: createdAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      files: normalizedFiles,
      signature,
    };
  }

  verifyManifest(input: {
    manifest: ExportIntegrityManifest;
    expectedTenantId: string;
    signingSecret: string;
    actualFiles: ExportManifestFileEntry[];
    now?: Date;
  }): { valid: true; manifestId: string } {
    const { manifest } = input;
    if (manifest.tenantId !== input.expectedTenantId) {
      throw new ForbiddenException("Manifest tenant mismatch");
    }

    const now = input.now ?? new Date();
    if (now.getTime() >= new Date(manifest.expiresAt).getTime()) {
      throw new ForbiddenException("Export manifest has expired");
    }

    const expectedSig = createHmac("sha256", input.signingSecret)
      .update(
        this.canonicalPayload({
          version: manifest.version,
          manifestId: manifest.manifestId,
          tenantId: manifest.tenantId,
          schemaVersion: manifest.schemaVersion,
          keyId: manifest.keyId,
          createdAt: manifest.createdAt,
          expiresAt: manifest.expiresAt,
          files: manifest.files,
        }),
      )
      .digest("hex");

    const sigBuf = Buffer.from(manifest.signature, "hex");
    const expBuf = Buffer.from(expectedSig, "hex");
    if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
      throw new ForbiddenException("Invalid export manifest signature");
    }

    const normalizedActual = [...input.actualFiles]
      .map((f) => ({
        path: f.path,
        sha256: f.sha256.toLowerCase(),
        byteSize: f.byteSize,
      }))
      .sort((a, b) => a.path.localeCompare(b.path));

    if (JSON.stringify(normalizedActual) !== JSON.stringify(manifest.files)) {
      throw new ForbiddenException("Export file set does not match signed manifest");
    }

    return { valid: true, manifestId: manifest.manifestId };
  }

  hashContent(content: Buffer | string): string {
    return createHash("sha256").update(content).digest("hex");
  }

  private canonicalPayload(data: Omit<ExportIntegrityManifest, "signature">): string {
    return JSON.stringify(data);
  }
}
