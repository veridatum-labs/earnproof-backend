import {
  BadRequestException,
  HttpStatus,
  ServiceUnavailableException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { ApiKeyScope } from "@prisma/client";
import type { Request, Response } from "express";
import { ApiKeyGuard } from "../common/guards/api-key.guard";
import { ScopesGuard } from "../common/guards/scopes.guard";
import {
  RELEASE_PROVENANCE_CACHE_CONTROL,
  ReleaseProvenanceController,
} from "./release-provenance.controller";
import { ReleaseProvenanceService } from "./release-provenance.service";
import {
  SYNTHETIC_PROVENANCE_HMAC_SECRET,
  SYNTHETIC_PROVENANCE_KEY_ID,
  createSyntheticReleaseProvenanceInput,
} from "./testing/release-provenance.fixtures";

function createResponseMock() {
  const headers: Record<string, string> = {};
  let statusCode = HttpStatus.OK;
  const response = {
    setHeader: jest.fn((name: string, value: string) => {
      headers[name.toLowerCase()] = value;
    }),
    status: jest.fn((code: number) => {
      statusCode = code;
      return response;
    }),
  } as unknown as Response;

  return {
    response,
    headers,
    getStatus: () => statusCode,
  };
}

describe("ReleaseProvenanceController", () => {
  const createController = (values: Record<string, unknown>) => {
    const config = {
      get: (key: string) => values[key],
    } as unknown as ConfigService;
    const service = new ReleaseProvenanceService(config);
    return {
      controller: new ReleaseProvenanceController(service),
      service,
    };
  };

  describe("authorization metadata", () => {
    const handlerOf = (name: keyof ReleaseProvenanceController): object =>
      ReleaseProvenanceController.prototype[name] as unknown as object;

    const guardsFor = (name: keyof ReleaseProvenanceController): unknown[] =>
      (Reflect.getMetadata("__guards__", handlerOf(name)) as unknown[]) ?? [];

    const scopesFor = (name: keyof ReleaseProvenanceController): ApiKeyScope[] =>
      (Reflect.getMetadata("requiredScopes", handlerOf(name)) as
        | ApiKeyScope[]
        | undefined) ?? [];

    it("keeps GET /api/v1/releases/provenance public", () => {
      expect(guardsFor("getProvenance")).toHaveLength(0);
      expect(scopesFor("getProvenance")).toHaveLength(0);
    });

    it("gates status and verify endpoints behind ApiKeyGuard, ScopesGuard, and ORG_ADMIN", () => {
      for (const handler of ["getProvenanceStatus", "verifyProvenance"] as const) {
        expect(guardsFor(handler)).toContain(ApiKeyGuard);
        expect(guardsFor(handler)).toContain(ScopesGuard);
        expect(scopesFor(handler)).toEqual([ApiKeyScope.ORG_ADMIN]);
      }
    });
  });

  it("returns 503 when provenance is absent", () => {
    const { controller } = createController({});
    const { response } = createResponseMock();
    const request = { headers: {} } as unknown as Request;

    expect(() => controller.getProvenance(request, response)).toThrow(
      ServiceUnavailableException,
    );
  });

  it("serves signed provenance with ETag and supports 304 Not Modified", () => {
    const input = createSyntheticReleaseProvenanceInput();
    const { controller } = createController({
      "releaseProvenance.metadata": JSON.stringify(input),
      "releaseProvenance.signingSecret": SYNTHETIC_PROVENANCE_HMAC_SECRET,
      "releaseProvenance.keyId": SYNTHETIC_PROVENANCE_KEY_ID,
      "stellar.network": "testnet",
      nodeEnv: "test",
    });

    const first = createResponseMock();
    const envelope = controller.getProvenance(
      { headers: {} } as unknown as Request,
      first.response,
    );

    expect(envelope).toBeDefined();
    if (!envelope) return;

    const expectedEtag = `"${envelope.integrity.digest}"`;
    expect(first.headers["etag"]).toBe(expectedEtag);
    expect(first.headers["cache-control"]).toBe(
      RELEASE_PROVENANCE_CACHE_CONTROL,
    );

    const second = createResponseMock();
    const cached = controller.getProvenance(
      { headers: { "if-none-match": `W/${expectedEtag}` } } as unknown as Request,
      second.response,
    );

    expect(cached).toBeUndefined();
    expect(second.getStatus()).toBe(HttpStatus.NOT_MODIFIED);
  });

  it("verifies valid and tampered envelopes and rejects malformed bodies", () => {
    const input = createSyntheticReleaseProvenanceInput();
    const { controller, service } = createController({
      "releaseProvenance.metadata": JSON.stringify(input),
      "releaseProvenance.signingSecret": SYNTHETIC_PROVENANCE_HMAC_SECRET,
      "releaseProvenance.keyId": SYNTHETIC_PROVENANCE_KEY_ID,
      "stellar.network": "testnet",
      nodeEnv: "test",
    });

    const envelope = service.getEnvelope();
    expect(envelope).not.toBeNull();
    if (!envelope) return;

    expect(controller.verifyProvenance(envelope)).toEqual({
      valid: true,
      digest: envelope.integrity.digest,
    });

    expect(
      controller.verifyProvenance({
        ...envelope,
        provenance: {
          ...envelope.provenance,
          releaseVersion: "9.9.9",
        },
      }),
    ).toEqual({
      valid: false,
      reason: "digest_mismatch",
    });

    expect(() => controller.verifyProvenance({ bad: true })).toThrow(
      BadRequestException,
    );
  });
});
