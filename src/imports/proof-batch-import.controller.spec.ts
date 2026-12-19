import SwaggerParser from "@apidevtools/swagger-parser";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import { Test } from "@nestjs/testing";
import { ApiErrorDto, FieldViolationDto } from "../common/dto/api-error.dto";
import { AuthGuard } from "../common/guards/auth.guard";
import { buildAuthorizationMatrix } from "../common/guards/authorization-policy.registry";
import {
  API_KEY_AUTH_SCHEME,
  API_KEY_AUTH_SCHEME_DEFINITION,
  GLOBAL_API_RESPONSES,
  SESSION_AUTH_SCHEME,
  SESSION_AUTH_SCHEME_DEFINITION,
} from "../common/swagger/security-schemes";
import {
  buildSyntheticValidBatch,
  SYNTHETIC_USER,
} from "../../test/fixtures/proof-batch-import.fixtures";
import { ProofBatchImportController } from "./proof-batch-import.controller";
import { ProofBatchImportService } from "./proof-batch-import.service";

describe("ProofBatchImportController", () => {
  it("declares explicit authenticated organization authorization policies on all routes", () => {
    const matrix = buildAuthorizationMatrix([ProofBatchImportController]);
    expect(matrix).toEqual([
      expect.objectContaining({
        controller: "ProofBatchImportController",
        method: "dryRun",
        path: "/imports/proof-batches/dry-run",
        httpMethod: "POST",
        policy: {
          access: "authenticated",
          ownership: "organization",
          roles: [],
        },
      }),
      expect.objectContaining({
        controller: "ProofBatchImportController",
        method: "execute",
        path: "/imports/proof-batches/execute",
        httpMethod: "POST",
        policy: {
          access: "authenticated",
          ownership: "organization",
          roles: [],
        },
      }),
    ]);
  });

  it("delegates dryRun and execute to ProofBatchImportService", async () => {
    const service = {
      dryRun: jest.fn().mockResolvedValue({ dryRun: true, mutated: false, valid: true }),
      executeBatch: jest.fn().mockResolvedValue({ dryRun: false, mutated: true, status: "committed" }),
    } as unknown as ProofBatchImportService;

    const controller = new ProofBatchImportController(service);
    const dto = buildSyntheticValidBatch(1);

    await controller.dryRun(SYNTHETIC_USER, dto);
    expect(service.dryRun).toHaveBeenCalledWith(SYNTHETIC_USER, dto);

    const execDto = { ...dto, reviewedBatchHash: "a".repeat(64) };
    await controller.execute(SYNTHETIC_USER, execDto);
    expect(service.executeBatch).toHaveBeenCalledWith(SYNTHETIC_USER, execDto);
  });

  it("generates a valid OpenAPI document with summaries, 401 responses, and registered security schemes", async () => {
    const mod = await Test.createTestingModule({
      controllers: [ProofBatchImportController],
      providers: [{ provide: ProofBatchImportService, useValue: {} }],
    })
      .overrideGuard(AuthGuard)
      .useValue({ canActivate: () => true })
      .compile();

    const app = mod.createNestApplication();
    app.setGlobalPrefix("api/v1");
    const config = new DocumentBuilder()
      .setTitle("EarnProof API")
      .setVersion("0.1.0")
      .addBearerAuth(SESSION_AUTH_SCHEME_DEFINITION, SESSION_AUTH_SCHEME)
      .addBearerAuth(API_KEY_AUTH_SCHEME_DEFINITION, API_KEY_AUTH_SCHEME)
      .addGlobalResponse(...GLOBAL_API_RESPONSES)
      .build();

    const document = SwaggerModule.createDocument(app, config, {
      extraModels: [ApiErrorDto, FieldViolationDto],
    });

    await expect(SwaggerParser.validate(document as never)).resolves.toBeDefined();
    expect(document.paths).toHaveProperty("/api/v1/imports/proof-batches/dry-run.post");
    expect(document.paths).toHaveProperty("/api/v1/imports/proof-batches/execute.post");

    const defined = Object.keys(document.components?.securitySchemes ?? {});
    for (const item of Object.values(document.paths)) {
      const op = item?.post;
      expect(op?.summary).toBeTruthy();
      expect(op?.responses).toHaveProperty("401");
      for (const req of op?.security ?? []) {
        for (const scheme of Object.keys(req)) {
          expect(defined).toContain(scheme);
        }
      }
    }

    await app.close();
  });
});
