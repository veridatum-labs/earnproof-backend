import SwaggerParser from "@apidevtools/swagger-parser";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import { Test } from "@nestjs/testing";
import { ApiErrorDto, FieldViolationDto } from "../dto/api-error.dto";
import { AuthGuard } from "../guards/auth.guard";
import { buildAuthorizationMatrix } from "../guards/authorization-policy.registry";
import {
  API_KEY_AUTH_SCHEME,
  API_KEY_AUTH_SCHEME_DEFINITION,
  GLOBAL_API_RESPONSES,
  SESSION_AUTH_SCHEME,
  SESSION_AUTH_SCHEME_DEFINITION,
} from "../swagger/security-schemes";
import {
  SYNTHETIC_BOOKMARK_USER,
  SYNTHETIC_VALID_BOOKMARK_REQUEST,
} from "../../../test/fixtures/saved-query-bookmark.fixtures";
import { SavedQueryBookmarkController } from "./saved-query-bookmark.controller";
import { SavedQueryBookmarkService } from "./saved-query-bookmark.service";

describe("SavedQueryBookmarkController", () => {
  it("declares explicit authenticated user authorization policies on all routes", () => {
    const matrix = buildAuthorizationMatrix([SavedQueryBookmarkController]);
    expect(matrix).toEqual([
      expect.objectContaining({
        controller: "SavedQueryBookmarkController",
        method: "issue",
        path: "/bookmarks/queries/",
        httpMethod: "POST",
        policy: { access: "authenticated", ownership: "user", roles: [] },
      }),
      expect.objectContaining({
        controller: "SavedQueryBookmarkController",
        method: "resume",
        path: "/bookmarks/queries/resume",
        httpMethod: "POST",
        policy: { access: "authenticated", ownership: "user", roles: [] },
      }),
      expect.objectContaining({
        controller: "SavedQueryBookmarkController",
        method: "revoke",
        path: "/bookmarks/queries/:bookmarkId",
        httpMethod: "DELETE",
        policy: { access: "authenticated", ownership: "user", roles: [] },
      }),
    ]);
  });

  it("delegates issue, resume, and revoke to SavedQueryBookmarkService", async () => {
    const service = {
      issueBookmark: jest.fn().mockReturnValue({ bookmarkId: "sqb_1" }),
      resumeBookmark: jest.fn().mockResolvedValue({ resumed: true }),
      revokeBookmark: jest.fn().mockReturnValue({ revoked: true }),
    } as unknown as SavedQueryBookmarkService;

    const controller = new SavedQueryBookmarkController(service);

    controller.issue(SYNTHETIC_BOOKMARK_USER, SYNTHETIC_VALID_BOOKMARK_REQUEST);
    expect(service.issueBookmark).toHaveBeenCalledWith(
      SYNTHETIC_BOOKMARK_USER,
      SYNTHETIC_VALID_BOOKMARK_REQUEST,
    );

    const resumeDto = {
      token: "synthetic-token-value-1234567890",
      expectedResource: "proofs",
      expectedResourceVersion: "v1",
      expectedNetwork: "testnet",
    };
    await controller.resume(SYNTHETIC_BOOKMARK_USER, resumeDto);
    expect(service.resumeBookmark).toHaveBeenCalledWith(
      SYNTHETIC_BOOKMARK_USER,
      resumeDto,
    );

    controller.revoke(SYNTHETIC_BOOKMARK_USER, "sqb_1");
    expect(service.revokeBookmark).toHaveBeenCalledWith(
      SYNTHETIC_BOOKMARK_USER,
      "sqb_1",
    );
  });

  it("generates a valid OpenAPI document with summaries, 401 responses, and registered security schemes", async () => {
    const mod = await Test.createTestingModule({
      controllers: [SavedQueryBookmarkController],
      providers: [{ provide: SavedQueryBookmarkService, useValue: {} }],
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
    expect(document.paths).toHaveProperty("/api/v1/bookmarks/queries.post");
    expect(document.paths).toHaveProperty("/api/v1/bookmarks/queries/resume.post");
    expect(document.paths).toHaveProperty("/api/v1/bookmarks/queries/{bookmarkId}.delete");

    const defined = Object.keys(document.components?.securitySchemes ?? {});
    for (const item of Object.values(document.paths)) {
      for (const method of ["post", "delete"] as const) {
        const op = item?.[method];
        if (!op) continue;
        expect(op.summary).toBeTruthy();
        expect(op.responses).toHaveProperty("401");
        for (const req of op.security ?? []) {
          for (const scheme of Object.keys(req)) {
            expect(defined).toContain(scheme);
          }
        }
      }
    }

    await app.close();
  });
});
