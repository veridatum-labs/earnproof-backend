import { WebhookSimulationService } from "./webhook-simulation.service";

describe("WebhookSimulationService", () => {
  const service = new WebhookSimulationService();

  it("marks valid HTTPS 503 responses within maxAttempts as retryable and replay-eligible", () => {
    const result = service.simulate({
      destinationUrl: "https://hooks.example.com/earnproof",
      payloadVersion: "2026-01",
      signingAlgorithm: "hmac-sha256",
      lastStatusCode: 503,
      attemptCount: 1,
      maxAttempts: 5,
    });
    expect(result.validDestination).toBe(true);
    expect(result.retryClassification).toBe("retryable");
    expect(result.replayEligible).toBe(true);
  });

  it("rejects private/loopback destinations without revealing secrets", () => {
    const result = service.simulate({
      destinationUrl: "https://127.0.0.1/internal",
      payloadVersion: "2026-01",
      signingAlgorithm: "hmac-sha256",
      lastStatusCode: 500,
      attemptCount: 0,
      maxAttempts: 3,
    });
    expect(result.validDestination).toBe(false);
    expect(result.replayEligible).toBe(false);
  });

  it("classifies 400 client errors as terminal", () => {
    const result = service.simulate({
      destinationUrl: "https://hooks.example.com/earnproof",
      payloadVersion: "2026-01",
      signingAlgorithm: "ed25519",
      lastStatusCode: 400,
      attemptCount: 1,
      maxAttempts: 5,
    });
    expect(result.retryClassification).toBe("terminal");
    expect(result.replayEligible).toBe(false);
  });
});
