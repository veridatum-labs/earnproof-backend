export interface WebhookSimulationInput {
  readonly destinationUrl: string;
  readonly payloadVersion: string;
  readonly signingAlgorithm: "hmac-sha256" | "ed25519";
  readonly lastStatusCode?: number;
  readonly attemptCount: number;
  readonly maxAttempts: number;
}

export interface WebhookSimulationOutcome {
  readonly validDestination: boolean;
  readonly payloadVersion: string;
  readonly signingPolicy: string;
  readonly retryClassification: "retryable" | "terminal" | "succeeded";
  readonly replayEligible: boolean;
  readonly reason?: string;
}

const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^::1$/,
];

export class WebhookSimulationService {
  simulate(input: WebhookSimulationInput): WebhookSimulationOutcome {
    let validDestination = false;
    let reason: string | undefined;

    try {
      const parsed = new URL(input.destinationUrl);
      const isHttps = parsed.protocol === "https:";
      const isPrivate = PRIVATE_HOST_PATTERNS.some((p) =>
        p.test(parsed.hostname),
      );
      if (!isHttps) {
        reason = "Destination must use HTTPS.";
      } else if (isPrivate) {
        reason = "Destination resolves to a private or loopback host.";
      } else {
        validDestination = true;
      }
    } catch {
      reason = "Destination URL is malformed.";
    }

    const status = input.lastStatusCode;
    let retryClassification: WebhookSimulationOutcome["retryClassification"] =
      "retryable";
    if (status !== undefined && status >= 200 && status < 300) {
      retryClassification = "succeeded";
    } else if (
      status !== undefined &&
      status >= 400 &&
      status < 500 &&
      status !== 408 &&
      status !== 429
    ) {
      retryClassification = "terminal";
    }

    const replayEligible =
      validDestination &&
      retryClassification !== "succeeded" &&
      input.attemptCount < input.maxAttempts;

    return {
      validDestination,
      payloadVersion: input.payloadVersion,
      signingPolicy: input.signingAlgorithm,
      retryClassification,
      replayEligible,
      reason,
    };
  }
}
