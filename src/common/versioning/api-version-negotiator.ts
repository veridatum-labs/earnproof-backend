export interface ApiVersionPolicy {
  readonly version: string;
  readonly deprecatedAt?: string;
  readonly sunsetAt?: string;
}

export interface NegotiatedVersionResult {
  readonly version: string;
  readonly supportedVersions: readonly string[];
  readonly headers: Record<string, string>;
}

export class UnsupportedApiVersionError extends Error {
  readonly statusCode = 400;
  readonly code = "UNSUPPORTED_API_VERSION";

  constructor(requested: string, supported: readonly string[]) {
    super(
      `Unsupported API version "${requested}". Supported versions: ${supported.join(", ")}.`,
    );
    this.name = "UnsupportedApiVersionError";
  }
}

export class ApiVersionNegotiator {
  private readonly policies: Map<string, ApiVersionPolicy>;

  constructor(
    policies: readonly ApiVersionPolicy[],
    private readonly defaultVersion: string,
  ) {
    this.policies = new Map(policies.map((p) => [p.version, p]));
    if (!this.policies.has(defaultVersion)) {
      throw new Error(`Default API version "${defaultVersion}" is not in policies.`);
    }
  }

  negotiate(requestedVersion?: string): NegotiatedVersionResult {
    const target = requestedVersion?.trim() || this.defaultVersion;
    const policy = this.policies.get(target);
    const supportedVersions = [...this.policies.keys()];

    if (!policy) {
      throw new UnsupportedApiVersionError(target, supportedVersions);
    }

    const headers: Record<string, string> = {
      "X-API-Version": policy.version,
      "X-API-Supported-Versions": supportedVersions.join(", "),
    };
    if (policy.deprecatedAt) {
      headers["Deprecation"] = policy.deprecatedAt;
    }
    if (policy.sunsetAt) {
      headers["Sunset"] = policy.sunsetAt;
    }

    return {
      version: policy.version,
      supportedVersions,
      headers,
    };
  }
}
