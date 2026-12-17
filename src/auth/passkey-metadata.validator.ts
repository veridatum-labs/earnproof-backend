export type AuthenticatorTrustStatus = 'trusted' | 'unverified' | 'revoked';

export interface PasskeyMetadataInput {
  aaguid: string;
  trustStatus: AuthenticatorTrustStatus;
  backupEligible: boolean;
  backupState: boolean;
  attestationFormat: string;
}

export interface ValidatedPasskeyMetadata {
  aaguid: string;
  trustStatus: AuthenticatorTrustStatus;
  assuranceLevel: 'high' | 'standard';
  backupEligible: boolean;
  backupState: boolean;
}

export function validatePasskeyMetadata(
  input: PasskeyMetadataInput,
): ValidatedPasskeyMetadata {
  if (!input.aaguid || !/^[0-9a-f-]{36}$/i.test(input.aaguid)) {
    throw new Error('Invalid authenticator AAGUID');
  }
  if (input.trustStatus === 'revoked') {
    throw new Error('Authenticator trust status is revoked');
  }

  const assuranceLevel =
    input.trustStatus === 'trusted' && input.attestationFormat !== 'none'
      ? 'high'
      : 'standard';

  return {
    aaguid: input.aaguid.toLowerCase(),
    trustStatus: input.trustStatus,
    assuranceLevel,
    backupEligible: input.backupEligible,
    backupState: input.backupState,
  };
}