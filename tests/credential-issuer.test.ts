import { describe, it, expect, beforeEach } from "vitest";
import { stringAsciiCV, uintCV, bufferCV, optionalCV, principalCV } from "@stacks/transactions";

const ERR_NOT_ISSUER = 300;
const ERR_INVALID_CREDENTIAL_TYPE = 301;
const ERR_INVALID_PROOF_HASH = 302;
const ERR_TOKEN_ALREADY_EXISTS = 303;
const ERR_EXPIRED_CREDENTIAL = 304;
const ERR_INVALID_EXPIRY = 305;
const ERR_MAX_CREDENTIALS_EXCEEDED = 306;
const ERR_INVALID_SIGNAL = 307;
const ERR_MINT_FAILED = 308;

interface Credential {
  owner: string;
  credentialType: string;
  proofHash: string;
  publicSignal: number;
  expiry: number | null;
  issuer: string;
  issuedAt: number;
  revoked: boolean;
}

interface IssuerStats {
  issuedCount: number;
  totalValue: number;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class CredentialIssuerMock {
  state: {
    nextTokenId: number;
    maxCredentials: number;
    issuanceFee: number;
    credentials: Map<number, Credential>;
    credentialsByHash: Map<string, number>;
    issuerStats: Map<string, IssuerStats>;
    blockHeight: number;
  } = {
    nextTokenId: 0,
    maxCredentials: 10000,
    issuanceFee: 500,
    credentials: new Map(),
    credentialsByHash: new Map(),
    issuerStats: new Map(),
    blockHeight: 100,
  };
  caller: string = "SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7";

  reset() {
    this.state = {
      nextTokenId: 0,
      maxCredentials: 10000,
      issuanceFee: 500,
      credentials: new Map(),
      credentialsByHash: new Map(),
      issuerStats: new Map(),
      blockHeight: 100,
    };
    this.caller = "SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7";
  }

  issueCredential(
    recipient: string,
    credentialType: string,
    proofHash: string,
    publicSignal: number,
    expiry: number | null
  ): Result<number | number> {
    if (this.state.nextTokenId >= this.state.maxCredentials) {
      return { ok: false, value: ERR_MAX_CREDENTIALS_EXCEEDED };
    }
    if (credentialType.length === 0 || credentialType.length > 32) {
      return { ok: false, value: ERR_INVALID_CREDENTIAL_TYPE };
    }
    if (proofHash.length === 0) {
      return { ok: false, value: ERR_INVALID_PROOF_HASH };
    }
    if (publicSignal <= 0) {
      return { ok: false, value: ERR_INVALID_SIGNAL };
    }
    if (expiry !== null && expiry < this.state.blockHeight) {
      return { ok: false, value: ERR_INVALID_EXPIRY };
    }
    if (this.state.credentialsByHash.has(proofHash)) {
      return { ok: false, value: ERR_TOKEN_ALREADY_EXISTS };
    }

    const tokenId = this.state.nextTokenId;
    const credential: Credential = {
      owner: recipient,
      credentialType,
      proofHash,
      publicSignal,
      expiry,
      issuer: this.caller,
      issuedAt: this.state.blockHeight,
      revoked: false,
    };

    this.state.credentials.set(tokenId, credential);
    this.state.credentialsByHash.set(proofHash, tokenId);

    const stats = this.state.issuerStats.get(this.caller) || { issuedCount: 0, totalValue: 0 };
    this.state.issuerStats.set(this.caller, {
      issuedCount: stats.issuedCount + 1,
      totalValue: stats.totalValue + 1,
    });

    this.state.nextTokenId++;
    return { ok: true, value: tokenId };
  }

  revokeCredential(tokenId: number): Result<boolean | number> {
    const credential = this.state.credentials.get(tokenId);
    if (!credential) return { ok: false, value: 400 };
    if (credential.issuer !== this.caller || credential.revoked) {
      return { ok: false, value: ERR_NOT_ISSUER };
    }

    this.state.credentials.set(tokenId, { ...credential, revoked: true });
    return { ok: true, value: true };
  }

  transferCredential(tokenId: number, newOwner: string): Result<boolean | number> {
    const credential = this.state.credentials.get(tokenId);
    if (!credential) return { ok: false, value: 500 };
    if (credential.owner !== this.caller) {
      return { ok: false, value: 501 };
    }

    this.state.credentials.set(tokenId, { ...credential, owner: newOwner });
    return { ok: true, value: true };
  }

  getCredential(tokenId: number): Credential | null {
    return this.state.credentials.get(tokenId) || null;
  }

  isCredentialValid(tokenId: number): boolean {
    const credential = this.state.credentials.get(tokenId);
    if (!credential) return false;
    if (credential.revoked) return false;
    if (credential.issuedAt > this.state.blockHeight) return false;
    if (credential.expiry !== null && this.state.blockHeight > credential.expiry) {
      return false;
    }
    return true;
  }

  getIssuerStats(issuer: string): IssuerStats | null {
    return this.state.issuerStats.get(issuer) || null;
  }
}

describe("CredentialIssuer", () => {
  let contract: CredentialIssuerMock;

  beforeEach(() => {
    contract = new CredentialIssuerMock();
    contract.reset();
  });

  it("issues credential successfully", () => {
    const result = contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);

    const credential = contract.getCredential(0);
    expect(credential?.owner).toBe("SP1TEST");
    expect(credential?.credentialType).toBe("age-over-18");
    expect(credential?.publicSignal).toBe(18);
    expect(credential?.revoked).toBe(false);
    expect(contract.isCredentialValid(0)).toBe(true);
  });

  it("rejects duplicate proof hash", () => {
    contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    const result = contract.issueCredential(
      "SP2TEST",
      "credit-700",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      700,
      null
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_TOKEN_ALREADY_EXISTS);
  });

  it("rejects invalid credential type length", () => {
    const result = contract.issueCredential(
      "SP1TEST",
      "a".repeat(33),
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_CREDENTIAL_TYPE);
  });

  it("rejects empty proof hash", () => {
    const result = contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "",
      18,
      null
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PROOF_HASH);
  });

  it("rejects invalid public signal", () => {
    const result = contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      0,
      null
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_SIGNAL);
  });

  it("revokes credential successfully", () => {
    contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    const revokeResult = contract.revokeCredential(0);
    expect(revokeResult.ok).toBe(true);
    expect(revokeResult.value).toBe(true);
    expect(contract.isCredentialValid(0)).toBe(false);
  });

  it("rejects revoke by non-issuer", () => {
    contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    contract.caller = "SP3FAKE";
    const result = contract.revokeCredential(0);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_ISSUER);
  });

  it("rejects transfer by non-owner", () => {
    contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    contract.caller = "SP3FAKE";
    const result = contract.transferCredential(0, "SP2TEST");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(501);
  });

  it("tracks issuer statistics", () => {
    contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    contract.issueCredential(
      "SP2TEST",
      "credit-700",
      "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678",
      700,
      null
    );
    const stats = contract.getIssuerStats(contract.caller);
    expect(stats?.issuedCount).toBe(2);
    expect(stats?.totalValue).toBe(2);
  });

  it("handles multiple credential types", () => {
    contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      null
    );
    contract.issueCredential(
      "SP2TEST",
      "credit-score-700",
      "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678",
      700,
      1000
    );
    contract.issueCredential(
      "SP3TEST",
      "university-degree",
      "0x9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedc",
      1,
      null
    );

    expect(contract.getCredential(0)?.credentialType).toBe("age-over-18");
    expect(contract.getCredential(1)?.credentialType).toBe("credit-score-700");
    expect(contract.getCredential(2)?.credentialType).toBe("university-degree");
  });

  it("validates future expiry", () => {
    const result = contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      200
    );
    expect(result.ok).toBe(true);
    expect(contract.isCredentialValid(0)).toBe(true);
  });

  it("rejects past expiry on issue", () => {
    const result = contract.issueCredential(
      "SP1TEST",
      "age-over-18",
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
      18,
      50
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_EXPIRY);
  });
});